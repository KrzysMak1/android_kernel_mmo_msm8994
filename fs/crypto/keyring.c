// SPDX-License-Identifier: GPL-2.0
/*
 * Filesystem-level v1 keyring for fscrypt.
 * Adapted from the filesystem-level keyring in Linux v5.4:
 * Copyright 2019 Google LLC.
 */
#include <linux/key-type.h>
#include <linux/fscrypt.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include "fscrypt_private.h"
#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
#include "local_owner.h"
#endif

static DEFINE_MUTEX(fscrypt_add_key_mutex);

static int fscrypt_key_instantiate(struct key *key,
				   struct key_preparsed_payload *prep)
{
	if (prep->datalen != sizeof(struct fscrypt_master_key))
		return -EINVAL;
	key->payload.data = (void *)prep->data;
	return 0;
}

static void fscrypt_key_destroy(struct key *key)
{
	struct fscrypt_master_key *mk = key->payload.data;

	/* Only successfully instantiated payloads reach this callback. */
	WARN_ON_ONCE(!list_empty(&mk->mk_decrypted_inodes));
	memzero_explicit(&mk->mk_secret, sizeof(mk->mk_secret));
	kzfree(mk);
}

static int fscrypt_key_match(const struct key *key, const void *description)
{
	return strcmp(key->description, description) == 0;
}

/* The leading dot prevents user creation via the old key syscalls. */
static struct key_type key_type_fscrypt = {
	.name		= "._fscrypt",
	.instantiate	= fscrypt_key_instantiate,
	.match		= fscrypt_key_match,
	.destroy	= fscrypt_key_destroy,
};

#define FSCRYPT_FS_KEYRING_DESCRIPTION_SIZE (sizeof("fscrypt-") + \
					     sizeof(((struct super_block *)0)->s_id))
#define FSCRYPT_MK_DESCRIPTION_SIZE (2 * FS_KEY_DESCRIPTOR_SIZE + 1)

static void format_mk_description(char *description, const u8 *descriptor)
{
	sprintf(description, "%*phN", FS_KEY_DESCRIPTOR_SIZE, descriptor);
}

/* Caller holds a live superblock reference and fscrypt_add_key_mutex. */
static int allocate_filesystem_keyring(struct super_block *sb)
{
	char description[FSCRYPT_FS_KEYRING_DESCRIPTION_SIZE];
	struct key *keyring;

	if (sb->s_master_keys)
		return 0;
	snprintf(description, sizeof(description), "fscrypt-%s", sb->s_id);
	/*
	 * The old keyring implementation publishes all named rings.  Grant
	 * only possession search; no owner/group/other rights and no link
	 * rights.  The ring is never put into a process keyring, and the
	 * current caller's LSM credentials are retained.
	 */
	keyring = keyring_alloc(description, GLOBAL_ROOT_UID, GLOBAL_ROOT_GID,
				current_cred(), KEY_POS_SEARCH,
				KEY_ALLOC_NOT_IN_QUOTA | KEY_ALLOC_SET_KEEP,
				NULL);
	if (IS_ERR(keyring))
		return PTR_ERR(keyring);
	smp_store_release(&sb->s_master_keys, keyring);
	return 0;
}

/* Final SB reference: no mutex, no sleeping, key GC is deferred. */
void fscrypt_sb_free(struct super_block *sb)
{
	key_put(sb->s_master_keys);
	sb->s_master_keys = NULL;
}

static struct key *find_master_key(struct super_block *sb, const u8 *desc,
				   bool adding)
{
	struct key *keyring;
	key_ref_t ref;
	char description[FSCRYPT_MK_DESCRIPTION_SIZE];

	/* Paired with publication under fscrypt_add_key_mutex. */
	keyring = smp_load_acquire(&sb->s_master_keys);
	if (!keyring)
		return ERR_PTR(-ENOKEY);

	format_mk_description(description, desc);
	ref = keyring_search_fscrypt_master(make_key_ref(keyring, true),
					    &key_type_fscrypt, description,
					    adding);
	if (IS_ERR(ref))
		return ERR_CAST(ref);
	return key_ref_to_ptr(ref);
}

struct key *fscrypt_find_master_key(struct super_block *sb, const u8 *desc)
{
	return find_master_key(sb, desc, false);
}

/*
 * Internal descriptor-add lower stage, not exported and not reachable from a
 * user opcode. Caller owns a live SB. Re-adding a present descriptor does
 * not replace the secret. An incompletely removed key can regain its secret.
 * V1 arbitrary descriptors require CAP_SYS_ADMIN, as in the modern owner.
 * The caller still owns its input, including wiping any temporary copy.
 */
int fscrypt_add_master_key_v1(struct super_block *sb, const u8 *descriptor,
			     const struct fscrypt_key *secret)
{
	char description[FSCRYPT_MK_DESCRIPTION_SIZE];
	struct fscrypt_master_key *mk;
	struct key *key;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!sb->s_cop || !secret->size || secret->size > FS_MAX_KEY_SIZE ||
	    secret->size % FS_CRYPTO_BLOCK_SIZE)
		return -EINVAL;

	mutex_lock(&fscrypt_add_key_mutex);
	err = allocate_filesystem_keyring(sb);
	if (err)
		goto out;
retry:
	key = find_master_key(sb, descriptor, true);
	if (!IS_ERR(key)) {
		mk = key->payload.data;

		mutex_lock(&mk->mk_lifecycle_mutex);
		down_write(&mk->mk_secret_sem);
		if (mk->mk_secret.size) {
			/* V1 already-present descriptors cannot replace the key. */
			err = 0;
		} else if (refcount_inc_not_zero(&mk->mk_refcount)) {
			memcpy(mk->mk_secret.raw, secret->raw, secret->size);
			WRITE_ONCE(mk->mk_secret.size, secret->size);
			err = 0;
		} else {
			/* The final inode released this removed key. */
			err = -ENOKEY;
		}
		up_write(&mk->mk_secret_sem);
		mutex_unlock(&mk->mk_lifecycle_mutex);
		if (err == -ENOKEY) {
			key_invalidate(key);
			key_put(key);
			goto retry;
		}
		key_put(key);
		goto out;
	}
	err = PTR_ERR(key);
	if (err != -ENOKEY)
		goto out;

	mk = kzalloc(sizeof(*mk), GFP_NOFS);
	if (!mk) {
		err = -ENOMEM;
		goto out;
	}
	mk->mk_secret.size = secret->size;
	memcpy(mk->mk_secret.raw, secret->raw, secret->size);
	init_rwsem(&mk->mk_secret_sem);
	mutex_init(&mk->mk_lifecycle_mutex);
	refcount_set(&mk->mk_refcount, 1);
	INIT_LIST_HEAD(&mk->mk_decrypted_inodes);
	spin_lock_init(&mk->mk_decrypted_inodes_lock);

	format_mk_description(description, descriptor);
	key = key_alloc(&key_type_fscrypt, description,
			GLOBAL_ROOT_UID, GLOBAL_ROOT_GID, current_cred(),
			KEY_POS_SEARCH,
			KEY_ALLOC_NOT_IN_QUOTA | KEY_ALLOC_SET_KEEP);
	if (IS_ERR(key)) {
		err = PTR_ERR(key);
		goto out_free;
	}
	err = key_instantiate_and_link(key, mk, sizeof(*mk),
				       sb->s_master_keys, NULL);
	key_put(key);
	if (!err)
		goto out; /* instantiated key now owns mk */
out_free:
	memzero_explicit(&mk->mk_secret, sizeof(mk->mk_secret));
	kzfree(mk);
out:
	mutex_unlock(&fscrypt_add_key_mutex);
	return err;
}

/*
 * Caller holds the found key reference and its secret read semaphore.
 * Link the real owner and acquire refs before publishing ci.  The spinlock
 * prevents observers of the list seeing any loser before its rollback;
 * after successful CAS a detach can safely use the already initialized ci.
 */
bool fscrypt_publish_master_key(struct inode *inode, struct fscrypt_info *ci,
				struct key *key)
{
	struct fscrypt_master_key *mk = key->payload.data;
	bool published;

	key_get(key);
	refcount_inc(&mk->mk_refcount);
	ci->ci_master_key_owner = key;
	spin_lock(&mk->mk_decrypted_inodes_lock);
	/* New entries start at the completed sweep's mark. */
	ci->ci_eviction_epoch = mk->mk_eviction_epoch;
	list_add(&ci->ci_master_key_link, &mk->mk_decrypted_inodes);
	published = cmpxchg(&inode->i_crypt_info, NULL, ci) == NULL;
	if (!published) {
		list_del_init(&ci->ci_master_key_link);
		ci->ci_master_key_owner = NULL;
	}
	spin_unlock(&mk->mk_decrypted_inodes_lock);
	if (!published) {
		/* The caller holds the secret read lock, so it remains present. */
		WARN_ON_ONCE(refcount_dec_and_test(&mk->mk_refcount));
		key_put(key);
	}
	return published;
}

void fscrypt_put_master_key(struct fscrypt_info *ci)
{
	struct key *key = ci->ci_master_key_owner;
	struct fscrypt_master_key *mk;

	if (!key)
		return;
	mk = key->payload.data;
	spin_lock(&mk->mk_decrypted_inodes_lock);
	list_del_init(&ci->ci_master_key_link);
	spin_unlock(&mk->mk_decrypted_inodes_lock);
	ci->ci_master_key_owner = NULL;
	if (refcount_dec_and_test(&mk->mk_refcount))
		key_invalidate(key);
	key_put(key);
}

/*
 * Evict only dentries belonging to this master key.  Older target F2FS can
 * detach encryption info early during its I_SYNC drop path, unlike the
 * donor's eviction-only detach.  Never retain a ci pointer across dropping
 * mk_decrypted_inodes_lock, even if its inode has been pinned.
 */
static void shrink_dcache_inode(struct inode *inode)
{
	struct dentry *dentry;

	if (S_ISDIR(inode->i_mode)) {
		dentry = d_find_any_alias(inode);
		if (dentry) {
			shrink_dcache_parent(dentry);
			dput(dentry);
		}
	}
	d_prune_aliases(inode);
}

#define FSCRYPT_EVICT_BATCH 16

/* Caller holds mk_lifecycle_mutex, secret absent.  No new ci can link. */
static void evict_dentries_for_decrypted_inodes(struct fscrypt_master_key *mk)
{
	struct inode *batch[FSCRYPT_EVICT_BATCH];
	struct fscrypt_info *ci;
	struct inode *inode;
	bool epoch;
	unsigned int nr, scanned, i;

	spin_lock(&mk->mk_decrypted_inodes_lock);
	/*
	 * Every previous sweep marks every remaining entry; publications
	 * start with that completed mark.  A sweep finishes before re-add
	 * can publish any new entries, so toggling is sufficient.
	 */
	epoch = mk->mk_eviction_epoch = !mk->mk_eviction_epoch;
	spin_unlock(&mk->mk_decrypted_inodes_lock);

	for (;;) {
		nr = 0;
		scanned = 0;
		spin_lock(&mk->mk_decrypted_inodes_lock);
		while (scanned < ARRAY_SIZE(batch) &&
		       !list_empty(&mk->mk_decrypted_inodes)) {
			ci = list_first_entry(&mk->mk_decrypted_inodes,
					      struct fscrypt_info,
					      ci_master_key_link);
			if (ci->ci_eviction_epoch == epoch)
				break;
			scanned++;
			/* Visited entries form a suffix; detach may remove any. */
			ci->ci_eviction_epoch = epoch;
			list_move_tail(&ci->ci_master_key_link,
				       &mk->mk_decrypted_inodes);
			inode = ci->ci_inode;
			spin_lock(&inode->i_lock);
			if (!(inode->i_state & (I_FREEING | I_WILL_FREE | I_NEW))) {
				__iget(inode);
				batch[nr++] = inode;
			}
			spin_unlock(&inode->i_lock);
		}
		spin_unlock(&mk->mk_decrypted_inodes_lock);
		if (!scanned)
			break;

		for (i = 0; i < nr; i++) {
			shrink_dcache_inode(batch[i]);
			iput(batch[i]);
		}
		cond_resched();
	}
}

static int try_to_lock_encrypted_files(struct super_block *sb,
				       struct fscrypt_master_key *mk,
				       bool *files_busy)
{
	int err;

	/* Modern fscrypt first syncs dirty inodes, then drops their dentries. */
	down_read(&sb->s_umount);
	err = sync_filesystem(sb);
	up_read(&sb->s_umount);
	evict_dentries_for_decrypted_inodes(mk);

	spin_lock(&mk->mk_decrypted_inodes_lock);
	*files_busy = !list_empty(&mk->mk_decrypted_inodes);
	spin_unlock(&mk->mk_decrypted_inodes_lock);
	return err;
}

/*
 * Internal remove for descriptor keys, privileged like the modern ioctl.
 * A removed secret is cleared before reclaiming cached dentries.  If users
 * still hold inode refs, keep the old owner object and report files_busy;
 * a later call may retry.  A separate lifecycle mutex keeps re-add from
 * repopulating the list during this sweep.  No key semaphore is held over
 * sync or iput, since the final inode release may invalidate the key.
 */
int fscrypt_remove_master_key_v1(struct super_block *sb, const u8 *descriptor,
				bool *files_busy)
{
	struct fscrypt_master_key *mk;
	struct key *key;
	bool dead;
	int err = 0;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	*files_busy = false;
	mutex_lock(&fscrypt_add_key_mutex);
	key = fscrypt_find_master_key(sb, descriptor);
	if (IS_ERR(key)) {
		mutex_unlock(&fscrypt_add_key_mutex);
		return PTR_ERR(key);
	}
	mk = key->payload.data;
	mutex_lock(&mk->mk_lifecycle_mutex);
	mutex_unlock(&fscrypt_add_key_mutex);

	down_write(&mk->mk_secret_sem);
	if (mk->mk_secret.size) {
		memzero_explicit(mk->mk_secret.raw, sizeof(mk->mk_secret.raw));
		mk->mk_secret.mode = 0;
		WRITE_ONCE(mk->mk_secret.size, 0);
		dead = refcount_dec_and_test(&mk->mk_refcount);
	} else {
		dead = !refcount_read(&mk->mk_refcount);
	}
	up_write(&mk->mk_secret_sem);

	if (dead)
		key_invalidate(key);
	else
		err = try_to_lock_encrypted_files(sb, mk, files_busy);

	mutex_unlock(&mk->mk_lifecycle_mutex);
	key_put(key);
	return err;
}

int fscrypt_get_master_key_status_v1(struct super_block *sb, const u8 *descriptor,
				    enum fscrypt_v1_key_status *status)
{
	struct fscrypt_master_key *mk;
	struct key *key;

	key = fscrypt_find_master_key(sb, descriptor);
	if (IS_ERR(key)) {
		if (key != ERR_PTR(-ENOKEY))
			return PTR_ERR(key);
		*status = FSCRYPT_V1_KEY_ABSENT;
		return 0;
	}
	mk = key->payload.data;
	down_read(&mk->mk_secret_sem);
	if (mk->mk_secret.size)
		*status = FSCRYPT_V1_KEY_PRESENT;
	else if (refcount_read(&mk->mk_refcount))
		*status = FSCRYPT_V1_KEY_INCOMPLETELY_REMOVED;
	else
		*status = FSCRYPT_V1_KEY_ABSENT;
	up_read(&mk->mk_secret_sem);
	key_put(key);
	return 0;
}


/*
 * Private typed provisioning payload contract. V1 retains its old
 * block-multiple raw length, V2 accepts ordinary raw lengths 16..64.
 * The current registered type still instantiates descriptor payloads
 * only; recognizing the V2 layout here does not admit it to a keyring.
 */
static int fscrypt_validate_provisioning_payload(
		const struct fscrypt_provisioning_key_payload *input,
		size_t len, u32 type, size_t *raw_size)
{
	size_t size;

	if (!input || len < sizeof(*input) + FS_CRYPTO_BLOCK_SIZE ||
	    len > sizeof(*input) + FS_MAX_KEY_SIZE ||
	    input->type != type || input->__reserved)
		return -EINVAL;
	size = len - sizeof(*input);
	switch (type) {
	case FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR:
		if (size % FS_CRYPTO_BLOCK_SIZE)
			return -EINVAL;
		break;
#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
	case FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER:
		if (size < FSCRYPT_V2_MIN_RAW_KEY_SIZE)
			return -EINVAL;
		break;
#endif
	default:
		return -EINVAL;
	}
	*raw_size = size;
	return 0;
}

#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
/* Dormant ordinary raw V2 preparse check only, no type registration. */
int fscrypt_validate_v2_provisioning_payload(const void *payload, size_t len)
{
	size_t raw_size;

	return fscrypt_validate_provisioning_payload(payload, len,
					FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER,
					&raw_size);
}
#endif

static int fscrypt_copy_provisioning_payload(
		const struct fscrypt_provisioning_key_payload *payload,
		size_t len, u32 type, struct fscrypt_key *secret)
{
	size_t size;

	if (fscrypt_validate_provisioning_payload(payload, len, type, &size))
		return -EKEYREJECTED;
	secret->size = size;
	memcpy(secret->raw, payload->raw, size);
	return 0;
}

/*
 * Dormant v1 provisioning-key owner, from Linux v5.10's fscrypt keyring.
 * This payload matches Android's fixed 8-byte provisioning header.
 * Registering the type is deliberately a separate integration step.
 */
static int fscrypt_provisioning_v1_instantiate(struct key *key,
					       struct key_preparsed_payload *prep)
{
	const struct fscrypt_provisioning_key_payload *input = prep->data;
	struct fscrypt_provisioning_key_payload *payload;
	size_t size;
	int err;

	err = fscrypt_validate_provisioning_payload(input, prep->datalen,
					FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR, &size);
	if (err)
		return err;

	err = key_payload_reserve(key, prep->datalen);
	if (err)
		return err;
	payload = kmemdup(input, prep->datalen, GFP_KERNEL);
	if (!payload)
		return -ENOMEM;
	/* Instantiation owns the copy until the ordinary key GC callback. */
	key->payload.data = payload;
	return 0;
}

static void fscrypt_provisioning_v1_destroy(struct key *key)
{
	kzfree(key->payload.data);
}

static struct key_type key_type_fscrypt_provisioning_v1 = {
	.name		= "fscrypt-provisioning",
	.instantiate	= fscrypt_provisioning_v1_instantiate,
	.match		= fscrypt_key_match,
	.destroy	= fscrypt_provisioning_v1_destroy,
	/* Deliberately no read or update operation. */
};

/*
 * The serial is resolved under the current credentials with the original
 * SEARCH permission checks, including the key LSM decision. Hold the returned
 * key and its semaphore while copying. Caller owns the zero-initialized
 * secret and must erase it before returning, including incomplete copies.
 * This helper is not exported. Current generic caller remains unchanged.
 */
static int fscrypt_copy_provisioning_key_typed(u32 key_id, u32 type,
					     struct fscrypt_key *secret)
{
	const struct fscrypt_provisioning_key_payload *payload;
	key_ref_t ref;
	struct key *key;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!key_id || key_id > INT_MAX)
		return -EINVAL;

	ref = lookup_user_key((key_serial_t)key_id, 0, KEY_NEED_SEARCH);
	if (IS_ERR(ref))
		return PTR_ERR(ref);
	key = key_ref_to_ptr(ref);
	down_read(&key->sem);
	err = key_validate(key);
	if (err)
		goto out_unlock;
	err = -EKEYREJECTED;
	if (key->type != &key_type_fscrypt_provisioning_v1)
		goto out_unlock;
	payload = key->payload.data;
	err = fscrypt_copy_provisioning_payload(payload, key->datalen, type,
					       secret);
out_unlock:
	up_read(&key->sem);
	key_ref_put(ref);
	return err;
}

static int fscrypt_copy_provisioning_key_v1(u32 key_id,
					  struct fscrypt_key *secret)
{
	return fscrypt_copy_provisioning_key_typed(key_id,
					FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR,
					secret);
}

#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
/*
 * Dormant typed serial-to-private-secret preparation only. This cannot
 * succeed with today's descriptor-only key registration. A future
 * authorized integration must extend that single type coherently.
 * The same current SEARCH/key LSM and strict privilege checks run.
 * Caller owns zero-initialized V2 secret and any successful HKDF result.
 */
int fscrypt_prepare_v2_provisioning_key(u32 key_id,
				       struct fscrypt_v2_secret *secret)
{
	struct fscrypt_key raw = { };
	int err;

	err = fscrypt_copy_provisioning_key_typed(key_id,
					FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER, &raw);
	if (!err)
		err = fscrypt_init_v2_secret(secret, &raw);
	memzero_explicit(&raw, sizeof(raw));
	return err;
}
#endif

int fscrypt_add_master_key_v1_by_id(struct super_block *sb,
				   const u8 *descriptor, u32 key_id)
{
	struct fscrypt_key secret = { };
	int err;

	err = fscrypt_copy_provisioning_key_v1(key_id, &secret);
	if (!err)
		err = fscrypt_add_master_key_v1(sb, descriptor, &secret);
	memzero_explicit(&secret, sizeof(secret));
	return err;
}

#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
/*
 * Dormant mounted local provider handoff. The same incoming key-service
 * SEARCH/type/validation checks run under the current credentials; only
 * after releasing that key reference/lock may the local manager consume
 * the independently owned temporary copy. Neither the existing ioctl
 * provider nor its authorization is changed here.
 */
int fscrypt_local_add_master_key_v1_by_id(struct super_block *sb,
					 const u8 *descriptor, u32 key_id)
{
	struct fscrypt_key secret = { };
	int err;

	err = fscrypt_copy_provisioning_key_v1(key_id, &secret);
	if (!err)
		err = fscrypt_local_add_master_key_v1(sb, descriptor, &secret);
	memzero_explicit(&secret, sizeof(secret));
	return err;
}
#endif

/* Not called until the actual filesystem and selected userspace contract
 * are qualified, including sensitive temporary key input cleanup.
 */
int __init fscrypt_init_provisioning_keyring_v1(void)
{
	return register_key_type(&key_type_fscrypt_provisioning_v1);
}

#ifdef CONFIG_F2FS_FS_V1_KEY_MANAGEMENT
/* Old ARM64 acquire/release requires a native 32/64-bit word. */
static unsigned int fscrypt_v1_key_management_registered;

bool fscrypt_v1_key_management_ready(void)
{
	return smp_load_acquire(&fscrypt_v1_key_management_registered) != 0;
}
#endif

/* This option is built in only, so the registered type outlives all keys. */
int __init fscrypt_init_keyring(void)
{
	int err;

	err = register_key_type(&key_type_fscrypt);
	if (err)
		return err;
#ifdef CONFIG_F2FS_FS_V1_KEY_MANAGEMENT
	err = fscrypt_init_provisioning_keyring_v1();
	if (err) {
		/*
		 * The optional provisioning type was not registered. Keep
		 * the original private owner and its legacy crypto caches;
		 * leave every new filesystem ioctl unavailable.
		 */
		pr_warn("fscrypt: v1 provisioning type unavailable (%d)\n", err);
		return 0;
	}
	smp_store_release(&fscrypt_v1_key_management_registered, 1);
#endif
	return 0;
}
