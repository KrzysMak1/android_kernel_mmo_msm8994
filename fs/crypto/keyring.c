// SPDX-License-Identifier: GPL-2.0
/*
 * Filesystem-level v1 keyring for fscrypt.
 * Adapted from the filesystem-level keyring in Linux v5.4:
 * Copyright 2019 Google LLC.
 */
#include <linux/key-type.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/err.h>
#include "fscrypt_private.h"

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
 * user opcode.  Caller owns a live SB.  Existing descriptor is never replaced.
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
	key = find_master_key(sb, descriptor, true);
	if (!IS_ERR(key)) {
		key_put(key);
		err = -EEXIST;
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

/* This option is built in only, so the registered type outlives all keys. */
int __init fscrypt_init_keyring(void)
{
	return register_key_type(&key_type_fscrypt);
}
