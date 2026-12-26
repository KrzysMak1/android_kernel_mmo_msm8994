// SPDX-License-Identifier: GPL-2.0
/*
 * Dormant private filesystem master-key table.
 * Based on Linux fscrypt private master-key ownership (Copyright 2019
 * Google LLC), as maintained in Android common android12-5.10.
 *
 * Not connected to existing fscrypt lookup or user key operations.
 * Each active key has one structural anchor until its last active ref
 * removes it from the table. RCU lookups take additional structural refs.
 */
#include <linux/capability.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/fscrypt.h>
#include <linux/cred.h>
#include <linux/key.h>
#include <linux/dcache.h>
#include <linux/writeback.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/rculist.h>
#include <asm/unaligned.h>
#include "local_owner.h"

struct fscrypt_local_keyring *fscrypt_local_keyring_alloc(void)
{
	struct fscrypt_local_keyring *keyring;
	unsigned int i;

	keyring = kzalloc(sizeof(*keyring), GFP_NOFS);
	if (!keyring)
		return NULL;
	spin_lock_init(&keyring->lock);
	mutex_init(&keyring->management_mutex);
	refcount_set(&keyring->refs, 1);
	for (i = 0; i < ARRAY_SIZE(keyring->buckets); i++)
		INIT_HLIST_HEAD(&keyring->buckets[i]);
	return keyring;
}

/*
 * Table references pin the table independently of temporary master-key
 * structural references, even after an entry has been removed. The
 * mount owner must stop lookups before dropping its own reference.
 */
void fscrypt_local_keyring_put(struct fscrypt_local_keyring *keyring)
{
	if (keyring && refcount_dec_and_test(&keyring->refs))
		kfree(keyring);
}

static struct hlist_head *
local_bucket(struct fscrypt_local_keyring *keyring, const u8 *descriptor)
{
	unsigned long hash = get_unaligned((const unsigned long *)descriptor);

	return &keyring->buckets[hash % ARRAY_SIZE(keyring->buckets)];
}

static void local_free_master_key(struct rcu_head *rcu)
{
	struct fscrypt_local_master_key *mk =
		container_of(rcu, struct fscrypt_local_master_key, rcu);
	struct fscrypt_local_keyring *keyring = mk->keyring;

	WARN_ON_ONCE(refcount_read(&mk->active_refs) != 0);
#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
	WARN_ON_ONCE(mk->v2_secret.hkdf.hmac_tfm);
	if (mk->key_type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER)
		WARN_ON_ONCE(!list_empty(&mk->v2_claims));
#endif
	kzfree(mk);
	fscrypt_local_keyring_put(keyring);
}

void fscrypt_local_master_key_put(struct fscrypt_local_master_key *mk)
{
	if (mk && refcount_dec_and_test(&mk->struct_refs))
		call_rcu(&mk->rcu, local_free_master_key);
}

static void local_put_activeref(struct fscrypt_local_master_key *mk)
{
	struct fscrypt_local_keyring *keyring = mk->keyring;

	/*
	 * Make the transition to zero and bucket unlink one table-locked
	 * operation. A management insertion waits for this unlink before
	 * deciding whether the descriptor is occupied.
	 */
	spin_lock(&keyring->lock);
	if (!refcount_dec_and_test(&mk->active_refs)) {
		spin_unlock(&keyring->lock);
		return;
	}
	/* No secret or inode can still own the key at this point. */
	WARN_ON_ONCE(mk->secret.size);
#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
	WARN_ON_ONCE(mk->v2_secret.size || mk->v2_secret.hkdf.hmac_tfm);
	if (mk->key_type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER)
		WARN_ON_ONCE(!list_empty(&mk->v2_claims));
#endif
	WARN_ON_ONCE(!list_empty(&mk->inodes));
	hlist_del_rcu(&mk->node);
	spin_unlock(&keyring->lock);

	/* Drop the structural anchor associated with the active references. */
	fscrypt_local_master_key_put(mk);
}

/*
 * The V1 descriptor and raw secret have a privileged management contract.
 * This standalone lower layer accepts a newly allocated descriptor only.
 * Existing entries are handled by a separate held-reference re-add helper.
 */
static int local_add_v1(struct fscrypt_local_keyring *keyring,
			 const u8 *descriptor, const struct fscrypt_key *secret)
{
	struct fscrypt_local_master_key *mk, *existing;
	struct hlist_head *bucket;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!secret->size || secret->size > FS_MAX_KEY_SIZE ||
	    secret->size % FS_CRYPTO_BLOCK_SIZE)
		return -EINVAL;
	mk = kzalloc(sizeof(*mk), GFP_NOFS);
	if (!mk)
		return -ENOMEM;
	mk->keyring = keyring;
	mk->key_type = FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR;
	memcpy(mk->descriptor, descriptor, sizeof(mk->descriptor));
	memcpy(mk->secret.raw, secret->raw, secret->size);
	mk->secret.size = secret->size;
	init_rwsem(&mk->secret_sem);
	mutex_init(&mk->lifecycle_mutex);
	spin_lock_init(&mk->inode_lock);
	INIT_LIST_HEAD(&mk->inodes);
	INIT_LIST_HEAD(&mk->shutdown_link);
	INIT_HLIST_NODE(&mk->node);
	refcount_set(&mk->struct_refs, 1);
	refcount_set(&mk->active_refs, 1);

	bucket = local_bucket(keyring, descriptor);
	spin_lock(&keyring->lock);
	hlist_for_each_entry(existing, bucket, node) {
		if (existing->key_type == FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR &&
		    !memcmp(existing->descriptor, descriptor,
			    FS_KEY_DESCRIPTOR_SIZE)) {
			spin_unlock(&keyring->lock);
			kzfree(mk);
			return -EEXIST;
		}
	}
	refcount_inc(&keyring->refs);
	hlist_add_head_rcu(&mk->node, bucket);
	spin_unlock(&keyring->lock);
	return 0;
}

/* Return a held structural reference, not an active secret reference. */
struct fscrypt_local_master_key *
fscrypt_local_find_v1(struct fscrypt_local_keyring *keyring, const u8 *descriptor)
{
	struct fscrypt_local_master_key *mk;

	rcu_read_lock();
	hlist_for_each_entry_rcu(mk, local_bucket(keyring, descriptor), node) {
		if (mk->key_type == FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR &&
		    !memcmp(mk->descriptor, descriptor, FS_KEY_DESCRIPTOR_SIZE) &&
		    refcount_inc_not_zero(&mk->struct_refs))
			goto out;
	}
	mk = NULL;
out:
	rcu_read_unlock();
	return mk;
}

#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
/*
 * The current Android common private owner keeps a separate list of
 * quota-backed user claims instead of a named keyring. Each element owns
 * the held reference to its ordinary, unlinked key-quota ticket.
 */
struct fscrypt_local_v2_claim {
	struct list_head link;
	kuid_t uid;
	struct key *quota_key;
};

/* Prepare an unlinked, quota-backed claim for the actual current fsuid. */
static struct fscrypt_local_v2_claim *
local_alloc_v2_claim(const u8 *identifier)
{
	struct fscrypt_local_v2_claim *claim;
	struct key *quota_key;
	kuid_t uid = current_fsuid();

	quota_key = fscrypt_alloc_v2_claim(identifier);
	if (IS_ERR(quota_key))
		return ERR_CAST(quota_key);
	claim = kzalloc(sizeof(*claim), GFP_NOFS);
	if (!claim) {
		key_put(quota_key);
		return ERR_PTR(-ENOMEM);
	}
	claim->uid = uid;
	claim->quota_key = quota_key;
	return claim;
}

/*
 * New V2 objects share the RCU table and lifetime rules, but their type
 * and full identifier are immutable. They cannot alias V1 descriptors.
 * The caller may transfer a private, already allocated first claim.
 * Neither the secret nor claim transfers until bucket insertion succeeds.
 */
static int local_insert_v2_secret_locked(struct fscrypt_local_keyring *keyring,
				  struct fscrypt_v2_secret *secret,
				  struct fscrypt_local_v2_claim *first_claim)
{
	struct fscrypt_local_master_key *mk, *existing;
	struct hlist_head *bucket;

	lockdep_assert_held(&keyring->management_mutex);
	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!secret->hkdf.hmac_tfm ||
	    secret->size < FSCRYPT_V2_MIN_RAW_KEY_SIZE ||
	    secret->size > FS_MAX_KEY_SIZE)
		return -EINVAL;
	mk = kzalloc(sizeof(*mk), GFP_NOFS);
	if (!mk)
		return -ENOMEM;
	mk->keyring = keyring;
	mk->key_type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
	INIT_LIST_HEAD(&mk->v2_claims);
	memcpy(mk->identifier, secret->identifier, sizeof(mk->identifier));
	init_rwsem(&mk->secret_sem);
	mutex_init(&mk->lifecycle_mutex);
	spin_lock_init(&mk->inode_lock);
	INIT_LIST_HEAD(&mk->inodes);
	INIT_LIST_HEAD(&mk->shutdown_link);
	INIT_HLIST_NODE(&mk->node);
	refcount_set(&mk->struct_refs, 1);
	refcount_set(&mk->active_refs, 1);

	bucket = local_bucket(keyring, mk->identifier);
	spin_lock(&keyring->lock);
	hlist_for_each_entry(existing, bucket, node) {
		if (existing->key_type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER &&
		    !memcmp(existing->identifier, mk->identifier,
			    sizeof(mk->identifier))) {
			spin_unlock(&keyring->lock);
			kzfree(mk);
			return -EEXIST;
		}
	}
	/* Transfer both initialized owners before RCU publication. */
	mk->v2_secret = *secret;
	if (first_claim)
		list_add(&first_claim->link, &mk->v2_claims);
	secret->hkdf.hmac_tfm = NULL;
	secret->size = 0;
	memzero_explicit(secret->identifier, sizeof(secret->identifier));
	refcount_inc(&keyring->refs);
	hlist_add_head_rcu(&mk->node, bucket);
	spin_unlock(&keyring->lock);
	return 0;
}

static int local_insert_v2_secret(struct fscrypt_local_keyring *keyring,
				  struct fscrypt_v2_secret *secret,
				  struct fscrypt_local_v2_claim *first_claim)
{
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	mutex_lock(&keyring->management_mutex);
	err = local_insert_v2_secret_locked(keyring, secret, first_claim);
	mutex_unlock(&keyring->management_mutex);
	return err;
}

/* Original lower, still not selected as a user key manager. */
int fscrypt_local_insert_v2_secret(struct fscrypt_local_keyring *keyring,
				   struct fscrypt_v2_secret *secret)
{
	return local_insert_v2_secret(keyring, secret, NULL);
}

/*
 * Dormant new V2 owner and actual first current-fsuid claim. A future
 * authorized caller pins the mounted SB and owns the initialized private
 * raw-derived secret. No exposed user/provider operation selects this.
 */
int fscrypt_local_insert_v2_secret_with_claim(struct super_block *sb,
				      struct fscrypt_v2_secret *secret)
{
	struct fscrypt_local_keyring *keyring;
	struct fscrypt_local_v2_claim *claim;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!sb->s_cop || !secret->hkdf.hmac_tfm ||
	    secret->size < FSCRYPT_V2_MIN_RAW_KEY_SIZE ||
	    secret->size > FS_MAX_KEY_SIZE)
		return -EINVAL;
	keyring = fscrypt_local_sb_get(sb);
	if (!keyring)
		return -ENOMEM;
	claim = local_alloc_v2_claim(secret->identifier);
	if (IS_ERR(claim))
		return PTR_ERR(claim);

	err = local_insert_v2_secret(keyring, secret, claim);
	if (err) {
		/* Unlinked claim and private secret have not been transferred. */
		key_put(claim->quota_key);
		kfree(claim);
	}
	return err;
}

struct fscrypt_local_master_key *
fscrypt_local_find_v2(struct fscrypt_local_keyring *keyring, const u8 *identifier)
{
	struct fscrypt_local_master_key *mk;

	rcu_read_lock();
	hlist_for_each_entry_rcu(mk, local_bucket(keyring, identifier), node) {
		if (mk->key_type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER &&
		    !memcmp(mk->identifier, identifier, sizeof(mk->identifier)) &&
		    refcount_inc_not_zero(&mk->struct_refs))
			goto out;
	}
	mk = NULL;
out:
	rcu_read_unlock();
	return mk;
}
static struct fscrypt_local_v2_claim *
local_find_claim_locked(struct fscrypt_local_master_key *mk)
{
	struct fscrypt_local_v2_claim *claim;
	kuid_t uid = current_fsuid();

	lockdep_assert_held(&mk->secret_sem);
	list_for_each_entry(claim, &mk->v2_claims, link) {
		if (uid_eq(claim->uid, uid))
			return claim;
	}
	return NULL;
}

bool fscrypt_local_v2_has_claim_locked(struct fscrypt_local_master_key *mk)
{
	if (mk->key_type != FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER)
		return false;
	return local_find_claim_locked(mk) != NULL;
}

unsigned int fscrypt_local_v2_claim_count_locked(struct fscrypt_local_master_key *mk)
{
	struct fscrypt_local_v2_claim *claim;
	unsigned int count = 0;

	if (mk->key_type != FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER)
		return 0;
	lockdep_assert_held(&mk->secret_sem);
	list_for_each_entry(claim, &mk->v2_claims, link)
		count++;
	return count;
}

int fscrypt_local_v2_add_claim_locked(struct fscrypt_local_master_key *mk)
{
	struct fscrypt_local_v2_claim *claim;

	lockdep_assert_held(&mk->secret_sem);
	if (mk->key_type != FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER ||
	    !mk->v2_secret.size || !mk->v2_secret.hkdf.hmac_tfm)
		return -EINVAL;
	if (local_find_claim_locked(mk))
		return -EEXIST;
	claim = local_alloc_v2_claim(mk->identifier);
	if (IS_ERR(claim))
		return PTR_ERR(claim);
	list_add(&claim->link, &mk->v2_claims);
	return 0;
}

static void local_free_claim(struct fscrypt_local_v2_claim *claim)
{
	list_del(&claim->link);
	key_put(claim->quota_key);
	kfree(claim);
}

int fscrypt_local_v2_remove_claim_locked(struct fscrypt_local_master_key *mk)
{
	struct fscrypt_local_v2_claim *claim;

	if (mk->key_type != FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER)
		return -EINVAL;
	claim = local_find_claim_locked(mk);
	if (!claim)
		return -ENOKEY;
	local_free_claim(claim);
	return 0;
}

/* Terminal owner destruction, not a user remove-all operation. */
static void local_clear_claims_locked(struct fscrypt_local_master_key *mk)
{
	struct fscrypt_local_v2_claim *claim, *tmp;

	lockdep_assert_held(&mk->secret_sem);
	list_for_each_entry_safe(claim, tmp, &mk->v2_claims, link)
		local_free_claim(claim);
}
#endif

/*
 * Caller retains the structural lookup ref and present-secret read
 * semaphore across publication. Link the actual embedded token and take
 * its active ref before CAS. List observers cannot see a losing token;
 * the winner's token is initialized before the inode exposes ci.
 * The current key derivation/provider does not select this helper.
 */
static bool local_publish_inode(struct inode *inode, struct fscrypt_info *ci,
				struct fscrypt_local_master_key *mk)
{
	struct fscrypt_local_inode_ref *ref = &ci->ci_local_ref;
	bool published;

	lockdep_assert_held(&mk->secret_sem);
	if (WARN_ON_ONCE(ci->ci_inode != inode || ci->ci_master_key_owner ||
			 ref->mk || ref->inode || !list_empty(&ref->link) ||
			 mk->keyring != smp_load_acquire(&inode->i_sb->s_local_master_keys)))
		return false;

	refcount_inc(&mk->active_refs);
	spin_lock(&mk->inode_lock);
	ref->mk = mk;
	ref->inode = inode;
	ref->eviction_epoch = mk->eviction_epoch;
	list_add(&ref->link, &mk->inodes);
	published = cmpxchg(&inode->i_crypt_info, NULL, ci) == NULL;
	if (!published) {
		list_del_init(&ref->link);
		ref->inode = NULL;
		ref->mk = NULL;
	}
	spin_unlock(&mk->inode_lock);
	if (!published)
		local_put_activeref(mk);
	return published;
}

bool fscrypt_local_publish_inode(struct inode *inode, struct fscrypt_info *ci,
				 struct fscrypt_local_master_key *mk)
{
	if (mk->key_type != FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR ||
	    !mk->secret.size ||
#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
	    ci->ci_context_format != FS_ENCRYPTION_CONTEXT_FORMAT_V1 ||
#endif
	    WARN_ON_ONCE(memcmp(ci->ci_master_key, mk->descriptor,
				FS_KEY_DESCRIPTOR_SIZE)))
		return false;
	return local_publish_inode(inode, ci, mk);
}

#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
/* Private prepared V2 inode only; no current provider selects this path. */
bool fscrypt_local_publish_inode_v2(struct inode *inode, struct fscrypt_info *ci,
				    struct fscrypt_local_master_key *mk)
{
	if (mk->key_type != FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER ||
	    !mk->v2_secret.size || !mk->v2_secret.hkdf.hmac_tfm ||
	    ci->ci_context_format != FSCRYPT_V2_CONTEXT_VERSION ||
	    !ci->ci_ctfm ||
	    !fscrypt_v2_default_policy_valid(&ci->ci_v2_policy) ||
	    WARN_ON_ONCE(memcmp(ci->ci_v2_policy.master_key_identifier,
				mk->identifier, FSCRYPT_V2_IDENTIFIER_SIZE)))
		return false;
	return local_publish_inode(inode, ci, mk);
}
#endif

void fscrypt_local_unlink_inode(struct fscrypt_local_inode_ref *ref)
{
	struct fscrypt_local_master_key *mk = ref->mk;

	if (!mk)
		return;
	spin_lock(&mk->inode_lock);
	list_del_init(&ref->link);
	ref->inode = NULL;
	ref->mk = NULL;
	spin_unlock(&mk->inode_lock);
	local_put_activeref(mk);
}

/*
 * Re-add is serialized with removal through the lifecycle mutex and secret
 * write semaphore. Never resurrect an active count that has reached zero.
 * A caller may use normal insertion once the old entry is fully removed.
 * The current owner and user-management paths do not call this helper.
 */
static int local_readd_v1(struct fscrypt_local_master_key *mk,
			  const struct fscrypt_key *secret)
{
	int err = 0;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!secret->size || secret->size > FS_MAX_KEY_SIZE ||
	    secret->size % FS_CRYPTO_BLOCK_SIZE)
		return -EINVAL;
	mutex_lock(&mk->lifecycle_mutex);
	down_write(&mk->secret_sem);
	if (mk->secret.size)
		err = -EEXIST;
	else if (!refcount_inc_not_zero(&mk->active_refs))
		err = -ENOKEY;
	else {
		memcpy(mk->secret.raw, secret->raw, secret->size);
		WRITE_ONCE(mk->secret.size, secret->size);
	}
	up_write(&mk->secret_sem);
	mutex_unlock(&mk->lifecycle_mutex);
	return err;
}

/*
 * Secret ownership lower layer only. Caller holds a structural reference;
 * the independent active reference is released after clearing the secret.
 * Ordinary existing inode owners remain live until their own detach.
 * Caller holds the lifecycle mutex through any subsequent eviction.
 */
static void local_wipe_secret_locked(struct fscrypt_local_master_key *mk)
{
	bool present;

	lockdep_assert_held(&mk->lifecycle_mutex);
	down_write(&mk->secret_sem);
#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
	if (mk->key_type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER) {
		local_clear_claims_locked(mk);
		present = mk->v2_secret.size != 0;
		if (present)
			fscrypt_destroy_v2_secret(&mk->v2_secret);
	} else
#endif
	{
		present = mk->secret.size != 0;
		if (present) {
			memzero_explicit(mk->secret.raw, sizeof(mk->secret.raw));
			mk->secret.mode = 0;
			WRITE_ONCE(mk->secret.size, 0);
		}
	}
	up_write(&mk->secret_sem);
	if (present)
		local_put_activeref(mk);
}

static void local_wipe_secret(struct fscrypt_local_master_key *mk)
{
	mutex_lock(&mk->lifecycle_mutex);
	local_wipe_secret_locked(mk);
	mutex_unlock(&mk->lifecycle_mutex);
}

/*
 * Lazy allocation is for a future mounted-filesystem operation retaining
 * an active SB reference. The table publication owns the initial ref.
 * No table is allocated during mount construction or the current key path.
 */
struct fscrypt_local_keyring *fscrypt_local_sb_get(struct super_block *sb)
{
	struct fscrypt_local_keyring *keyring, *existing;

	keyring = smp_load_acquire(&sb->s_local_master_keys);
	if (keyring)
		return keyring;
	keyring = fscrypt_local_keyring_alloc();
	if (!keyring)
		return NULL;
	existing = cmpxchg(&sb->s_local_master_keys, NULL, keyring);
	if (existing) {
		fscrypt_local_keyring_put(keyring);
		return existing;
	}
	return keyring;
}

/*
 * Called with exclusive s_umount after VFS inode eviction, before put_super.
 * No mounted operation can initiate another lookup or add. Collect held
 * structural references under the bucket lock; then drop that lock before
 * acquiring the individual lifecycle mutex and secret semaphore.
 *
 * The table holds no SB pointer. Remaining deferred callbacks retain their
 * own table refs, so neither the SB nor its final spinlocked free is needed.
 */
void fscrypt_local_sb_shutdown(struct super_block *sb)
{
	struct fscrypt_local_keyring *keyring = sb->s_local_master_keys;
	struct fscrypt_local_master_key *mk, *next;
	unsigned int i;
	LIST_HEAD(keys);

	if (!keyring)
		return;
	sb->s_local_master_keys = NULL;

	spin_lock(&keyring->lock);
	for (i = 0; i < ARRAY_SIZE(keyring->buckets); i++) {
		hlist_for_each_entry(mk, &keyring->buckets[i], node) {
			refcount_inc(&mk->struct_refs);
			list_add(&mk->shutdown_link, &keys);
		}
	}
	spin_unlock(&keyring->lock);

	list_for_each_entry_safe(mk, next, &keys, shutdown_link) {
		list_del_init(&mk->shutdown_link);
		local_wipe_secret(mk);
		/* Normal VFS eviction has released every inode active ref. */
		WARN_ON_ONCE(refcount_read(&mk->active_refs) != 0);
		fscrypt_local_master_key_put(mk);
	}
	fscrypt_local_keyring_put(keyring);
}

/*
 * Mounted V1 management preparation. The existing external ioctl, key
 * permissions and provisioning-key SEARCH checks are not redirected here.
 * All insertion/re-add requests for one local table serialize. V1 already
 * present descriptors are idempotent and never replace the installed bytes.
 */
int fscrypt_local_add_master_key_v1(struct super_block *sb,
				   const u8 *descriptor,
				   const struct fscrypt_key *secret)
{
	struct fscrypt_local_keyring *keyring;
	struct fscrypt_local_master_key *mk;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!sb->s_cop || !secret->size || secret->size > FS_MAX_KEY_SIZE ||
	    secret->size % FS_CRYPTO_BLOCK_SIZE)
		return -EINVAL;
	keyring = fscrypt_local_sb_get(sb);
	if (!keyring)
		return -ENOMEM;
	mutex_lock(&keyring->management_mutex);
	mk = fscrypt_local_find_v1(keyring, descriptor);
	if (mk) {
		err = local_readd_v1(mk, secret);
		fscrypt_local_master_key_put(mk);
		if (err == -EEXIST)
			err = 0;
		/* If the old key is dead its final unlink owns the table lock. */
		if (err != -ENOKEY)
			goto out;
	}
	err = local_add_v1(keyring, descriptor, secret);
out:
	mutex_unlock(&keyring->management_mutex);
	return err;
}

/*
 * The target F2FS may detach ci early in I_SYNC.  Never retain a token
 * across dropping the owner list lock; pin only its inode under i_lock.
 * Re-add cannot repopulate the list until this lifecycle sweep completes.
 */
#define FSCRYPT_LOCAL_EVICT_BATCH 16

static void local_prune_inode_aliases(struct inode *inode)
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

static void local_evict_inodes_locked(struct fscrypt_local_master_key *mk)
{
	struct inode *batch[FSCRYPT_LOCAL_EVICT_BATCH];
	struct fscrypt_local_inode_ref *ref;
	struct inode *inode;
	bool epoch;
	unsigned int nr, scanned, i;

	lockdep_assert_held(&mk->lifecycle_mutex);
	spin_lock(&mk->inode_lock);
	epoch = mk->eviction_epoch = !mk->eviction_epoch;
	spin_unlock(&mk->inode_lock);

	for (;;) {
		nr = 0;
		scanned = 0;
		spin_lock(&mk->inode_lock);
		while (scanned < ARRAY_SIZE(batch) && !list_empty(&mk->inodes)) {
			ref = list_first_entry(&mk->inodes,
					       struct fscrypt_local_inode_ref, link);
			if (ref->eviction_epoch == epoch)
				break;
			/* Visited tokens form a suffix, even as detach removes any. */
			scanned++;
			ref->eviction_epoch = epoch;
			list_move_tail(&ref->link, &mk->inodes);
			inode = ref->inode;
			spin_lock(&inode->i_lock);
			if (!(inode->i_state & (I_FREEING | I_WILL_FREE | I_NEW))) {
				__iget(inode);
				batch[nr++] = inode;
			}
			spin_unlock(&inode->i_lock);
		}
		spin_unlock(&mk->inode_lock);
		if (!scanned)
			break;
		for (i = 0; i < nr; i++) {
			local_prune_inode_aliases(batch[i]);
			iput(batch[i]);
		}
		cond_resched();
	}
}

int fscrypt_local_remove_master_key_v1(struct super_block *sb,
				      const u8 *descriptor, bool *files_busy)
{
	struct fscrypt_local_keyring *keyring;
	struct fscrypt_local_master_key *mk;
	int err = 0;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!sb->s_cop)
		return -EINVAL;
	*files_busy = false;
	keyring = smp_load_acquire(&sb->s_local_master_keys);
	if (!keyring)
		return -ENOKEY;
	mutex_lock(&keyring->management_mutex);
	mk = fscrypt_local_find_v1(keyring, descriptor);
	if (!mk) {
		mutex_unlock(&keyring->management_mutex);
		return -ENOKEY;
	}
	mutex_lock(&mk->lifecycle_mutex);
	mutex_unlock(&keyring->management_mutex);
	local_wipe_secret_locked(mk);
	if (refcount_read(&mk->active_refs)) {
		/* Do not hold the secret semaphore or a spinlock over sync/iput. */
		down_read(&sb->s_umount);
		err = sync_filesystem(sb);
		up_read(&sb->s_umount);
		local_evict_inodes_locked(mk);
	}
	spin_lock(&mk->inode_lock);
	*files_busy = !list_empty(&mk->inodes);
	spin_unlock(&mk->inode_lock);
	mutex_unlock(&mk->lifecycle_mutex);
	fscrypt_local_master_key_put(mk);
	return err;
}

#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
static int local_add_present_v2_claim_locked(struct fscrypt_local_master_key *mk)
{
	int err = -ENOKEY;

	lockdep_assert_held(&mk->lifecycle_mutex);
	lockdep_assert_held(&mk->secret_sem);
	if (mk->v2_secret.size && mk->v2_secret.hkdf.hmac_tfm) {
		err = fscrypt_local_v2_add_claim_locked(mk);
		/* A current-fsuid claim is idempotent, not another quota ticket. */
		if (err == -EEXIST)
			err = 0;
	}
	return err;
}

/*
 * Dormant present-owner claim only. The caller retains its actual
 * initialized private secret (identifier derived from its raw key).
 * The existing secret and its active anchor are never replaced here.
 */
int fscrypt_local_add_present_v2_claim(struct super_block *sb,
				const struct fscrypt_v2_secret *secret)
{
	struct fscrypt_local_keyring *keyring;
	struct fscrypt_local_master_key *mk;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!sb->s_cop || !secret->hkdf.hmac_tfm ||
	    secret->size < FSCRYPT_V2_MIN_RAW_KEY_SIZE ||
	    secret->size > FS_MAX_KEY_SIZE)
		return -EINVAL;
	keyring = smp_load_acquire(&sb->s_local_master_keys);
	if (!keyring)
		return -ENOKEY;
	mutex_lock(&keyring->management_mutex);
	mk = fscrypt_local_find_v2(keyring, secret->identifier);
	if (!mk) {
		mutex_unlock(&keyring->management_mutex);
		return -ENOKEY;
	}
	mutex_lock(&mk->lifecycle_mutex);
	mutex_unlock(&keyring->management_mutex);
	down_write(&mk->secret_sem);

	err = local_add_present_v2_claim_locked(mk);
	up_write(&mk->secret_sem);
	mutex_unlock(&mk->lifecycle_mutex);
	fscrypt_local_master_key_put(mk);
	return err;
}

static int local_readd_v2_secret_locked(struct fscrypt_local_master_key *mk,
					struct fscrypt_v2_secret *secret)
{
	struct fscrypt_local_v2_claim *claim;
	int err;

	lockdep_assert_held(&mk->lifecycle_mutex);
	lockdep_assert_held(&mk->secret_sem);
	err = -EEXIST;
	if (mk->v2_secret.size)
		goto done;
	err = -EINVAL;
	if (WARN_ON_ONCE(mk->v2_secret.hkdf.hmac_tfm ||
			 !list_empty(&mk->v2_claims)))
		goto done;
	claim = local_alloc_v2_claim(mk->identifier);
	if (IS_ERR(claim)) {
		err = PTR_ERR(claim);
		goto done;
	}
	if (!refcount_inc_not_zero(&mk->active_refs)) {
		key_put(claim->quota_key);
		kfree(claim);
		err = -ENOKEY;
		goto done;
	}
	/* The active anchor is secure; finish the owned, non-fallible transfer. */
	mk->v2_secret.hkdf = secret->hkdf;
	memcpy(mk->v2_secret.identifier, secret->identifier,
	       sizeof(mk->v2_secret.identifier));
	list_add(&claim->link, &mk->v2_claims);
	WRITE_ONCE(mk->v2_secret.size, secret->size);
	secret->hkdf.hmac_tfm = NULL;
	secret->size = 0;
	memzero_explicit(secret->identifier, sizeof(secret->identifier));
	err = 0;
done:
	return err;
}

/*
 * Existing incompletely removed V2 owner only. A future authorized
 * caller owns a real initialized private secret. The provisional quota
 * ticket is not linked before the active reference is acquired. No
 * zero-to-one resurrection, new-object fallback or user dispatch.
 */
int fscrypt_local_readd_v2_secret(struct super_block *sb,
				 struct fscrypt_v2_secret *secret)
{
	struct fscrypt_local_keyring *keyring;
	struct fscrypt_local_master_key *mk;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!sb->s_cop || !secret->hkdf.hmac_tfm ||
	    secret->size < FSCRYPT_V2_MIN_RAW_KEY_SIZE ||
	    secret->size > FS_MAX_KEY_SIZE)
		return -EINVAL;
	keyring = smp_load_acquire(&sb->s_local_master_keys);
	if (!keyring)
		return -ENOKEY;
	mutex_lock(&keyring->management_mutex);
	mk = fscrypt_local_find_v2(keyring, secret->identifier);
	if (!mk) {
		mutex_unlock(&keyring->management_mutex);
		return -ENOKEY;
	}
	mutex_lock(&mk->lifecycle_mutex);
	mutex_unlock(&keyring->management_mutex);
	down_write(&mk->secret_sem);

	err = local_readd_v2_secret_locked(mk, secret);
	up_write(&mk->secret_sem);
	mutex_unlock(&mk->lifecycle_mutex);
	fscrypt_local_master_key_put(mk);
	return err;
}

/*
 * Dormant unified mounted V2 add manager. The caller pins an active SB
 * and owns a private raw-derived initialized secret. Existing-owner
 * classification and first-claim insertion share the same management
 * serialization: no unlocked state-dependent dispatch or V1 fallback.
 * A present owner retains the proof secret with its caller; a new or
 * incomplete owner takes it on success. No current user/provider caller.
 */
int fscrypt_local_add_v2_secret(struct super_block *sb,
				struct fscrypt_v2_secret *secret)
{
	struct fscrypt_local_keyring *keyring;
	struct fscrypt_local_master_key *mk;
	struct fscrypt_local_v2_claim *claim;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!sb->s_cop || !secret->hkdf.hmac_tfm ||
	    secret->size < FSCRYPT_V2_MIN_RAW_KEY_SIZE ||
	    secret->size > FS_MAX_KEY_SIZE)
		return -EINVAL;
	keyring = fscrypt_local_sb_get(sb);
	if (!keyring)
		return -ENOMEM;

	mutex_lock(&keyring->management_mutex);
	mk = fscrypt_local_find_v2(keyring, secret->identifier);
	if (mk) {
		mutex_lock(&mk->lifecycle_mutex);
		down_write(&mk->secret_sem);
		if (mk->v2_secret.size)
			err = local_add_present_v2_claim_locked(mk);
		else
			err = local_readd_v2_secret_locked(mk, secret);
		up_write(&mk->secret_sem);
		mutex_unlock(&mk->lifecycle_mutex);
		fscrypt_local_master_key_put(mk);
		/* No implicit insertion after an existing owner failed to re-add. */
		goto out;
	}

	claim = local_alloc_v2_claim(secret->identifier);
	if (IS_ERR(claim)) {
		err = PTR_ERR(claim);
		goto out;
	}
	err = local_insert_v2_secret_locked(keyring, secret, claim);
	if (err) {
		key_put(claim->quota_key);
		kfree(claim);
	}
out:
	mutex_unlock(&keyring->management_mutex);
	return err;
}

#endif

#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
/*
 * Dormant private own-claim removal. Until the actual user management
 * contract is integrated, require CAP_SYS_ADMIN as well as a real claim
 * by current_fsuid(). Even a privileged caller cannot clear other claims
 * through this helper. No filesystem/ioctl caller selects it.
 */
int fscrypt_local_remove_own_claim_v2(struct super_block *sb,
				     const u8 *identifier, bool *files_busy)
{
	struct fscrypt_local_keyring *keyring;
	struct fscrypt_local_master_key *mk;
	bool removed_secret = false;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!sb->s_cop)
		return -EINVAL;
	*files_busy = false;
	keyring = smp_load_acquire(&sb->s_local_master_keys);
	if (!keyring)
		return -ENOKEY;
	mutex_lock(&keyring->management_mutex);
	mk = fscrypt_local_find_v2(keyring, identifier);
	if (!mk) {
		mutex_unlock(&keyring->management_mutex);
		return -ENOKEY;
	}
	mutex_lock(&mk->lifecycle_mutex);
	mutex_unlock(&keyring->management_mutex);

	down_write(&mk->secret_sem);
	err = fscrypt_local_v2_remove_claim_locked(mk);
	if (!err && list_empty(&mk->v2_claims) && mk->v2_secret.size) {
		fscrypt_destroy_v2_secret(&mk->v2_secret);
		removed_secret = true;
	}
	up_write(&mk->secret_sem);

	if (removed_secret) {
		/* The structural lookup keeps mk alive through final unlink. */
		local_put_activeref(mk);
		if (refcount_read(&mk->active_refs)) {
			down_read(&sb->s_umount);
			err = sync_filesystem(sb);
			up_read(&sb->s_umount);
			local_evict_inodes_locked(mk);
		}
		spin_lock(&mk->inode_lock);
		*files_busy = !list_empty(&mk->inodes);
		spin_unlock(&mk->inode_lock);
	}
	mutex_unlock(&mk->lifecycle_mutex);
	fscrypt_local_master_key_put(mk);
	return err;
}
/*
 * Dormant narrower policy authority prerequisite. Do not select a
 * provider or authorize a context mutation here. The future caller
 * holds inode_lock, as the real policy setter does.
 */
int fscrypt_local_verify_v2_policy_owner(struct inode *inode,
					const struct fscrypt_v2_policy *policy)
{
	struct super_block *sb = inode->i_sb;
	struct fscrypt_local_keyring *keyring;
	struct fscrypt_local_master_key *mk;
	int err = -ENOKEY;

	lockdep_assert_held(&inode->i_mutex);
	if (!capable(CAP_SYS_ADMIN) || !inode_owner_or_capable(inode))
		return -EACCES;
	if (!sb->s_cop || !fscrypt_v2_default_policy_valid(policy))
		return -EINVAL;
	if (!S_ISDIR(inode->i_mode))
		return -ENOTDIR;
	if (IS_DEADDIR(inode))
		return -ENOENT;
	keyring = smp_load_acquire(&sb->s_local_master_keys);
	if (!keyring)
		return -ENOKEY;
	mk = fscrypt_local_find_v2(keyring, policy->master_key_identifier);
	if (!mk)
		return -ENOKEY;

	/*
	 * Own-claim and present-secret snapshot only, under secret_sem.
	 * Do not wait on lifecycle_mutex while holding inode_lock: removal
	 * retains lifecycle_mutex through ordinary sync/eviction. Unlike
	 * status, this helper does not inspect the active-anchor count.
	 */
	down_read(&mk->secret_sem);
	if (mk->v2_secret.size && mk->v2_secret.hkdf.hmac_tfm &&
	    fscrypt_local_v2_has_claim_locked(mk))
		err = 0;
	up_read(&mk->secret_sem);
	fscrypt_local_master_key_put(mk);
	return err;
}

/*
 * Private current-UID/status snapshot. Retain the stricter management
 * gate until the actual filesystem and user-facing LSM contract exists.
 * No table allocation, provider change, or user ioctl is performed here.
 */
int fscrypt_local_get_v2_status(struct super_block *sb, const u8 *identifier,
			       struct fscrypt_local_v2_status *status)
{
	struct fscrypt_local_v2_status result = {
		.status = FSCRYPT_KEY_STATUS_ABSENT,
	};
	struct fscrypt_local_keyring *keyring;
	struct fscrypt_local_master_key *mk;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!sb->s_cop)
		return -EINVAL;
	keyring = smp_load_acquire(&sb->s_local_master_keys);
	if (!keyring)
		goto out;
	mutex_lock(&keyring->management_mutex);
	mk = fscrypt_local_find_v2(keyring, identifier);
	if (mk) {
		/*
		 * Last-claim removal drops the secret active anchor after
		 * releasing secret_sem, but within lifecycle_mutex. Observe
		 * both fields only after that lifecycle transition finishes.
		 */
		mutex_lock(&mk->lifecycle_mutex);
		down_read(&mk->secret_sem);
		if (mk->v2_secret.size) {
			result.status = FSCRYPT_KEY_STATUS_PRESENT;
			result.user_count = fscrypt_local_v2_claim_count_locked(mk);
			if (fscrypt_local_v2_has_claim_locked(mk))
				result.status_flags = FSCRYPT_KEY_STATUS_FLAG_ADDED_BY_SELF;
		} else if (refcount_read(&mk->active_refs)) {
			result.status = FSCRYPT_KEY_STATUS_INCOMPLETELY_REMOVED;
		}
		up_read(&mk->secret_sem);
		mutex_unlock(&mk->lifecycle_mutex);
		fscrypt_local_master_key_put(mk);
	}
	mutex_unlock(&keyring->management_mutex);
out:
	*status = result;
	return 0;
}

#endif

int fscrypt_local_get_master_key_status_v1(struct super_block *sb,
					  const u8 *descriptor,
					  enum fscrypt_v1_key_status *status)
{
	struct fscrypt_local_keyring *keyring;
	struct fscrypt_local_master_key *mk;

	/*
	 * Privileged internal management observer, not the existing status
	 * ioctl or its final file/LSM access contract.
	 */
	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!sb->s_cop)
		return -EINVAL;
	*status = FSCRYPT_V1_KEY_ABSENT;
	keyring = smp_load_acquire(&sb->s_local_master_keys);
	if (!keyring)
		return 0;
	mutex_lock(&keyring->management_mutex);
	mk = fscrypt_local_find_v1(keyring, descriptor);
	if (mk) {
		down_read(&mk->secret_sem);
		if (mk->secret.size)
			*status = FSCRYPT_V1_KEY_PRESENT;
		else if (refcount_read(&mk->active_refs))
			*status = FSCRYPT_V1_KEY_INCOMPLETELY_REMOVED;
		up_read(&mk->secret_sem);
		fscrypt_local_master_key_put(mk);
	}
	mutex_unlock(&keyring->management_mutex);
	return 0;
}
