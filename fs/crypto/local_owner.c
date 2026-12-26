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
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/rculist.h>
#include <asm/unaligned.h>
#include "local_owner.h"

struct fscrypt_local_keyring *fscrypt_local_keyring_alloc(void)
{
	struct fscrypt_local_keyring *keyring;
	unsigned int i;

	keyring = kzalloc(sizeof(*keyring), GFP_KERNEL);
	if (!keyring)
		return NULL;
	spin_lock_init(&keyring->lock);
	refcount_set(&keyring->refs, 1);
	for (i = 0; i < ARRAY_SIZE(keyring->buckets); i++)
		INIT_HLIST_HEAD(&keyring->buckets[i]);
	return keyring;
}

/*
 * Table references pin the table independently of temporary master-key
 * structural references, even after an entry has been removed. The future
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

	if (!refcount_dec_and_test(&mk->active_refs))
		return;

	/* No secret or inode can still own the key at this point. */
	WARN_ON_ONCE(mk->secret.size);
	WARN_ON_ONCE(!list_empty(&mk->inodes));
	spin_lock(&keyring->lock);
	hlist_del_rcu(&mk->node);
	spin_unlock(&keyring->lock);

	/* Drop the structural anchor associated with the active references. */
	fscrypt_local_master_key_put(mk);
}

/*
 * The V1 descriptor and raw secret have a privileged management contract.
 * This standalone lower layer accepts a newly allocated descriptor only.
 * Re-add/eviction and actual filesystem owner selection are separate stages.
 */
int fscrypt_local_add_v1(struct fscrypt_local_keyring *keyring,
			 const u8 *descriptor, const struct fscrypt_key *secret)
{
	struct fscrypt_local_master_key *mk, *existing;
	struct hlist_head *bucket;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (!secret->size || secret->size > FS_MAX_KEY_SIZE ||
	    secret->size % FS_CRYPTO_BLOCK_SIZE)
		return -EINVAL;
	mk = kzalloc(sizeof(*mk), GFP_KERNEL);
	if (!mk)
		return -ENOMEM;
	mk->keyring = keyring;
	memcpy(mk->descriptor, descriptor, sizeof(mk->descriptor));
	memcpy(mk->secret.raw, secret->raw, secret->size);
	mk->secret.size = secret->size;
	init_rwsem(&mk->secret_sem);
	mutex_init(&mk->lifecycle_mutex);
	spin_lock_init(&mk->inode_lock);
	INIT_LIST_HEAD(&mk->inodes);
	INIT_HLIST_NODE(&mk->node);
	refcount_set(&mk->struct_refs, 1);
	refcount_set(&mk->active_refs, 1);

	bucket = local_bucket(keyring, descriptor);
	spin_lock(&keyring->lock);
	hlist_for_each_entry(existing, bucket, node) {
		if (!memcmp(existing->descriptor, descriptor,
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
		if (!memcmp(mk->descriptor, descriptor, FS_KEY_DESCRIPTOR_SIZE) &&
		    refcount_inc_not_zero(&mk->struct_refs))
			goto out;
	}
	mk = NULL;
out:
	rcu_read_unlock();
	return mk;
}

/*
 * Secret read locking lets a future inode publication hold an active
 * reference before dropping its temporary lookup ref. The caller owns a
 * private, initialized token until publication completes.
 */
bool fscrypt_local_link_inode_locked(struct fscrypt_local_master_key *mk,
				      struct fscrypt_local_inode_ref *ref)
{
	if (!mk->secret.size || WARN_ON_ONCE(ref->mk || !list_empty(&ref->link)))
		return false;
	refcount_inc(&mk->active_refs);
	spin_lock(&mk->inode_lock);
	ref->mk = mk;
	list_add(&ref->link, &mk->inodes);
	spin_unlock(&mk->inode_lock);
	return true;
}

void fscrypt_local_unlink_inode(struct fscrypt_local_inode_ref *ref)
{
	struct fscrypt_local_master_key *mk = ref->mk;

	if (!mk)
		return;
	spin_lock(&mk->inode_lock);
	list_del_init(&ref->link);
	ref->mk = NULL;
	spin_unlock(&mk->inode_lock);
	local_put_activeref(mk);
}

/*
 * Secret ownership lower layer only. Caller holds a structural reference;
 * the independent active reference is released after clearing the secret.
 * Ordinary existing inode owners remain live until their own detach.
 * Actual inode eviction and re-add serialization will be integrated later.
 */
int fscrypt_local_wipe_secret_v1(struct fscrypt_local_master_key *mk)
{
	bool present;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	mutex_lock(&mk->lifecycle_mutex);
	down_write(&mk->secret_sem);
	present = mk->secret.size != 0;
	if (present)
		memzero_explicit(&mk->secret, sizeof(mk->secret));
	up_write(&mk->secret_sem);
	if (present)
		local_put_activeref(mk);
	mutex_unlock(&mk->lifecycle_mutex);
	return 0;
}
