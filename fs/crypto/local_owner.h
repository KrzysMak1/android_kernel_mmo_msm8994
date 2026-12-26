// SPDX-License-Identifier: GPL-2.0
#ifndef _FSCRYPT_LOCAL_OWNER_H
#define _FSCRYPT_LOCAL_OWNER_H

#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/rwsem.h>
#include "fscrypt_private.h"

#define FSCRYPT_LOCAL_KEY_BUCKETS 128

struct fscrypt_local_keyring {
	spinlock_t lock; /* protects buckets, not individual master keys */
	refcount_t refs; /* mount owner plus each master key object */
	struct hlist_head buckets[FSCRYPT_LOCAL_KEY_BUCKETS];
};

struct fscrypt_local_master_key {
	struct fscrypt_local_keyring *keyring;
	struct hlist_node node;
	struct rcu_head rcu;
	u8 descriptor[FS_KEY_DESCRIPTOR_SIZE];
	struct fscrypt_key secret;
	struct rw_semaphore secret_sem;
	struct mutex lifecycle_mutex;
	refcount_t struct_refs; /* active anchor plus temporary lookups */
	refcount_t active_refs; /* present secret plus linked inode owners */
	spinlock_t inode_lock;
	struct list_head inodes;
	struct list_head shutdown_link; /* private to final SB shutdown */
};

/*
 * This is a private token for a future fscrypt_info owner. Its embedding
 * inode and publication lifecycle remain the responsibility of that caller.
 */
struct fscrypt_local_inode_ref {
	struct fscrypt_local_master_key *mk;
	struct list_head link;
};

static inline void fscrypt_local_inode_ref_init(struct fscrypt_local_inode_ref *ref)
{
	ref->mk = NULL;
	INIT_LIST_HEAD(&ref->link);
}

/* Caller pins an active mounted superblock for the entire operation. */
struct fscrypt_local_keyring *
fscrypt_local_sb_get(struct super_block *sb);

/* Caller retains a live table owner for the entire lookup/add operation. */
struct fscrypt_local_keyring *fscrypt_local_keyring_alloc(void);
void fscrypt_local_keyring_put(struct fscrypt_local_keyring *keyring);
int fscrypt_local_add_v1(struct fscrypt_local_keyring *keyring,
			 const u8 *descriptor, const struct fscrypt_key *secret);
struct fscrypt_local_master_key *
fscrypt_local_find_v1(struct fscrypt_local_keyring *keyring, const u8 *descriptor);
void fscrypt_local_master_key_put(struct fscrypt_local_master_key *mk);

/* Caller holds a structural ref and the owner's secret read semaphore. */
bool fscrypt_local_link_inode_locked(struct fscrypt_local_master_key *mk,
				      struct fscrypt_local_inode_ref *ref);
/* Caller owns the token exclusively; valid while the active ref exists. */
void fscrypt_local_unlink_inode(struct fscrypt_local_inode_ref *ref);
/* Caller holds a structural ref. Restores a secret only to a still-live key. */
int fscrypt_local_readd_v1(struct fscrypt_local_master_key *mk,
			  const struct fscrypt_key *secret);
/* Caller holds a structural ref. Secret removal only, not inode eviction. */
int fscrypt_local_wipe_secret_v1(struct fscrypt_local_master_key *mk);

#endif /* _FSCRYPT_LOCAL_OWNER_H */
