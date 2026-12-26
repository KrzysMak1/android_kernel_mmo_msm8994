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
	spinlock_t lock; /* protects buckets and final active unlink */
	struct mutex management_mutex; /* serialize new descriptor insertion */
	refcount_t refs; /* mount owner plus each master key object */
	struct hlist_head buckets[FSCRYPT_LOCAL_KEY_BUCKETS];
};

struct fscrypt_local_master_key {
	struct fscrypt_local_keyring *keyring;
	struct hlist_node node;
	struct rcu_head rcu;
	u8 key_type; /* immutable FSCRYPT_KEY_SPEC_TYPE_* */
	u8 descriptor[FS_KEY_DESCRIPTOR_SIZE];
	struct fscrypt_key secret;
#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
	u8 identifier[FSCRYPT_V2_IDENTIFIER_SIZE]; /* immutable lookup identity */
	struct fscrypt_v2_secret v2_secret;
	struct list_head v2_claims; /* protected by secret_sem */
#endif
	struct rw_semaphore secret_sem;
	struct mutex lifecycle_mutex;
	refcount_t struct_refs; /* active anchor plus temporary lookups */
	refcount_t active_refs; /* present secret plus linked inode owners */
	spinlock_t inode_lock;
	struct list_head inodes;
	bool eviction_epoch;
	struct list_head shutdown_link; /* private to final SB shutdown */
};

static inline void fscrypt_local_inode_ref_init(struct fscrypt_local_inode_ref *ref)
{
	ref->mk = NULL;
	ref->inode = NULL;
	ref->eviction_epoch = false;
	INIT_LIST_HEAD(&ref->link);
}

/* Caller pins an active mounted superblock for the entire operation. */
struct fscrypt_local_keyring *
fscrypt_local_sb_get(struct super_block *sb);

/*
 * Dormant mounted V1 management lower layer. These privileged internal
 * helpers are not the current ioctl provider; the status helper is not
 * the final userspace contract. Caller pins SB and does not hold s_umount.
 */
int fscrypt_local_add_master_key_v1(struct super_block *sb,
				   const u8 *descriptor,
				   const struct fscrypt_key *secret);
int fscrypt_local_add_master_key_v1_by_id(struct super_block *sb,
					 const u8 *descriptor, u32 key_id);
int fscrypt_local_remove_master_key_v1(struct super_block *sb,
				     const u8 *descriptor, bool *files_busy);
int fscrypt_local_get_master_key_status_v1(struct super_block *sb,
					  const u8 *descriptor,
					  enum fscrypt_v1_key_status *status);

/* Caller retains a live table owner for the entire lookup/add operation. */
struct fscrypt_local_keyring *fscrypt_local_keyring_alloc(void);
void fscrypt_local_keyring_put(struct fscrypt_local_keyring *keyring);
struct fscrypt_local_master_key *
fscrypt_local_find_v1(struct fscrypt_local_keyring *keyring, const u8 *descriptor);
void fscrypt_local_master_key_put(struct fscrypt_local_master_key *mk);

#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
/*
 * Internal privileged new-object insertion only; no V2 user claims,
 * re-add, inode attachment or key management dispatch. Caller pins the
 * table. The initialized private secret transfers only on success.
 */
int fscrypt_local_insert_v2_secret(struct fscrypt_local_keyring *keyring,
				   struct fscrypt_v2_secret *secret);
/* Dormant new owner and first real current-fsuid claim transfer together,
 * after CAP_SYS_ADMIN; caller pins mounted SB and retains secret on error. */
int fscrypt_local_insert_v2_secret_with_claim(struct super_block *sb,
				      struct fscrypt_v2_secret *secret);
struct fscrypt_local_master_key *
fscrypt_local_find_v2(struct fscrypt_local_keyring *keyring, const u8 *identifier);

/*
 * Pure claim bookkeeping for an already authorized future V2 operation.
 * Caller holds a structural ref and secret_sem (write for add/remove).
 * No secret activation/removal, inode access or user authorization is
 * granted here. There are no current call sites.
 */
bool fscrypt_local_v2_has_claim_locked(struct fscrypt_local_master_key *mk);
unsigned int fscrypt_local_v2_claim_count_locked(struct fscrypt_local_master_key *mk);
int fscrypt_local_v2_add_claim_locked(struct fscrypt_local_master_key *mk);
int fscrypt_local_v2_remove_claim_locked(struct fscrypt_local_master_key *mk);
/*
 * Dormant privileged own-claim removal; current_fsuid must own a real
 * claim. Pins SB, caller does not hold s_umount. No all-users operation,
 * user dispatch, or re-add. files_busy describes last-claim eviction.
 */
int fscrypt_local_remove_own_claim_v2(struct super_block *sb,
				     const u8 *identifier, bool *files_busy);
/*
 * Private policy owner/own-claim snapshot only. Caller pins SB and inode
 * and holds inode_lock. Mount write, empty-dir and context operations
 * remain the future outer policy path's responsibility.
 */
int fscrypt_local_verify_v2_policy_owner(struct inode *inode,
					const struct fscrypt_v2_policy *policy);
/* Private privileged status snapshot only, not the user ioctl contract. */
struct fscrypt_local_v2_status {
	u32 status;
	u32 status_flags;
	u32 user_count;
};
int fscrypt_local_get_v2_status(struct super_block *sb, const u8 *identifier,
			       struct fscrypt_local_v2_status *status);
/* Dormant privileged present-owner own claim; input secret stays private
 * with the caller, no secret replacement or user dispatch. */
int fscrypt_local_add_present_v2_claim(struct super_block *sb,
				const struct fscrypt_v2_secret *secret);
/* Dormant unified add; caller pins SB and owns the initialized private
 * raw-derived secret. New/incomplete transfer on success; present retains. */
int fscrypt_local_add_v2_secret(struct super_block *sb,
				struct fscrypt_v2_secret *secret);
/* Dormant privileged re-add of existing incomplete owner; transfer only
 * on success, real current-fsuid quota. No fallback or user dispatch. */
int fscrypt_local_readd_v2_secret(struct super_block *sb,
				 struct fscrypt_v2_secret *secret);
#endif

#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
/*
 * Private, unpublished V2 ci preparation. The future caller retains
 * active SB/inode ownership and the actual file authorization contract.
 * On success this owns the ci and a structural key ref plus secret read
 * semaphore until discard or private publication in the same thread.
 * Preparation alone acquires no active inode ref and performs no CAS.
 */
struct fscrypt_local_v2_prepared {
	struct fscrypt_info *ci;
	struct fscrypt_local_master_key *mk;
};
int fscrypt_local_prepare_v2_inode(struct inode *inode,
				   const void *raw_context, size_t raw_size,
				   struct fscrypt_local_v2_prepared *prepared);
void fscrypt_local_discard_v2_inode(struct fscrypt_local_v2_prepared *prepared);
/* Future authorized caller only; consumes prepared on either outcome. */
bool fscrypt_local_publish_prepared_v2_inode(struct inode *inode,
				    struct fscrypt_local_v2_prepared *prepared);
bool fscrypt_local_publish_inode_v2(struct inode *inode, struct fscrypt_info *ci,
				    struct fscrypt_local_master_key *mk);
#endif

/* Internal dormant cipher route; no current filesystem caller. */
int fscrypt_local_get_encryption_info_v1(struct inode *inode);

/*
 * Caller holds a structural ref and the owner's secret read semaphore,
 * and owns the fully prepared, unpublished actual ci. On success the
 * inode owns ci; on failure the private ci remains with the caller.
 */
bool fscrypt_local_publish_inode(struct inode *inode, struct fscrypt_info *ci,
				 struct fscrypt_local_master_key *mk);
/* Caller owns the token exclusively; valid while the active ref exists. */
void fscrypt_local_unlink_inode(struct fscrypt_local_inode_ref *ref);

#endif /* _FSCRYPT_LOCAL_OWNER_H */
