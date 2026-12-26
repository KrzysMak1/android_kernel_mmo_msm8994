/*
 * fscrypt_private.h
 *
 * Copyright (C) 2015, Google, Inc.
 *
 * This contains encryption key functions.
 *
 * Written by Michael Halcrow, Ildar Muslukhov, and Uday Savagaonkar, 2015.
 */

#ifndef _FSCRYPT_PRIVATE_H
#define _FSCRYPT_PRIVATE_H

#include <linux/fscrypt_supp.h>
#include <crypto/hash.h>

/* Encryption parameters */
#define FS_IV_SIZE			16
#define FS_AES_128_ECB_KEY_SIZE		16
#define FS_AES_128_CBC_KEY_SIZE		16
#define FS_AES_128_CTS_KEY_SIZE		16
#define FS_AES_256_GCM_KEY_SIZE		32
#define FS_AES_256_CBC_KEY_SIZE		32
#define FS_AES_256_CTS_KEY_SIZE		32
#define FS_AES_256_XTS_KEY_SIZE		64

#define FS_KEY_DERIVATION_NONCE_SIZE		16

/**
 * Encryption context for inode
 *
 * Protector format:
 *  1 byte: Protector format (1 = this version)
 *  1 byte: File contents encryption mode
 *  1 byte: File names encryption mode
 *  1 byte: Flags
 *  8 bytes: Master Key descriptor
 *  16 bytes: Encryption Key derivation nonce
 */
struct fscrypt_context {
	u8 format;
	u8 contents_encryption_mode;
	u8 filenames_encryption_mode;
	u8 flags;
	u8 master_key_descriptor[FS_KEY_DESCRIPTOR_SIZE];
	u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE];
} __packed;

#define FS_ENCRYPTION_CONTEXT_FORMAT_V1		1

#ifdef CONFIG_FS_ENCRYPTION_MASTER_KEY_OWNER
#include <linux/refcount.h>
struct fscrypt_master_key {
	struct fscrypt_key mk_secret;
	struct rw_semaphore mk_secret_sem;
	struct mutex mk_lifecycle_mutex; /* serialize add / remove / eviction */
	refcount_t mk_refcount; /* one for the present secret, one per inode */
	struct list_head mk_decrypted_inodes;
	spinlock_t mk_decrypted_inodes_lock;
	bool mk_eviction_epoch;
};
#endif

#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
struct fscrypt_local_master_key;
/* Embedded in one actual fscrypt_info; list readers hold mk->inode_lock. */
struct fscrypt_local_inode_ref {
	struct fscrypt_local_master_key *mk;
	struct inode *inode;
	struct list_head link;
	bool eviction_epoch;
};
#endif

#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
/*
 * Private exact V2 policy/context layouts for the default per-file KDF
 * subset. Merely defining the format does not admit a policy or expose
 * any user API. The V1 on-disk context stays unchanged.
 */
#define FSCRYPT_V2_POLICY_VERSION 2
#define FSCRYPT_V2_CONTEXT_VERSION 2
#define FSCRYPT_V2_PAD_MASK 0x03
#define FSCRYPT_V2_IDENTIFIER_SIZE 16

struct fscrypt_v2_policy {
	u8 version;
	u8 contents_encryption_mode;
	u8 filenames_encryption_mode;
	u8 flags;
	u8 __reserved[4];
	u8 master_key_identifier[FSCRYPT_V2_IDENTIFIER_SIZE];
};

struct fscrypt_v2_context {
	u8 version;
	u8 contents_encryption_mode;
	u8 filenames_encryption_mode;
	u8 flags;
	u8 __reserved[4];
	u8 master_key_identifier[FSCRYPT_V2_IDENTIFIER_SIZE];
	u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE];
};

#endif

/*
 * A pointer to this structure is stored in the file system's in-core
 * representation of an inode.
 */
struct fscrypt_info {
	u8 ci_data_mode;
	u8 ci_filename_mode;
	u8 ci_flags;
	struct crypto_ablkcipher *ci_ctfm;
	struct crypto_cipher *ci_essiv_tfm;
	u8 ci_master_key[FS_KEY_DESCRIPTOR_SIZE];
#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
	/* Immutable identity of a fully prepared, private V2 ci. */
	u8 ci_context_format;
	struct fscrypt_v2_policy ci_v2_policy;
	u8 ci_v2_nonce[FS_KEY_DERIVATION_NONCE_SIZE];
#endif
#ifdef CONFIG_FS_ENCRYPTION_MASTER_KEY_OWNER
	struct key *ci_master_key_owner;
	struct list_head ci_master_key_link;
	struct inode *ci_inode;
	bool ci_eviction_epoch;
#endif
#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
	struct fscrypt_local_inode_ref ci_local_ref;
#endif
};

#ifdef CONFIG_FS_ENCRYPTION_MASTER_KEY_OWNER
int __init fscrypt_init_keyring(void);
struct key *fscrypt_find_master_key(struct super_block *, const u8 *);
int fscrypt_add_master_key_v1(struct super_block *, const u8 *,
			     const struct fscrypt_key *);
bool fscrypt_publish_master_key(struct inode *, struct fscrypt_info *,
				struct key *);
void fscrypt_put_master_key(struct fscrypt_info *);
int fscrypt_add_master_key_v1_by_id(struct super_block *, const u8 *, u32);
int __init fscrypt_init_provisioning_keyring_v1(void);
int fscrypt_remove_master_key_v1(struct super_block *, const u8 *, bool *);
enum fscrypt_v1_key_status {
	FSCRYPT_V1_KEY_ABSENT,
	FSCRYPT_V1_KEY_PRESENT,
	FSCRYPT_V1_KEY_INCOMPLETELY_REMOVED,
};
int fscrypt_get_master_key_status_v1(struct super_block *, const u8 *,
				    enum fscrypt_v1_key_status *);
int fscrypt_ioctl_add_key_v1(struct file *, void __user *);
int fscrypt_ioctl_remove_key_v1(struct file *, void __user *);
int fscrypt_ioctl_remove_key_all_users_v1(struct file *, void __user *);
int fscrypt_ioctl_get_key_status_v1(struct file *, void __user *);
#endif

typedef enum {
	FS_DECRYPT = 0,
	FS_ENCRYPT,
} fscrypt_direction_t;

#define FS_CTX_REQUIRES_FREE_ENCRYPT_FL		0x00000001
#define FS_CTX_HAS_BOUNCE_BUFFER_FL		0x00000002

struct fscrypt_completion_result {
	struct completion completion;
	int res;
};

#define DECLARE_FS_COMPLETION_RESULT(ecr) \
	struct fscrypt_completion_result ecr = { \
		COMPLETION_INITIALIZER_ONSTACK((ecr).completion), 0 }

static inline const struct user_key_payload *user_key_payload(const struct key *key)
{
	return (struct user_key_payload *)rcu_dereference_key(key);
}

/* bio stuffs */
#define REQ_OP_READ	READ
#define REQ_OP_WRITE	WRITE
#define bio_op(bio)	((bio)->bi_rw & 1)

static inline void bio_set_op_attrs(struct bio *bio, unsigned op,
		unsigned op_flags)
{
	bio->bi_rw = op | op_flags;
}

static inline bool d_is_negative(const struct dentry *dentry)
{
	return (dentry->d_inode == NULL);
}

#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
struct fscrypt_hkdf {
	struct crypto_shash *hmac_tfm;
};

#define HKDF_CONTEXT_KEY_IDENTIFIER	1
#define HKDF_CONTEXT_PER_FILE_ENC_KEY	2
#define HKDF_CONTEXT_DIRECT_KEY		3
#define HKDF_CONTEXT_IV_INO_LBLK_64_KEY	4
#define HKDF_CONTEXT_DIRHASH_KEY		5
#define HKDF_CONTEXT_IV_INO_LBLK_32_KEY	6
#define HKDF_CONTEXT_INODE_HASH_KEY	7

int fscrypt_init_hkdf(struct fscrypt_hkdf *, const u8 *, unsigned int);
int fscrypt_hkdf_expand(const struct fscrypt_hkdf *, u8, const u8 *,
			unsigned int, u8 *, unsigned int);
void fscrypt_destroy_hkdf(struct fscrypt_hkdf *);

bool fscrypt_v2_default_policy_valid(const struct fscrypt_v2_policy *);
int fscrypt_v2_context_from_policy(const struct fscrypt_v2_policy *,
				  const u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE],
				  struct fscrypt_v2_context *);
int fscrypt_v2_policy_from_context(const void *raw, size_t raw_size,
				  struct fscrypt_v2_policy *,
				  u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE]);

/* Dormant counted existing inode xattr read; caller pins inode/SB and
 * retains ordinary filesystem authorization. No policy mutation. */
int fscrypt_v2_read_inode_context(struct inode *, struct fscrypt_v2_context *,
				 struct fscrypt_v2_policy *);
int fscrypt_v2_inode_policy_matches(struct inode *, const struct fscrypt_v2_policy *,
				  bool *matches);

#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
/* Dormant preparation or existing-same-policy witness. No context writes;
 * mount writer/inode lock are released before return. */
struct fscrypt_v2_policy_placement {
	struct fscrypt_v2_context context;
	bool existing;
};
int fscrypt_v2_prepare_policy_placement(struct file *,
				       const struct fscrypt_v2_policy *,
				       struct fscrypt_v2_policy_placement *);
/* Dormant privileged child context preparation, no writes. Caller owns
 * active SB/inodes and holds parent inode_lock; child remains I_NEW. */
int fscrypt_v2_prepare_inherited_context(struct inode *, struct inode *,
					struct fscrypt_v2_context *);
#endif

/*
 * Private quota-backed V2 claim-ticket prerequisite. Do not initialize
 * its key type until the complete per-user claim owner is integrated.
 * Allocation returns an unlinked, held key; it grants no master access.
 */
int __init fscrypt_init_v2_claim_type(void);
struct key *fscrypt_alloc_v2_claim(const u8 identifier[FSCRYPT_V2_IDENTIFIER_SIZE]);

/*
 * Private policy identity helpers. Compare complete validated policies,
 * never per-file nonces, and never fall back to V1 identity.
 */
bool fscrypt_v2_default_policies_equal(const struct fscrypt_v2_policy *,
				       const struct fscrypt_v2_policy *);
bool fscrypt_v2_policy_matches_context(const struct fscrypt_v2_policy *,
				       const void *raw, size_t raw_size);
bool fscrypt_v2_default_contexts_equal(const void *left, size_t left_size,
				       const void *right, size_t right_size);

/*
 * Dormant private inode identity preparation. Does not set up a cipher,
 * attach a master key, publish ci or select a provider.
 */
int fscrypt_v2_init_inode_identity(struct fscrypt_info *ci,
				   const void *raw, size_t raw_size);
bool fscrypt_v2_inode_identities_equal(const struct fscrypt_info *,
				       const struct fscrypt_info *);
bool fscrypt_v2_inode_identity_matches_context(const struct fscrypt_info *,
					       const void *raw, size_t raw_size);

/* Only the normal raw V2 master-key and per-file derivation lower layer. */
#define FSCRYPT_V2_MIN_RAW_KEY_SIZE 16

struct fscrypt_v2_secret {
	struct fscrypt_hkdf hkdf;
	unsigned int size;
	u8 identifier[FSCRYPT_V2_IDENTIFIER_SIZE];
};

struct fscrypt_v2_derived_key {
	unsigned int size;
	u8 raw[FS_MAX_KEY_SIZE];
};

/* Caller owns a zero-initialized secret and a mutable private raw input. */
int fscrypt_init_v2_secret(struct fscrypt_v2_secret *secret,
			  struct fscrypt_key *raw);
/* Dormant V2 typed provisioning checks; current registered type is V1. */
int fscrypt_validate_v2_provisioning_payload(const void *payload, size_t len);
int fscrypt_prepare_v2_provisioning_key(u32 key_id,
				       struct fscrypt_v2_secret *secret);
void fscrypt_destroy_v2_secret(struct fscrypt_v2_secret *secret);
/* Default per-file nonce only; caller holds active secret ownership. */
int fscrypt_derive_v2_per_file_key(const struct fscrypt_v2_secret *secret,
				  u8 mode,
				  const u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE],
				  struct fscrypt_v2_derived_key *derived);
#endif

/* crypto.c */
extern int fscrypt_initialize(unsigned int cop_flags);
extern struct workqueue_struct *fscrypt_read_workqueue;
extern int fscrypt_do_page_crypto(const struct inode *inode,
				  fscrypt_direction_t rw, u64 lblk_num,
				  struct page *src_page,
				  struct page *dest_page,
				  unsigned int len, unsigned int offs,
				  gfp_t gfp_flags);
extern struct page *fscrypt_alloc_bounce_page(struct fscrypt_ctx *ctx,
					      gfp_t gfp_flags);

/* keyinfo.c */
extern void __exit fscrypt_essiv_cleanup(void);

#endif /* _FSCRYPT_PRIVATE_H */
