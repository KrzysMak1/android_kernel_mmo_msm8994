/*
 * fs-verity internals
 *
 * Copyright 2019 Google LLC
 */
#ifndef _FSVERITY_PRIVATE_H
#define _FSVERITY_PRIVATE_H

#define pr_fmt(fmt) "fs-verity: " fmt

#include <linux/fsverity.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <crypto/hash.h>
#include <crypto/sha.h>

#define FS_VERITY_MAX_LEVELS		8
#define FS_VERITY_MAX_DIGEST_SIZE	SHA512_DIGEST_SIZE
#define FS_VERITY_MAX_SALT_SIZE		32
#define FS_VERITY_MAX_DESCRIPTOR_SIZE	16384

/* The on-disk descriptor, followed by an optional signature */
struct fsverity_descriptor {
	__u8 version;		/* must be 1 */
	__u8 hash_algorithm;
	__u8 log_blocksize;
	__u8 salt_size;
	__le32 sig_size;
	__le64 data_size;
	__u8 root_hash[64];
	__u8 salt[32];
	__u8 __reserved[144];
	__u8 signature[];
};

struct fsverity_hash_alg {
	struct crypto_shash *tfm;	/* allocated on first use */
	const char *name;
	unsigned int digest_size;
	unsigned int block_size;
};

struct merkle_tree_params {
	struct fsverity_hash_alg *hash_alg;
	u8 salt[SHA512_BLOCK_SIZE];	/* padded to the hash block size */
	unsigned int salt_size;		/* padded size, 0 without a salt */
	unsigned int digest_size;
	unsigned int block_size;	/* == PAGE_SIZE */
	unsigned int hashes_per_block;
	unsigned int log_arity;
	unsigned int num_levels;
	u64 tree_size;
	/* first block of each level; level 0 hashes the data */
	u64 level_start[FS_VERITY_MAX_LEVELS];
};

/* Cached in inode->i_verity_info */
struct fsverity_info {
	struct merkle_tree_params tree_params;
	u8 root_hash[FS_VERITY_MAX_DIGEST_SIZE];
	u8 measurement[FS_VERITY_MAX_DIGEST_SIZE];
};

/* open.c */
struct fsverity_hash_alg *fsverity_get_hash_alg(unsigned int num);
int fsverity_hash_block(const struct merkle_tree_params *params,
			const void *data, u8 *out);
int fsverity_hash_page(const struct merkle_tree_params *params,
		       struct page *page, u8 *out);
int fsverity_hash_buffer(struct fsverity_hash_alg *alg, const void *data,
			 size_t size, u8 *out);
int fsverity_init_merkle_tree_params(struct merkle_tree_params *params,
				     unsigned int hash_algorithm,
				     unsigned int log_blocksize,
				     const u8 *salt, size_t salt_size,
				     u64 data_size);
struct fsverity_info *fsverity_create_info(const struct inode *inode,
					   void *desc, size_t desc_size);
void fsverity_set_info(struct inode *inode, struct fsverity_info *vi);
int fsverity_ensure_info(struct inode *inode);

#endif /* _FSVERITY_PRIVATE_H */
