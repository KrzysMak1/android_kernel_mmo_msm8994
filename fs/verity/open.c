/*
 * fs-verity: hash algorithms, descriptors and opening verity files
 *
 * Copyright 2019 Google LLC
 */
#include "fsverity_private.h"

#include <linux/err.h>
#include <linux/log2.h>
#include <linux/module.h>
#include <linux/highmem.h>

static struct fsverity_hash_alg hash_algs[] = {
	[FS_VERITY_HASH_ALG_SHA256] = {
		.name = "sha256",
		.digest_size = SHA256_DIGEST_SIZE,
		.block_size = SHA256_BLOCK_SIZE,
	},
	[FS_VERITY_HASH_ALG_SHA512] = {
		.name = "sha512",
		.digest_size = SHA512_DIGEST_SIZE,
		.block_size = SHA512_BLOCK_SIZE,
	},
};

struct fsverity_hash_alg *fsverity_get_hash_alg(unsigned int num)
{
	struct fsverity_hash_alg *alg;
	struct crypto_shash *tfm;

	if (num >= ARRAY_SIZE(hash_algs) || !hash_algs[num].name)
		return ERR_PTR(-EINVAL);
	alg = &hash_algs[num];
	if (ACCESS_ONCE(alg->tfm))
		return alg;

	tfm = crypto_alloc_shash(alg->name, 0, 0);
	if (IS_ERR(tfm))
		return ERR_CAST(tfm);
	if (WARN_ON(crypto_shash_digestsize(tfm) != alg->digest_size)) {
		crypto_free_shash(tfm);
		return ERR_PTR(-EINVAL);
	}
	if (cmpxchg(&alg->tfm, NULL, tfm) != NULL)
		crypto_free_shash(tfm);
	return alg;
}

static int hash_salted(struct fsverity_hash_alg *alg, const u8 *salt,
		       unsigned int salt_size, const void *data, size_t size,
		       u8 *out)
{
	SHASH_DESC_ON_STACK(desc, alg->tfm);
	int err;

	desc->tfm = alg->tfm;
	desc->flags = 0;

	err = crypto_shash_init(desc);
	if (!err && salt_size)
		err = crypto_shash_update(desc, salt, salt_size);
	if (!err)
		err = crypto_shash_finup(desc, data, size, out);
	return err;
}

/* One data or Merkle tree block, prefixed with the padded salt */
int fsverity_hash_block(const struct merkle_tree_params *params,
			const void *data, u8 *out)
{
	return hash_salted(params->hash_alg, params->salt, params->salt_size,
			   data, params->block_size, out);
}

int fsverity_hash_page(const struct merkle_tree_params *params,
		       struct page *page, u8 *out)
{
	void *addr = kmap(page);
	int err = fsverity_hash_block(params, addr, out);

	kunmap(page);
	return err;
}

int fsverity_hash_buffer(struct fsverity_hash_alg *alg, const void *data,
			 size_t size, u8 *out)
{
	return hash_salted(alg, NULL, 0, data, size, out);
}

int fsverity_init_merkle_tree_params(struct merkle_tree_params *params,
				     unsigned int hash_algorithm,
				     unsigned int log_blocksize,
				     const u8 *salt, size_t salt_size,
				     u64 data_size)
{
	struct fsverity_hash_alg *alg;
	u64 blocks, offset = 0;
	u64 level_blocks[FS_VERITY_MAX_LEVELS];
	int level;

	memset(params, 0, sizeof(*params));

	alg = fsverity_get_hash_alg(hash_algorithm);
	if (IS_ERR(alg))
		return PTR_ERR(alg);
	params->hash_alg = alg;
	params->digest_size = alg->digest_size;

	if (log_blocksize != PAGE_SHIFT || salt_size > FS_VERITY_MAX_SALT_SIZE)
		return -EINVAL;
	params->block_size = 1 << log_blocksize;
	params->hashes_per_block = params->block_size / params->digest_size;
	params->log_arity = ilog2(params->hashes_per_block);
	if (salt_size) {
		params->salt_size = round_up(salt_size, alg->block_size);
		memcpy(params->salt, salt, salt_size);
	}

	blocks = (data_size + params->block_size - 1) >> log_blocksize;
	while (blocks > 1) {
		if (params->num_levels >= FS_VERITY_MAX_LEVELS)
			return -EINVAL;
		blocks = (blocks + params->hashes_per_block - 1) >>
							params->log_arity;
		level_blocks[params->num_levels++] = blocks;
	}
	/* the root level comes first */
	for (level = (int)params->num_levels - 1; level >= 0; level--) {
		params->level_start[level] = offset;
		offset += level_blocks[level];
	}
	params->tree_size = offset << log_blocksize;
	return 0;
}

struct fsverity_info *fsverity_create_info(const struct inode *inode,
					   void *_desc, size_t desc_size)
{
	struct fsverity_descriptor *desc = _desc;
	struct fsverity_info *vi;
	__le32 sig_size;
	int err;

	if (desc_size < sizeof(*desc) || desc->version != 1 ||
	    memchr_inv(desc->__reserved, 0, sizeof(desc->__reserved)) ||
	    le32_to_cpu(desc->sig_size) != desc_size - sizeof(*desc) ||
	    le64_to_cpu(desc->data_size) != i_size_read(inode)) {
		pr_warn("inode %lu: invalid verity descriptor\n", inode->i_ino);
		return ERR_PTR(-EINVAL);
	}

	vi = kzalloc(sizeof(*vi), GFP_NOFS);
	if (!vi)
		return ERR_PTR(-ENOMEM);

	err = fsverity_init_merkle_tree_params(&vi->tree_params,
					       desc->hash_algorithm,
					       desc->log_blocksize,
					       desc->salt, desc->salt_size,
					       i_size_read(inode));
	if (err)
		goto fail;
	memcpy(vi->root_hash, desc->root_hash, vi->tree_params.digest_size);

	/* the measurement covers the descriptor without its signature */
	sig_size = desc->sig_size;
	desc->sig_size = 0;
	err = fsverity_hash_buffer(vi->tree_params.hash_alg, desc,
				   sizeof(*desc), vi->measurement);
	desc->sig_size = sig_size;
	if (err)
		goto fail;
	return vi;
fail:
	kfree(vi);
	return ERR_PTR(err);
}

void fsverity_set_info(struct inode *inode, struct fsverity_info *vi)
{
	/* two openers may race: the loser drops its copy */
	if (cmpxchg(&inode->i_verity_info, NULL, vi) != NULL)
		kfree(vi);
}

int fsverity_ensure_info(struct inode *inode)
{
	const struct fsverity_operations *vops = inode->i_sb->s_vop;
	struct fsverity_info *vi;
	void *desc;
	int size, res;

	if (ACCESS_ONCE(inode->i_verity_info))
		return 0;

	size = vops->get_verity_descriptor(inode, NULL, 0);
	if (size < 0)
		return size;
	if (size < sizeof(struct fsverity_descriptor) ||
	    size > FS_VERITY_MAX_DESCRIPTOR_SIZE)
		return -EINVAL;

	desc = kmalloc(size, GFP_NOFS);
	if (!desc)
		return -ENOMEM;
	res = vops->get_verity_descriptor(inode, desc, size);
	if (res != size) {
		res = res < 0 ? res : -EINVAL;
		goto out;
	}
	vi = fsverity_create_info(inode, desc, size);
	if (IS_ERR(vi)) {
		res = PTR_ERR(vi);
		goto out;
	}
	fsverity_set_info(inode, vi);
	res = 0;
out:
	kfree(desc);
	return res;
}

/*
 * Called by the filesystem when it opens a verity file: it can only be read,
 * and reading needs the tree parameters.
 */
int fsverity_file_open(struct inode *inode, struct file *filp)
{
	if (filp->f_mode & FMODE_WRITE)
		return -EPERM;
	return fsverity_ensure_info(inode);
}
EXPORT_SYMBOL_GPL(fsverity_file_open);

void fsverity_cleanup_inode(struct inode *inode)
{
	kfree(inode->i_verity_info);
	inode->i_verity_info = NULL;
}
EXPORT_SYMBOL_GPL(fsverity_cleanup_inode);

int fsverity_ioctl_measure(struct file *filp, void __user *_uarg)
{
	const struct inode *inode = file_inode(filp);
	struct fsverity_digest __user *uarg = _uarg;
	const struct fsverity_info *vi = inode->i_verity_info;
	struct fsverity_digest arg;

	if (!vi)
		return -ENODATA; /* not a verity file */

	if (get_user(arg.digest_size, &uarg->digest_size))
		return -EFAULT;
	if (arg.digest_size < vi->tree_params.digest_size)
		return -EOVERFLOW;

	memset(&arg, 0, sizeof(arg));
	arg.digest_algorithm = vi->tree_params.hash_alg - hash_algs;
	arg.digest_size = vi->tree_params.digest_size;
	if (copy_to_user(uarg, &arg, sizeof(arg)) ||
	    copy_to_user(uarg->digest, vi->measurement, arg.digest_size))
		return -EFAULT;
	return 0;
}
EXPORT_SYMBOL_GPL(fsverity_ioctl_measure);
