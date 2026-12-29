/*
 * fs-verity: FS_IOC_ENABLE_VERITY
 *
 * Copyright 2019 Google LLC
 */
#include "fsverity_private.h"

#include <linux/err.h>
#include <linux/highmem.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/pagemap.h>
#include <linux/sched.h>
#include <linux/uaccess.h>

/* A locked-free, uptodate page of the file, data or Merkle tree */
static struct page *read_for_hashing(struct file *filp, pgoff_t index,
				     bool tree)
{
	struct inode *inode = file_inode(filp);
	struct page *page;

	if (tree)
		return inode->i_sb->s_vop->read_merkle_tree_page(inode, index);

	page = read_mapping_page(inode->i_mapping, index, filp);
	if (!IS_ERR(page) && !PageUptodate(page)) {
		put_page(page);
		page = ERR_PTR(-EIO);
	}
	return page;
}

/* Build the tree level by level and compute the root hash. */
static int build_merkle_tree(struct file *filp,
			     const struct merkle_tree_params *params,
			     u64 data_size, u8 *root_hash)
{
	struct inode *inode = file_inode(filp);
	const struct fsverity_operations *vops = inode->i_sb->s_vop;
	const unsigned int hsize = params->digest_size;
	u64 blocks = (data_size + params->block_size - 1) >> PAGE_SHIFT;
	u8 *pending;
	unsigned int level;
	struct page *page;
	int err = 0;

	/* an empty file has an all-zero root hash */
	memset(root_hash, 0, FS_VERITY_MAX_DIGEST_SIZE);
	if (!data_size)
		return 0;

	pending = kmalloc(params->block_size, GFP_KERNEL);
	if (!pending)
		return -ENOMEM;

	for (level = 0; level < params->num_levels; level++) {
		u64 i, out = 0;
		unsigned int filled = 0;

		for (i = 0; i < blocks; i++) {
			if (fatal_signal_pending(current)) {
				err = -EINTR;
				goto out;
			}
			page = read_for_hashing(filp, level ?
					params->level_start[level - 1] + i : i,
					level != 0);
			if (IS_ERR(page)) {
				err = PTR_ERR(page);
				goto out;
			}
			err = fsverity_hash_page(params, page,
						 pending + filled);
			put_page(page);
			if (err)
				goto out;
			filled += hsize;
			if (filled + hsize > params->block_size ||
			    i == blocks - 1) {
				memset(pending + filled, 0,
				       params->block_size - filled);
				err = vops->write_merkle_tree_block(inode,
						pending,
						params->level_start[level] +
								out,
						PAGE_SHIFT);
				if (err)
					goto out;
				out++;
				filled = 0;
			}
			cond_resched();
		}
		blocks = out;
	}

	/* the root hash is the hash of the single block of the top level */
	page = read_for_hashing(filp, params->num_levels ?
				params->level_start[params->num_levels - 1] : 0,
				params->num_levels != 0);
	if (IS_ERR(page)) {
		err = PTR_ERR(page);
		goto out;
	}
	err = fsverity_hash_page(params, page, root_hash);
	put_page(page);
out:
	kfree(pending);
	return err;
}

static int enable_verity(struct file *filp,
			 const struct fsverity_enable_arg *arg)
{
	struct inode *inode = file_inode(filp);
	const struct fsverity_operations *vops = inode->i_sb->s_vop;
	struct merkle_tree_params params;
	struct fsverity_descriptor *desc;
	struct fsverity_info *vi;
	u64 data_size = i_size_read(inode);
	int err, rollback;

	desc = kzalloc(sizeof(*desc), GFP_KERNEL);
	if (!desc)
		return -ENOMEM;
	desc->version = 1;
	desc->hash_algorithm = arg->hash_algorithm;
	desc->log_blocksize = PAGE_SHIFT;
	desc->data_size = cpu_to_le64(data_size);
	if (arg->salt_size &&
	    copy_from_user(desc->salt,
			   (const void __user *)(uintptr_t)arg->salt_ptr,
			   arg->salt_size)) {
		err = -EFAULT;
		goto out;
	}
	desc->salt_size = arg->salt_size;

	err = fsverity_init_merkle_tree_params(&params, arg->hash_algorithm,
					       PAGE_SHIFT, desc->salt,
					       desc->salt_size, data_size);
	if (err)
		goto out;

	err = vops->begin_enable_verity(filp);
	if (err)
		goto out;

	err = build_merkle_tree(filp, &params, data_size, desc->root_hash);
	if (err)
		goto rollback;

	vi = fsverity_create_info(inode, desc, sizeof(*desc));
	if (IS_ERR(vi)) {
		err = PTR_ERR(vi);
		goto rollback;
	}

	err = vops->end_enable_verity(filp, desc, sizeof(*desc),
				      params.tree_size);
	if (err) {
		kfree(vi);
		goto out; /* ->end_enable_verity() cleaned up */
	}
	fsverity_set_info(inode, vi);
	/* pages read so far were never verified */
	invalidate_inode_pages2(inode->i_mapping);
	goto out;

rollback:
	rollback = vops->end_enable_verity(filp, NULL, 0, params.tree_size);
	WARN_ON_ONCE(rollback);
out:
	kfree(desc);
	return err;
}

int fsverity_ioctl_enable(struct file *filp, const void __user *uarg)
{
	struct inode *inode = file_inode(filp);
	struct fsverity_enable_arg arg;
	int err;

	if (copy_from_user(&arg, uarg, sizeof(arg)))
		return -EFAULT;

	if (arg.version != 1 || arg.__reserved1 ||
	    memchr_inv(arg.__reserved2, 0, sizeof(arg.__reserved2)))
		return -EINVAL;
	if (arg.block_size != PAGE_SIZE)
		return -EINVAL;
	if (arg.salt_size > FS_VERITY_MAX_SALT_SIZE)
		return -EMSGSIZE;
	/* no builtin signature verification: do not pretend to have it */
	if (arg.sig_size)
		return -EOPNOTSUPP;

	/*
	 * Require write access, but a read-only fd: there must be nobody who
	 * can change the file any more.
	 */
	err = inode_permission(inode, MAY_WRITE);
	if (err)
		return err;
	if (IS_APPEND(inode) || IS_IMMUTABLE(inode))
		return -EPERM;
	if (S_ISDIR(inode->i_mode))
		return -EISDIR;
	if (!S_ISREG(inode->i_mode))
		return -EINVAL;

	err = mnt_want_write_file(filp);
	if (err)
		return err;
	err = deny_write_access(filp);
	if (err)
		goto out_drop;

	inode_lock(inode);
	if (inode->i_verity_info)
		err = -EEXIST;
	else
		err = enable_verity(filp, &arg);
	inode_unlock(inode);

	allow_write_access(filp);
out_drop:
	mnt_drop_write_file(filp);
	return err;
}
EXPORT_SYMBOL_GPL(fsverity_ioctl_enable);
