/*
 * fs-verity: read-only file-based authenticity protection
 *
 * Copyright 2019 Google LLC
 */
#ifndef _LINUX_FSVERITY_H
#define _LINUX_FSVERITY_H

#include <linux/fs.h>
#include <linux/mm.h>
#include <uapi/linux/fsverity.h>

/* Verity operations for filesystems */
struct fsverity_operations {
	/* Prepare for writing the Merkle tree past i_size. */
	int (*begin_enable_verity)(struct file *filp);

	/*
	 * Store the descriptor and mark the file, or, with desc == NULL, drop
	 * what was written past i_size.
	 */
	int (*end_enable_verity)(struct file *filp, const void *desc,
				 size_t desc_size, u64 merkle_tree_size);

	/* Copy the descriptor, or return its size if bufsize is 0. */
	int (*get_verity_descriptor)(struct inode *inode, void *buf,
				     size_t bufsize);

	struct page *(*read_merkle_tree_page)(struct inode *inode,
					      pgoff_t index);

	int (*write_merkle_tree_block)(struct inode *inode, const void *buf,
				       u64 index, int log_blocksize);
};

#ifdef CONFIG_FS_VERITY

int fsverity_ioctl_enable(struct file *filp, const void __user *arg);
int fsverity_ioctl_measure(struct file *filp, void __user *arg);
int fsverity_file_open(struct inode *inode, struct file *filp);
void fsverity_cleanup_inode(struct inode *inode);
bool fsverity_verify_page(struct page *page);

#endif /* CONFIG_FS_VERITY */

#endif /* _LINUX_FSVERITY_H */
