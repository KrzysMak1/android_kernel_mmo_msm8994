// SPDX-License-Identifier: GPL-2.0
/*
 * fs/f2fs/verity.c: fs-verity support for f2fs
 *
 * Copyright 2019 Google LLC
 */

/*
 * Implementation of fsverity_operations for f2fs.
 *
 * Like ext4, f2fs stores the verity metadata (Merkle tree and
 * fsverity_descriptor) past the end of the file, starting at the first 64K
 * boundary beyond i_size.  This approach works because (a) verity files are
 * readonly, and (b) pages fully beyond i_size aren't visible to userspace but
 * can be read/written internally by f2fs with only some relatively small
 * changes to f2fs.  Extended attributes cannot be used because (a) f2fs limits
 * the total size of an inode's xattr entries to 4096 bytes, which wouldn't be
 * enough for even a single Merkle tree block, and (b) f2fs encryption doesn't
 * encrypt xattrs, yet the verity metadata *must* be encrypted when the file is
 * because it contains hashes of the plaintext data.
 *
 * Using a 64K boundary rather than a 4K one keeps things ready for
 * architectures with 64K pages, and it doesn't necessarily waste space on-disk
 * since there can be a hole between i_size and the start of the Merkle tree.
 */

#include <linux/f2fs_fs.h>
#include <linux/fsverity.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>
#include <linux/xattr.h>

#include "f2fs.h"
#include "xattr.h"
#include "verity_layout.h"

#define F2FS_VERIFY_VER	(1)

/*
 * Read some verity metadata from the inode.  __vfs_read() can't be used because
 * we need to read beyond i_size.
 */
static int pagecache_read(struct inode *inode, const struct f2fs_verity_layout *layout,
			  void *buf, size_t count, loff_t pos)
{
	while (count) {
		size_t n = min_t(size_t, count,
				 PAGE_SIZE - offset_in_page(pos));
		struct page *page;
		void *addr;

		page = f2fs_read_verity_page(inode, layout, pos >> PAGE_SHIFT);
		if (IS_ERR(page))
			return PTR_ERR(page);

		addr = kmap_atomic(page);
		memcpy(buf, addr + offset_in_page(pos), n);
		kunmap_atomic(addr);

		put_page(page);

		buf += n;
		pos += n;
		count -= n;
	}
	return 0;
}

/*
 * Write some verity metadata to the inode for FS_IOC_ENABLE_VERITY.
 * kernel_write() can't be used because the file descriptor is readonly.
 */
static int pagecache_write(struct inode *inode, const void *buf, size_t count,
			   loff_t pos)
{
	if (!f2fs_verity_metadata_write(inode, pos, count))
		return -EINVAL;

	while (count) {
		size_t n = min_t(size_t, count,
				 PAGE_SIZE - offset_in_page(pos));
		struct page *page;
		void *fsdata;
		void *addr;
		int res;

		res = pagecache_write_begin(NULL, inode->i_mapping, pos, n, 0,
					    &page, &fsdata);
		if (res)
			return res;

		addr = kmap_atomic(page);
		memcpy(addr + offset_in_page(pos), buf, n);
		kunmap_atomic(addr);

		res = pagecache_write_end(NULL, inode->i_mapping, pos, n, n,
					  page, fsdata);
		if (res < 0)
			return res;
		if (res != n)
			return -EIO;

		buf += n;
		pos += n;
		count -= n;
	}
	return 0;
}

/*
 * Format of f2fs verity xattr.  This points to the location of the verity
 * descriptor within the file data rather than containing it directly because
 * the verity descriptor *must* be encrypted when f2fs encryption is used.  But,
 * f2fs encryption does not encrypt xattrs.
 */
struct fsverity_descriptor_location {
	__le32 version;
	__le32 size;
	__le64 pos;
};

static int f2fs_end_enable_verity(struct file *filp, const void *desc,
				  size_t desc_size, u64 merkle_tree_size)
{
	struct inode *inode = file_inode(filp);
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);
	struct f2fs_verity_layout layout;
	struct fsverity_descriptor_location dloc;
	int err = 0, cleanup_err;

	lockdep_assert_held(&inode->i_mutex);
	if (!f2fs_verity_get_enable_layout(inode, &layout))
		return -EINVAL;
	if (!desc)
		goto cleanup;
	if (layout.tree_size != merkle_tree_size ||
			layout.descriptor_size != desc_size ||
			layout.data_size != (u64)i_size_read(inode)) {
		err = -EINVAL;
		goto cleanup;
	}
	dloc.version = cpu_to_le32(F2FS_VERIFY_VER);
	dloc.size = cpu_to_le32(desc_size);
	dloc.pos = cpu_to_le64(layout.descriptor_pos);

	err = pagecache_write(inode, desc, desc_size, layout.descriptor_pos);
	if (err)
		goto cleanup;
	/* All file data and metadata must precede the persistent flag. */
	err = filemap_write_and_wait(inode->i_mapping);
	if (err)
		goto cleanup;
	if (f2fs_cp_error(sbi)) {
		err = -EIO;
		goto cleanup;
	}
	err = f2fs_setxattr(inode, F2FS_XATTR_INDEX_VERITY,
			    F2FS_XATTR_NAME_VERITY, &dloc, sizeof(dloc),
			    NULL, XATTR_CREATE);
	if (err)
		goto cleanup;

	file_set_verity(inode);
	f2fs_set_inode_flags(inode);
	f2fs_mark_inode_dirty_sync(inode, true);
	f2fs_verity_commit_layout(inode);
	return 0;
cleanup:
	/* GC phase 3 and phase 4 share this actual rollback owner. Do not
	 * call f2fs_balance_fs with WRITE held. Existing raw target writes
	 * are waited by truncation before invalidating their mapped blocks.
	 */
	down_write(&F2FS_I(inode)->dio_rwsem[WRITE]);
	down_write(&F2FS_I(inode)->i_mmap_sem);
	f2fs_submit_merged_write(sbi, DATA);
	truncate_inode_pages(inode->i_mapping, layout.data_size);
	cleanup_err = truncate_blocks(inode, layout.data_size, true);
	if (cleanup_err) {
		f2fs_msg(sbi->sb, KERN_ERR, "Truncating verity metadata failed (%d)",
			 cleanup_err);
		set_sbi_flag(sbi, SBI_NEED_FSCK);
	}
	f2fs_verity_release_enable_layout(inode);
	up_write(&F2FS_I(inode)->i_mmap_sem);
	up_write(&F2FS_I(inode)->dio_rwsem[WRITE]);
	return err ?: cleanup_err;
}

static int f2fs_get_verity_descriptor(struct inode *inode, void *buf,
				      size_t buf_size)
{
	struct fsverity_descriptor_location dloc;
	struct f2fs_verity_layout layout;
	int res;

	res = f2fs_getxattr(inode, F2FS_XATTR_INDEX_VERITY,
			    F2FS_XATTR_NAME_VERITY, &dloc, sizeof(dloc), NULL);
	if (res < 0 && res != -ERANGE)
		return res;
	if (res != sizeof(dloc) || dloc.version != cpu_to_le32(F2FS_VERIFY_VER))
		return -EINVAL;
	res = f2fs_verity_layout_from_descriptor(inode, le64_to_cpu(dloc.pos),
						le32_to_cpu(dloc.size), &layout);
	if (res)
		return res;
	res = f2fs_verity_set_reopen_layout(inode, &layout);
	if (res)
		return res;
	if (buf_size) {
		if (layout.descriptor_size > buf_size)
			return -ERANGE;
		res = pagecache_read(inode, &layout, buf, layout.descriptor_size,
				     layout.descriptor_pos);
		if (res)
			return res;
	}
	return layout.descriptor_size;
}

static struct page *f2fs_read_merkle_tree_page(struct inode *inode,
					       pgoff_t index,
					       unsigned long num_ra_pages)
{
	struct f2fs_verity_layout layout;
	pgoff_t first;

	if (!f2fs_verity_get_io_layout(inode, &layout) ||
			!f2fs_verity_tree_span(&layout, index, 1, &first))
		return ERR_PTR(-EINVAL);
	if (num_ra_pages > 1)
		f2fs_read_verity_prefetch(inode, &layout, index, num_ra_pages);
	return f2fs_read_verity_page(inode, &layout, first);
}

static int f2fs_write_merkle_tree_block(struct inode *inode, const void *buf,
					u64 index, int log_blocksize)
{
	struct f2fs_verity_layout layout;
	pgoff_t first;

	if (log_blocksize != PAGE_SHIFT || index > (pgoff_t)-1 ||
			!f2fs_verity_get_enable_layout(inode, &layout) ||
			!f2fs_verity_tree_span(&layout, index, 1, &first))
		return -EINVAL;
	return pagecache_write(inode, buf, PAGE_SIZE, (u64)first << PAGE_SHIFT);
}

const struct fsverity_operations f2fs_verityops = {
	.begin_enable_verity	= f2fs_begin_enable_verity,
	.validate_verity_layout = f2fs_verity_validate_layout,
	.is_enable_in_progress = f2fs_verity_in_progress,
	.end_enable_verity	= f2fs_end_enable_verity,
	.get_verity_descriptor	= f2fs_get_verity_descriptor,
	.read_merkle_tree_page	= f2fs_read_merkle_tree_page,
	.write_merkle_tree_block = f2fs_write_merkle_tree_block,
};
