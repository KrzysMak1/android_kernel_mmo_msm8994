/*
 * fs-verity support for f2fs, after upstream fs/f2fs/verity.c
 *
 * Copyright 2019 Google LLC
 *
 * The Merkle tree and the descriptor are stored past i_size, starting at a
 * 64K boundary.  The location of the descriptor is kept in an xattr and the
 * file is marked with FADVISE_VERITY_BIT.
 */
#include <linux/f2fs_fs.h>
#include <linux/pagemap.h>
#include <linux/highmem.h>

#include "f2fs.h"
#include "xattr.h"

#define F2FS_VERIFY_VER	1

struct fsverity_descriptor_location {
	__le32 version;
	__le32 size;
	__le64 pos;
};

static inline loff_t f2fs_verity_metadata_pos(const struct inode *inode)
{
	return round_up(inode->i_size, 65536);
}

static int pagecache_read(struct inode *inode, void *buf, size_t count,
			  loff_t pos)
{
	while (count) {
		size_t n = min_t(size_t, count,
				 PAGE_SIZE - offset_in_page(pos));
		struct page *page;
		void *addr;

		page = read_mapping_page(inode->i_mapping, pos >> PAGE_SHIFT,
					 NULL);
		if (IS_ERR(page))
			return PTR_ERR(page);
		if (!PageUptodate(page)) {
			put_page(page);
			return -EIO;
		}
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

/* Writes past i_size through ->write_begin, which leaves i_size alone. */
static int pagecache_write(struct inode *inode, const void *buf, size_t count,
			   loff_t pos)
{
	if (pos + count > inode->i_sb->s_maxbytes)
		return -EFBIG;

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
		flush_dcache_page(page);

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

/* Drop whatever is stored past i_size. */
static int f2fs_drop_verity_metadata(struct inode *inode)
{
	truncate_inode_pages(inode->i_mapping, round_up(inode->i_size,
							PAGE_SIZE));
	return truncate_blocks(inode, inode->i_size, true);
}

static int f2fs_begin_enable_verity(struct file *filp)
{
	struct inode *inode = file_inode(filp);
	int err;

	if (f2fs_verity_in_progress(inode))
		return -EBUSY;

	if (f2fs_is_atomic_file(inode) || f2fs_is_volatile_file(inode))
		return -EOPNOTSUPP;

	/* the file was opened read-only, so it may lack its dquots */
	err = f2fs_initialize_dquot(inode);
	if (err)
		return err;

	err = f2fs_convert_inline_inode(inode);
	if (err)
		return err;

	/* e.g. preallocation, or what an interrupted attempt left behind */
	err = f2fs_drop_verity_metadata(inode);
	if (err)
		return err;

	/*
	 * Blocks are about to be written past i_size.  If an fsync() of
	 * another process puts them in the fsync chain and power is lost,
	 * roll-forward recovery must not take them for appended data.
	 */
	file_set_keep_isize(inode);
	/* and have the leftovers removed before the file can grow */
	file_need_truncate(inode);

	/*
	 * Put both flags into a checkpoint before anything is written there:
	 * whichever copy of the inode recovery starts from then has them.
	 */
	err = f2fs_sync_fs(inode->i_sb, 1);
	if (err) {
		file_dont_truncate(inode);
		return err;
	}

	set_inode_flag(inode, FI_VERITY_IN_PROGRESS);
	return 0;
}

static int f2fs_end_enable_verity(struct file *filp, const void *desc,
				  size_t desc_size, u64 merkle_tree_size)
{
	struct inode *inode = file_inode(filp);
	u64 desc_pos = f2fs_verity_metadata_pos(inode) + merkle_tree_size;
	struct fsverity_descriptor_location dloc = {
		.version = cpu_to_le32(F2FS_VERIFY_VER),
		.size = cpu_to_le32(desc_size),
		.pos = cpu_to_le64(desc_pos),
	};
	int err = 0, err2;

	if (!desc)
		goto cleanup;

	err = pagecache_write(inode, desc, desc_size, desc_pos);
	if (err)
		goto cleanup;

	/*
	 * filemap_write_and_wait() here waits only up to i_size, and all of
	 * this is past it.
	 */
	err = filemap_write_and_wait_range(inode->i_mapping, 0, LLONG_MAX);
	if (err)
		goto cleanup;

	/*
	 * The tree, the descriptor and the pointers to them must be durable
	 * before the file says it is verity.  Otherwise a power cut during
	 * the next fsync() can keep the inode and lose them, leaving a file
	 * which cannot be opened.
	 */
	err = f2fs_sync_fs(inode->i_sb, 1);
	if (err)
		goto cleanup;
	/*
	 * A checkpoint does not wait for data writes, and none is written if
	 * one has just run: flush the cache of the device in any case.
	 */
	err = f2fs_issue_flush(F2FS_I_SB(inode));
	if (err)
		goto cleanup;

	err = f2fs_setxattr(inode, F2FS_XATTR_INDEX_VERITY,
			    F2FS_XATTR_NAME_VERITY, &dloc, sizeof(dloc),
			    NULL, XATTR_CREATE);
	if (err == -EEXIST)	/* left over from an interrupted attempt */
		err = f2fs_setxattr(inode, F2FS_XATTR_INDEX_VERITY,
				    F2FS_XATTR_NAME_VERITY, &dloc,
				    sizeof(dloc), NULL, XATTR_REPLACE);
	if (err)
		goto cleanup;

	file_set_verity(inode);
	file_dont_truncate(inode);
	clear_inode_flag(inode, FI_VERITY_IN_PROGRESS);
	return 0;

cleanup:
	err2 = f2fs_drop_verity_metadata(inode);
	if (!err2)
		file_dont_truncate(inode);
	clear_inode_flag(inode, FI_VERITY_IN_PROGRESS);
	if (err2)
		f2fs_msg(inode->i_sb, KERN_ERR,
			 "cannot drop verity metadata of inode %lu: %d",
			 inode->i_ino, err2);
	return err ? err : err2;
}

static int f2fs_get_verity_descriptor(struct inode *inode, void *buf,
				      size_t buf_size)
{
	struct fsverity_descriptor_location dloc;
	u64 pos;
	u32 size;
	int res;

	res = f2fs_getxattr(inode, F2FS_XATTR_INDEX_VERITY,
			    F2FS_XATTR_NAME_VERITY, &dloc, sizeof(dloc), NULL);
	if (res < 0 && res != -ERANGE)
		return res;
	if (res != sizeof(dloc) || dloc.version != cpu_to_le32(F2FS_VERIFY_VER))
		goto bad;

	size = le32_to_cpu(dloc.size);
	pos = le64_to_cpu(dloc.pos);
	if (pos + size < pos || pos + size > inode->i_sb->s_maxbytes ||
	    pos < f2fs_verity_metadata_pos(inode) || size > INT_MAX)
		goto bad;

	if (buf_size) {
		if (size > buf_size)
			return -ERANGE;
		res = pagecache_read(inode, buf, size, pos);
		if (res)
			return res;
	}
	return size;
bad:
	f2fs_msg(inode->i_sb, KERN_WARNING,
		 "unknown verity xattr format of inode %lu", inode->i_ino);
	return -EINVAL;
}

static struct page *f2fs_read_merkle_tree_page(struct inode *inode,
					       pgoff_t index)
{
	struct page *page;

	index += f2fs_verity_metadata_pos(inode) >> PAGE_SHIFT;
	page = read_mapping_page(inode->i_mapping, index, NULL);
	if (!IS_ERR(page) && !PageUptodate(page)) {
		put_page(page);
		page = ERR_PTR(-EIO);
	}
	return page;
}

static int f2fs_write_merkle_tree_block(struct inode *inode, const void *buf,
					u64 index, int log_blocksize)
{
	loff_t pos = f2fs_verity_metadata_pos(inode) + (index << log_blocksize);

	return pagecache_write(inode, buf, 1 << log_blocksize, pos);
}

const struct fsverity_operations f2fs_verityops = {
	.begin_enable_verity	= f2fs_begin_enable_verity,
	.end_enable_verity	= f2fs_end_enable_verity,
	.get_verity_descriptor	= f2fs_get_verity_descriptor,
	.read_merkle_tree_page	= f2fs_read_merkle_tree_page,
	.write_merkle_tree_block = f2fs_write_merkle_tree_block,
};
