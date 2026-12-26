// SPDX-License-Identifier: GPL-2.0
/* The geometry owner of the filesystem's fs-verity enable transaction. */
#include <linux/fs.h>
#include <linux/quotaops.h>
#include <linux/fsverity.h>

#include "verity_layout.h"

#ifdef CONFIG_FS_VERITY
/* Snapshot under a dedicated non-sleeping lock, usable with a page locked. */
bool f2fs_verity_get_enable_layout(struct inode *inode,
				   struct f2fs_verity_layout *layout)
{
	struct f2fs_inode_info *fi = F2FS_I(inode);
	bool enabling;

	spin_lock(&fi->verity_layout_lock);
	enabling = fi->verity_enabling;
	if (enabling)
		*layout = fi->verity_enable_layout;
	spin_unlock(&fi->verity_layout_lock);
	return enabling;
}

/* Drop provisional geometry only on failed begin or completed rollback,
 * not while a metadata I/O owner can still require it. A future successful
 * end must atomically hand it to the active read owner, not call this.
 */
void f2fs_verity_release_enable_layout(struct inode *inode)
{
	struct f2fs_inode_info *fi = F2FS_I(inode);

	lockdep_assert_held(&inode->i_mutex);
	spin_lock(&fi->verity_layout_lock);
	fi->verity_enabling = false;
	memset(&fi->verity_enable_layout, 0, sizeof(fi->verity_enable_layout));
	spin_unlock(&fi->verity_layout_lock);
	up_write(&fi->verity_sync_sem);
}

/* Actual begin callback, kept unregistered until the complete metadata I/O,
 * persistent end/rollback and verification paths are integrated. The generic
 * caller holds inode_lock and deny_write_access for the readonly file.
 */
int f2fs_begin_enable_verity(struct file *filp, u64 merkle_tree_size,
			    size_t desc_size)
{
	struct inode *inode = file_inode(filp);
	struct f2fs_inode_info *fi = F2FS_I(inode);
	struct f2fs_verity_layout layout = { };
	int err;

	lockdep_assert_held(&inode->i_mutex);
	if (IS_VERITY(inode))
		return -EEXIST;
	if (f2fs_verity_get_enable_layout(inode, &layout))
		return -EBUSY;
	if (f2fs_is_atomic_file(inode) || f2fs_is_volatile_file(inode))
		return -EOPNOTSUPP;

	/* Geometry is known by the actual generic enable owner before any
	 * quota, inline conversion or Merkle metadata writes are performed.
	 */
	err = f2fs_verity_layout_init(inode, merkle_tree_size, desc_size, &layout);
	if (err)
		return err;
	/* Existing fsync can need inode locks: never wait for it with i_mutex. */
	if (!down_write_trylock(&fi->verity_sync_sem))
		return -EBUSY;
#ifdef CONFIG_QUOTA
	/* Hidden providers have their own checked semaphore and repair owner. */
	if (f2fs_use_hidden_quota_accounting(inode))
		err = f2fs_hidden_dquot_initialize(inode);
	else
		err = dquot_initialize_checked(inode);
	if (err)
		goto unlock_sync;
#endif
	err = f2fs_convert_inline_inode(inode);
	if (err)
		goto unlock_sync;
	err = f2fs_verity_layout_init(inode, merkle_tree_size, desc_size, &layout);
	if (err)
		goto unlock_sync;

	/* Publish immutable enable geometry before draining legacy cached pages.
	 * The future ordinary and private read paths must share this owner.
	 */
	spin_lock(&fi->verity_layout_lock);
	fi->verity_enable_layout = layout;
	fi->verity_enabling = true;
	spin_unlock(&fi->verity_layout_lock);

	err = invalidate_inode_pages2_range(inode->i_mapping,
			layout.tree_start >> PAGE_SHIFT,
			(layout.descriptor_pos + layout.descriptor_size - 1) >> PAGE_SHIFT);
	if (err)
		f2fs_verity_release_enable_layout(inode);
	return err;
unlock_sync:
	up_write(&fi->verity_sync_sem);
	return err;
}
/* All snapshots are copies; the original inode/transaction owner survives IO. */
static bool f2fs_verity_layout_equal(const struct f2fs_verity_layout *a,
				    const struct f2fs_verity_layout *b)
{
	return a->data_size == b->data_size && a->tree_start == b->tree_start &&
		a->tree_size == b->tree_size && a->descriptor_pos == b->descriptor_pos &&
		a->descriptor_size == b->descriptor_size;
}

bool f2fs_verity_in_progress(struct inode *inode)
{
	struct f2fs_inode_info *fi = F2FS_I(inode);
	bool enabling;

	spin_lock(&fi->verity_layout_lock);
	enabling = fi->verity_enabling;
	spin_unlock(&fi->verity_layout_lock);
	return enabling;
}

bool f2fs_verity_get_io_layout(struct inode *inode,
			     struct f2fs_verity_layout *layout)
{
	struct f2fs_inode_info *fi = F2FS_I(inode);
	bool valid;

	spin_lock(&fi->verity_layout_lock);
	valid = fi->verity_read_layout_valid || fi->verity_enabling;
	if (fi->verity_read_layout_valid)
		*layout = fi->verity_read_layout;
	else if (fi->verity_enabling)
		*layout = fi->verity_enable_layout;
	spin_unlock(&fi->verity_layout_lock);
	return valid;
}

/* The on-disk location is immutable for a persisted verity inode. Concurrent
 * opens may establish the same geometry, but cannot change a live owner.
 * This is only placement; fsverity_create_info still authenticates the data.
 */
int f2fs_verity_set_reopen_layout(struct inode *inode,
				 const struct f2fs_verity_layout *layout)
{
	struct f2fs_inode_info *fi = F2FS_I(inode);
	int err = 0;

	if (!IS_VERITY(inode))
		return -EINVAL;
	spin_lock(&fi->verity_layout_lock);
	if (fi->verity_enabling)
		err = -EBUSY;
	else if (fi->verity_read_layout_valid) {
		if (!f2fs_verity_layout_equal(&fi->verity_read_layout, layout))
			err = -EINVAL;
	} else {
		fi->verity_read_layout = *layout;
		fi->verity_read_layout_valid = true;
	}
	spin_unlock(&fi->verity_layout_lock);
	return err;
}

int f2fs_verity_validate_layout(struct inode *inode, u64 tree_size,
			      size_t desc_size)
{
	struct f2fs_verity_layout actual = { }, expected = { };
	int err;

	err = f2fs_verity_layout_init(inode, tree_size, desc_size, &expected);
	if (err)
		return err;
	if (!f2fs_verity_get_io_layout(inode, &actual) ||
			!f2fs_verity_layout_equal(&actual, &expected))
		return -EINVAL;
	return 0;
}

/* Called under the inode lock after data+descriptor and location are stored.
 * Do not clear the geometry between the two ownership states.
 */
void f2fs_verity_commit_layout(struct inode *inode)
{
	struct f2fs_inode_info *fi = F2FS_I(inode);

	lockdep_assert_held(&inode->i_mutex);
	spin_lock(&fi->verity_layout_lock);
	fi->verity_read_layout = fi->verity_enable_layout;
	fi->verity_read_layout_valid = true;
	fi->verity_enabling = false;
	memset(&fi->verity_enable_layout, 0, sizeof(fi->verity_enable_layout));
	spin_unlock(&fi->verity_layout_lock);
	up_write(&fi->verity_sync_sem);
}

bool f2fs_verity_metadata_page(struct inode *inode, pgoff_t index)
{
	struct f2fs_verity_layout layout;
	u64 first, last;

	if (!f2fs_verity_get_enable_layout(inode, &layout))
		return false;
	first = layout.tree_start >> PAGE_SHIFT;
	last = (layout.descriptor_pos + layout.descriptor_size - 1) >> PAGE_SHIFT;
	return index >= first && index <= last;
}

bool f2fs_verity_metadata_write(struct inode *inode, loff_t pos, size_t count)
{
	struct f2fs_verity_layout layout;
	u64 end;

	if (!f2fs_verity_get_enable_layout(inode, &layout) || pos < 0 || !count)
		return false;
	end = layout.descriptor_pos + layout.descriptor_size;
	return (u64)pos >= layout.tree_start && (u64)pos < end &&
		count <= end - (u64)pos;
}
#endif
