/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _F2FS_VERITY_LAYOUT_H
#define _F2FS_VERITY_LAYOUT_H

#include <linux/f2fs_fs.h>

#include "f2fs.h"

/* The on-disk fs-verity layout starts at a 64 KiB boundary past i_size. */
#define F2FS_VERITY_METADATA_ALIGN	65536U

struct f2fs_verity_layout {
	u64 data_size;
	u64 tree_start;
	u64 tree_size;
	u64 descriptor_pos;
	u32 descriptor_size;
};

/*
 * Geometry only, not permission to access metadata or ownership of an inode.
 * The future enable/open owner must keep i_size and the validated inode
 * address layout stable throughout use of the resulting bounds.
 */
static inline int f2fs_verity_layout_base(struct inode *inode,
					 u64 *size, u64 *start, u64 *limit)
{
	loff_t data_size = i_size_read(inode);
	loff_t cap = f2fs_max_file_bytes(inode);
	u64 padding;

	BUILD_BUG_ON(F2FS_VERITY_METADATA_ALIGN % PAGE_SIZE);
	if (!S_ISREG(inode->i_mode))
		return -EINVAL;
	if (data_size < 0 || data_size > cap)
		return -EFBIG;

	*size = data_size;
	*limit = cap;
	padding = (-*size) & (F2FS_VERITY_METADATA_ALIGN - 1);
	if (padding > *limit - *size)
		return -EFBIG;
	*start = *size + padding;
	return 0;
}

static inline int f2fs_verity_layout_fill(struct f2fs_verity_layout *layout,
					 u64 size, u64 start, u64 limit,
					 u64 tree_size, size_t desc_size)
{
	/* The actual descriptor length is returned through a signed int. */
	if ((tree_size & (PAGE_SIZE - 1)) || !desc_size ||
	    desc_size > INT_MAX)
		return -EINVAL;
	if (start > limit || tree_size > limit - start ||
	    desc_size > limit - start - tree_size)
		return -EFBIG;

	layout->data_size = size;
	layout->tree_start = start;
	layout->tree_size = tree_size;
	layout->descriptor_pos = start + tree_size;
	layout->descriptor_size = desc_size;
	return 0;
}

/* Preflight known tree and descriptor sizes before any metadata writes. */
static inline int f2fs_verity_layout_init(struct inode *inode, u64 tree_size,
					 size_t desc_size,
					 struct f2fs_verity_layout *layout)
{
	u64 size, start, limit;
	int err;

	err = f2fs_verity_layout_base(inode, &size, &start, &limit);
	if (err)
		return err;

	return f2fs_verity_layout_fill(layout, size, start, limit,
				       tree_size, desc_size);
}

/*
 * Reconstruct placement from the already parsed descriptor-location xattr.
 * The caller still has to authenticate the descriptor and verify the actual
 * Merkle topology matches this geometry before publishing a verity inode.
 */
static inline int f2fs_verity_layout_from_descriptor(struct inode *inode,
						    u64 desc_pos, size_t desc_size,
						    struct f2fs_verity_layout *layout)
{
	u64 size, start, limit;
	int err;

	err = f2fs_verity_layout_base(inode, &size, &start, &limit);
	if (err)
		return err;
	if (desc_pos < start || desc_pos > limit)
		return -EINVAL;

	return f2fs_verity_layout_fill(layout, size, start, limit,
				       desc_pos - start, desc_size);
}

/*
 * Clamp an internal Merkle prefetch to tree pages, never the descriptor.
 * tree_index is relative to the tree's first page.  An empty result means
 * there are no tree pages to prefetch.  The caller must retain the validated
 * inode/metadata owner and separately obey the actual verification state.
 */
static inline unsigned int
f2fs_verity_tree_span(const struct f2fs_verity_layout *layout,
		     pgoff_t tree_index, unsigned long requested, pgoff_t *first)
{
	u64 tree_pages = layout->tree_size >> PAGE_SHIFT;
	u64 start_page, count;

	if (!requested || tree_index >= tree_pages)
		return 0;

	start_page = (layout->tree_start >> PAGE_SHIFT) + tree_index;
	count = min_t(u64, requested, tree_pages - tree_index);
	count = min_t(u64, count, UINT_MAX);
	/* Keep the end-exclusive iterator representable in pgoff_t. */
	if (start_page > (pgoff_t)-1 || count > (pgoff_t)-1 - start_page)
		return 0;
	*first = start_page;
	return count;
}

#endif /* _F2FS_VERITY_LAYOUT_H */
