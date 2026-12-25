/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _F2FS_VERITY_PREFETCH_H
#define _F2FS_VERITY_PREFETCH_H

#include <linux/backing-dev.h>
#include <linux/pagemap.h>
#include <linux/radix-tree.h>
#include <linux/rcupdate.h>

#include "verity_layout.h"

/*
 * A private batch of unassociated page references, not published in the
 * page cache.  The caller must keep a genuine inode/metadata owner (and a
 * stable inode address layout) throughout preparation and consumption.
 * This batch takes one additional inode reference until release.  It does
 * not establish verity state, trust, or the right to read any page.
 */
struct f2fs_verity_prefetch_batch {
	struct inode *inode;
	struct f2fs_verity_layout layout;
	struct list_head pages;
	unsigned int nr_pages;
};

/*
 * Dispose unconsumed pages and the batch's extra reference.  A future
 * internal metadata reader must consume the list synchronously while its
 * original inode owner is still alive.  In particular, do not release the
 * last inode reference from a callback before it unlocks its I/O pages.
 */
static inline void
f2fs_verity_prefetch_release(struct f2fs_verity_prefetch_batch *batch)
{
	struct inode *inode = batch->inode;

	if (!inode)
		return;
	put_pages_list(&batch->pages);
	batch->nr_pages = 0;
	batch->inode = NULL;
	memset(&batch->layout, 0, sizeof(batch->layout));
	iput(inode);
}

/*
 * Prepare a bounded private prefetch list for the Merkle tree.  Like the
 * donor's f2fs_merkle_tree_readahead(), inspect the radix cache under RCU
 * and allocate only absent or exceptional slots.  The old generic MM
 * readahead cannot prepare pages beyond i_size.  Do not insert or submit
 * pages here; that requires the future metadata-domain I/O owner.
 *
 * Initialize batch to zero before first use.  On success it owns only
 * unassociated pages, in the same list order as the F2FS readpages path.
 * No pages (e.g. all cached) is ordinary and leaves no extra inode ref.
 * Release the batch after synchronous submission or abandonment; the
 * original metadata owner remains responsible for all actual I/O.
 */
static inline int
f2fs_verity_prefetch_prepare(struct inode *inode,
			     const struct f2fs_verity_layout *layout,
			     pgoff_t tree_index, unsigned long requested,
			     struct f2fs_verity_prefetch_batch *batch)
{
	struct f2fs_verity_layout checked;
	struct address_space *mapping;
	pgoff_t first, index;
	unsigned int count, i;
	int err;

	if (!batch || batch->inode || batch->nr_pages || !inode || !layout)
		return -EINVAL;
	INIT_LIST_HEAD(&batch->pages);
	if (inode->i_sb->s_magic != F2FS_SUPER_MAGIC)
		return -EINVAL;
	mapping = inode->i_mapping;
	if (!mapping || mapping->host != inode || !mapping->backing_dev_info)
		return -EINVAL;

	/* Recompute bounds from the current stable inode before allocating. */
	err = f2fs_verity_layout_init(inode, layout->tree_size,
				      layout->descriptor_size, &checked);
	if (err)
		return err;
	if (checked.data_size != layout->data_size ||
	    checked.tree_start != layout->tree_start ||
	    checked.descriptor_pos != layout->descriptor_pos)
		return -EINVAL;

	requested = min(requested, ACCESS_ONCE(mapping->backing_dev_info->ra_pages));
	count = f2fs_verity_tree_span(&checked, tree_index, requested, &first);
	if (!count)
		return 0;

	batch->inode = igrab(inode);
	if (!batch->inode)
		return -ESTALE;
	batch->layout = checked;

	for (i = 0; i < count; i++) {
		struct page *page;

		index = first + i;
		rcu_read_lock();
		page = radix_tree_lookup(&mapping->page_tree, index);
		rcu_read_unlock();
		if (page && !radix_tree_exceptional_entry(page))
			continue;

		page = __page_cache_alloc(readahead_gfp_mask(mapping));
		if (!page)
			break;
		page->index = index;
		list_add(&page->lru, &batch->pages);
		batch->nr_pages++;
	}

	if (!batch->nr_pages)
		f2fs_verity_prefetch_release(batch);
	return 0;
}

#endif /* _F2FS_VERITY_PREFETCH_H */
