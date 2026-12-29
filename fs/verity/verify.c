/*
 * fs-verity: verification of data pages
 *
 * Copyright 2019 Google LLC
 */
#include "fsverity_private.h"

#include <linux/err.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>
#include <linux/ratelimit.h>
#include <linux/module.h>

/* Where the hash of data block @dindex is at @level of the tree */
static void hash_at_level(const struct merkle_tree_params *params,
			  pgoff_t dindex, unsigned int level,
			  pgoff_t *hindex, unsigned int *hoffset)
{
	u64 position = (u64)dindex >> (level * params->log_arity);

	*hindex = params->level_start[level] + (position >> params->log_arity);
	*hoffset = (position & (params->hashes_per_block - 1)) *
						params->digest_size;
}

static void extract_hash(struct page *hpage, unsigned int hoffset,
			 unsigned int hsize, u8 *out)
{
	void *virt = kmap(hpage);

	memcpy(out, virt + hoffset, hsize);
	kunmap(hpage);
}

/*
 * Check one data page against the Merkle tree.  Climb until a tree page which
 * was verified before (PG_checked), or the root, then verify on the way down.
 * The page must be locked and hold the final (decrypted) contents.
 */
bool fsverity_verify_page(struct page *page)
{
	struct inode *inode = page->mapping->host;
	const struct fsverity_info *vi = inode->i_verity_info;
	const struct merkle_tree_params *params;
	const struct fsverity_operations *vops = inode->i_sb->s_vop;
	struct page *hpages[FS_VERITY_MAX_LEVELS];
	unsigned int hoffsets[FS_VERITY_MAX_LEVELS];
	u8 want[FS_VERITY_MAX_DIGEST_SIZE];
	u8 real[FS_VERITY_MAX_DIGEST_SIZE];
	unsigned int hsize;
	int level;
	bool ok = false;

	/* no descriptor loaded: nothing may be read */
	if (WARN_ON_ONCE(!vi))
		return false;
	params = &vi->tree_params;
	hsize = params->digest_size;

	for (level = 0; level < params->num_levels; level++) {
		pgoff_t hindex;
		struct page *hpage;

		hash_at_level(params, page->index, level, &hindex,
			      &hoffsets[level]);
		hpage = vops->read_merkle_tree_page(inode, hindex);
		if (IS_ERR(hpage)) {
			pr_warn_ratelimited("inode %lu: cannot read tree page %lu: %ld\n",
					    inode->i_ino, hindex,
					    PTR_ERR(hpage));
			goto out;
		}
		if (PageChecked(hpage)) {
			extract_hash(hpage, hoffsets[level], hsize, want);
			put_page(hpage);
			goto descend;
		}
		hpages[level] = hpage;
	}
	memcpy(want, vi->root_hash, hsize);
descend:
	for (; level > 0; level--) {
		struct page *hpage = hpages[level - 1];

		if (fsverity_hash_page(params, hpage, real))
			goto out;
		if (memcmp(want, real, hsize))
			goto corrupted;
		SetPageChecked(hpage);
		extract_hash(hpage, hoffsets[level - 1], hsize, want);
		put_page(hpage);
	}
	if (fsverity_hash_page(params, page, real))
		goto out;
	if (memcmp(want, real, hsize))
		goto corrupted;
	return true;

corrupted:
	pr_warn_ratelimited("inode %lu: data corrupted at page %lu (level %d)\n",
			    inode->i_ino, page->index, level - 1);
out:
	for (; level > 0; level--)
		put_page(hpages[level - 1]);
	return ok;
}
EXPORT_SYMBOL_GPL(fsverity_verify_page);
