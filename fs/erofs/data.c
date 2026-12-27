// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2017-2018 HUAWEI, Inc.
 *             https://www.huawei.com/
 */
#include "internal.h"
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
#include "mixed_identity.h"
#endif
#include <linux/prefetch.h>
#ifdef CONFIG_EROFS_FS_DIO
#include <linux/aio.h>
#include <linux/buffer_head.h>
#endif

#include <trace/events/erofs.h>

static void erofs_readendio(struct bio *bio, int err)
{
	int i;
	struct bio_vec *bvec;

	bio_for_each_segment_all(bvec, bio, i) {
		struct page *page = bvec->bv_page;

		/* page is already locked */
		DBG_BUGON(PageUptodate(page));

		if (err)
			SetPageError(page);
		else {
#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
			struct inode *inode = page->mapping->host;

			if (EROFS_I(inode)->datalayout == EROFS_INODE_CHUNK_BASED) {
				u64 start = blknr_to_addr(page->index);
				u64 size = i_size_read(inode);

				if (size > start && size - start < PAGE_SIZE)
					zero_user_segment(page, size - start, PAGE_SIZE);
			}
#endif
			SetPageUptodate(page);
		}

		unlock_page(page);
		/* page could be reclaimed now */
	}
	bio_put(bio);
}

struct page *erofs_get_meta_page(struct super_block *sb, erofs_blk_t blkaddr)
{
	struct address_space *const mapping = sb->s_bdev->bd_inode->i_mapping;
	struct page *page;

	page = read_cache_page_gfp(mapping, blkaddr,
				   mapping_gfp_mask(mapping) & ~__GFP_FS);
	/* should already be PageUptodate */
	if (!IS_ERR(page))
		lock_page(page);
	return page;
}

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
/* Compare the complete CPU description, never any struct padding. */
static bool z_erofs_mixed_ztail_tag_equal(
		const struct z_erofs_mixed_ztail_map_tag *a,
		const struct z_erofs_mixed_ztail_map_tag *b)
{
	return a->nid == b->nid && a->logical_start == b->logical_start &&
	       a->logical_size == b->logical_size && a->head_lcn == b->head_lcn &&
	       a->metadata_block == b->metadata_block &&
	       a->metadata_offset == b->metadata_offset &&
	       a->metadata_size == b->metadata_size &&
	       a->runtime == b->runtime && a->headtype == b->headtype;
}

/*
 * Dormant private locked payload lease. Call in sleepable context, before
 * any codec, collection or pagemap locks. Caller owns stable inode/SB and
 * read-only backing lifetime and an empty lease; this is not mount trust.
 * Do not carry this locked page into existing unlocked collection queues.
 */
int z_erofs_mixed_ztail_payload_get(struct inode *inode,
		const struct z_erofs_mixed_ztail_profile *profile,
		const struct z_erofs_mixed_ztail_inode_identity *identity,
		const struct z_erofs_mixed_ztail_map_tag *expected,
		struct z_erofs_mixed_ztail_payload_lease *lease)
{
	struct super_block *sb = inode->i_sb;
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	struct z_erofs_mixed_ztail_payload_lease held = { 0 };
	struct inode *bd_inode;
	struct address_space *mapping;
	struct page *page;
	loff_t bdevbytes;
	int err;

	if (lease->page || !sb->s_bdev || !sb->s_bdev->bd_inode)
		return -EOPNOTSUPP;
	bd_inode = sb->s_bdev->bd_inode;
	mapping = bd_inode->i_mapping;
	bdevbytes = i_size_read(bd_inode);
	if (!mapping || mapping->host != bd_inode || bdevbytes <= 0 ||
	    !sbi->blocks || blknr_to_addr((u64)sbi->blocks) > (u64)bdevbytes)
		return -EOPNOTSUPP;

	might_sleep();
	/* Re-establish the actual index-derived tag before taking payload IO. */
	err = z_erofs_mixed_ztail_describe_tail(inode, profile, identity,
					      &held.tag);
	if (err)
		return err;
	if (!z_erofs_mixed_ztail_tag_equal(&held.tag, expected) ||
	    blknr_to_addr((u64)held.tag.metadata_block + 1) > (u64)bdevbytes)
		return -EOPNOTSUPP;

	page = erofs_get_meta_page(sb, held.tag.metadata_block);
	if (IS_ERR(page))
		return PTR_ERR(page);
	/* The getter owns exactly one locked page reference on success. */
	if (page->mapping != mapping || page->index != held.tag.metadata_block ||
	    !PageUptodate(page) || PageError(page) || PageDirty(page) ||
	    PageWriteback(page)) {
		unlock_page(page);
		put_page(page);
		return -EOPNOTSUPP;
	}

	held.inode = inode;
	held.sb = sb;
	held.mapping = mapping;
	held.page = page;
	/* Retain both lock and reference until the explicit private put. */
	*lease = held;
	return 0;
}

void z_erofs_mixed_ztail_payload_put(struct z_erofs_mixed_ztail_payload_lease *lease)
{
	if (lease->page) {
		unlock_page(lease->page);
		put_page(lease->page);
	}
	memset(lease, 0, sizeof(*lease));
}
#endif

static int erofs_map_blocks_flatmode(struct inode *inode,
				     struct erofs_map_blocks *map,
				     int flags)
{
	int err = 0;
	erofs_blk_t nblocks, lastblk;
	u64 offset = map->m_la;
	struct erofs_inode *vi = EROFS_I(inode);
	bool tailendpacking = (vi->datalayout == EROFS_INODE_FLAT_INLINE);

	trace_erofs_map_blocks_flatmode_enter(inode, map, flags);

	nblocks = DIV_ROUND_UP(inode->i_size, PAGE_SIZE);
	lastblk = nblocks - tailendpacking;

	if (offset >= inode->i_size) {
		/* leave out-of-bound access unmapped */
		map->m_flags = 0;
		map->m_plen = 0;
		goto out;
	}

	/* there is no hole in flatmode */
	map->m_flags = EROFS_MAP_MAPPED;

	if (offset < blknr_to_addr(lastblk)) {
		map->m_pa = blknr_to_addr(vi->raw_blkaddr) + map->m_la;
		map->m_plen = blknr_to_addr(lastblk) - offset;
	} else if (tailendpacking) {
		/* 2 - inode inline B: inode, [xattrs], inline last blk... */
		struct erofs_sb_info *sbi = EROFS_SB(inode->i_sb);

		map->m_pa = iloc(sbi, vi->nid) + vi->inode_isize +
			vi->xattr_isize + erofs_blkoff(map->m_la);
		map->m_plen = inode->i_size - offset;

		/* inline data should be located in one meta block */
		if (erofs_blkoff(map->m_pa) + map->m_plen > PAGE_SIZE) {
			erofs_err(inode->i_sb,
				  "inline data cross block boundary @ nid %llu",
				  vi->nid);
			DBG_BUGON(1);
			err = -EFSCORRUPTED;
			goto err_out;
		}

		map->m_flags |= EROFS_MAP_META;
	} else {
		erofs_err(inode->i_sb,
			  "internal error @ nid: %llu (size %llu), m_la 0x%llx",
			  vi->nid, inode->i_size, map->m_la);
		DBG_BUGON(1);
		err = -EIO;
		goto err_out;
	}

out:
	map->m_llen = map->m_plen;

err_out:
	trace_erofs_map_blocks_flatmode_exit(inode, map, flags, 0);
	return err;
}

#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
/* Adapt canonical chunk-map positions to the old raw BIO path, which
 * expects m_pa and m_plen to start at the requested logical page.
 */
static int erofs_map_chunk(struct inode *inode, struct erofs_map_blocks *map)
{
	struct super_block *sb = inode->i_sb;
	struct erofs_inode *vi = EROFS_I(inode);
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	u64 offset = map->m_la, size = i_size_read(inode);
	u64 chunklen = 1ULL << vi->chunkbits;
	u64 chunknr, logical, length, delta;
	erofs_off_t table, pos;
	unsigned int unit;
	struct page *page;
	erofs_blk_t addr;
	int err;

	map->m_flags = 0;
	map->m_pa = map->m_plen = map->m_llen = 0;
	if (offset >= size)
		return 0;
	err = erofs_chunk_table(inode, &table, &unit);
	if (err)
		return err;
	chunknr = offset >> vi->chunkbits;
	logical = chunknr << vi->chunkbits;
	delta = offset - logical;
	length = min_t(u64, chunklen, round_up(size - logical, (u64)EROFS_BLKSIZ));
	pos = table + unit * chunknr;

	page = erofs_get_meta_page(sb, erofs_blknr(pos));
	if (IS_ERR(page))
		return PTR_ERR(page);
	if (vi->chunkformat & EROFS_CHUNK_FORMAT_INDEXES) {
		const struct erofs_inode_chunk_index *idx =
			page_address(page) + erofs_blkoff(pos);

		if (idx->advise || idx->device_id) {
			err = -EOPNOTSUPP;
			goto out;
		}
		addr = le32_to_cpu(idx->blkaddr);
	} else {
		const __le32 *blkaddr = page_address(page) + erofs_blkoff(pos);

		addr = le32_to_cpu(*blkaddr);
	}
	if (addr != EROFS_NULL_ADDR) {
		if (!addr || addr >= sbi->blocks ||
		    erofs_blknr(length) > sbi->blocks - addr) {
			err = -EFSCORRUPTED;
			goto out;
		}
		map->m_pa = blknr_to_addr(addr) + delta;
		map->m_flags = EROFS_MAP_MAPPED;
	}
	map->m_plen = map->m_llen = length - delta;
out:
	unlock_page(page);
	put_page(page);
	return err;
}
#endif

static int erofs_map_raw(struct inode *inode, struct erofs_map_blocks *map,
			 int flags)
{
#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
	if (EROFS_I(inode)->datalayout == EROFS_INODE_CHUNK_BASED)
		return erofs_map_chunk(inode, map);
#endif
	return erofs_map_blocks_flatmode(inode, map, flags);
}

static inline struct bio *erofs_read_raw_page(struct bio *bio,
					      struct address_space *mapping,
					      struct page *page,
					      erofs_off_t *last_block,
					      unsigned int nblocks,
					      bool ra)
{
	struct inode *const inode = mapping->host;
	struct super_block *const sb = inode->i_sb;
	erofs_off_t current_block = (erofs_off_t)page->index;
	int err;

	DBG_BUGON(!nblocks);

	if (PageUptodate(page)) {
		err = 0;
		goto has_updated;
	}

	/* note that for readpage case, bio also equals to NULL */
	if (bio &&
	    /* not continuous */
	    *last_block + 1 != current_block) {
submit_bio_retry:
		submit_bio(bio->bi_rw, bio);
		bio = NULL;
	}

	if (!bio) {
		struct erofs_map_blocks map = {
			.m_la = blknr_to_addr(current_block),
		};
		erofs_blk_t blknr;
		unsigned int blkoff;

		err = erofs_map_raw(inode, &map, EROFS_GET_BLOCKS_RAW);
		if (err)
			goto err_out;

		/* zero out the holed page */
		if (!(map.m_flags & EROFS_MAP_MAPPED)) {
			zero_user_segment(page, 0, PAGE_SIZE);
			SetPageUptodate(page);

			/* imply err = 0, see erofs_map_blocks */
			goto has_updated;
		}

		/* for RAW access mode, m_plen must be equal to m_llen */
		DBG_BUGON(map.m_plen != map.m_llen);

		blknr = erofs_blknr(map.m_pa);
		blkoff = erofs_blkoff(map.m_pa);

		/* deal with inline page */
		if (map.m_flags & EROFS_MAP_META) {
			void *vsrc, *vto;
			struct page *ipage;

			DBG_BUGON(map.m_plen > PAGE_SIZE);

			ipage = erofs_get_meta_page(inode->i_sb, blknr);

			if (IS_ERR(ipage)) {
				err = PTR_ERR(ipage);
				goto err_out;
			}

			vsrc = kmap_atomic(ipage);
			vto = kmap_atomic(page);
			memcpy(vto, vsrc + blkoff, map.m_plen);
			memset(vto + map.m_plen, 0, PAGE_SIZE - map.m_plen);
			kunmap_atomic(vto);
			kunmap_atomic(vsrc);
			flush_dcache_page(page);

			SetPageUptodate(page);
			/* TODO: could we unlock the page earlier? */
			unlock_page(ipage);
			put_page(ipage);

			/* imply err = 0, see erofs_map_blocks */
			goto has_updated;
		}

		/* pa must be block-aligned for raw reading */
		DBG_BUGON(erofs_blkoff(map.m_pa));

		/* max # of continuous pages */
		if (nblocks > DIV_ROUND_UP(map.m_plen, PAGE_SIZE))
			nblocks = DIV_ROUND_UP(map.m_plen, PAGE_SIZE);
		if (nblocks > BIO_MAX_PAGES)
			nblocks = BIO_MAX_PAGES;

		bio = bio_alloc(GFP_NOIO, nblocks);

		bio->bi_end_io = erofs_readendio;
		bio->bi_bdev = sb->s_bdev;
		bio->bi_sector = (sector_t)blknr <<
			LOG_SECTORS_PER_BLOCK;
		bio->bi_rw = ra ? READA : READ;
	}

	err = bio_add_page(bio, page, PAGE_SIZE, 0);
	/* out of the extent or bio is full */
	if (err < PAGE_SIZE)
		goto submit_bio_retry;

	*last_block = current_block;

	/* shift in advance in case of it followed by too many gaps */
	if (bio->bi_size >= bio->bi_max_vecs * PAGE_SIZE) {
		/* err should reassign to 0 after submitting */
		err = 0;
		goto submit_bio_out;
	}

	return bio;

err_out:
	/* for sync reading, set page error immediately */
	if (!ra) {
		SetPageError(page);
		ClearPageUptodate(page);
	}
has_updated:
	unlock_page(page);

	/* if updated manually, continuous pages has a gap */
	if (bio)
submit_bio_out:
		submit_bio(bio->bi_rw, bio);
	return err ? ERR_PTR(err) : NULL;
}

/*
 * since we dont have write or truncate flows, so no inode
 * locking needs to be held at the moment.
 */
static int erofs_raw_access_readpage(struct file *file, struct page *page)
{
	erofs_off_t last_block;
	struct bio *bio;

	trace_erofs_readpage(page, true);

	bio = erofs_read_raw_page(NULL, page->mapping,
				  page, &last_block, 1, false);

	if (IS_ERR(bio))
		return PTR_ERR(bio);

	DBG_BUGON(bio);	/* since we have only one bio -- must be NULL */
	return 0;
}

static int erofs_raw_access_readpages(struct file *filp,
				      struct address_space *mapping,
				      struct list_head *pages,
				      unsigned int nr_pages)
{
	erofs_off_t last_block;
	struct bio *bio = NULL;
	gfp_t gfp = mapping_gfp_mask(mapping) | __GFP_NORETRY | __GFP_NOWARN;
	struct page *page = list_entry(pages->prev, struct page, lru);

	trace_erofs_readpages(mapping->host, page, nr_pages, true);

	for (; nr_pages; --nr_pages) {
		page = list_entry(pages->prev, struct page, lru);

		prefetchw(&page->flags);
		list_del(&page->lru);

		if (!add_to_page_cache_lru(page, mapping, page->index, gfp)) {
			bio = erofs_read_raw_page(bio, mapping, page,
						  &last_block, nr_pages, true);

			/* all the page errors are ignored when readahead */
			if (IS_ERR(bio)) {
				pr_err("%s, readahead error at page %lu of nid %llu\n",
				       __func__, page->index,
				       EROFS_I(mapping->host)->nid);

				bio = NULL;
			}
		}

		/* pages could still be locked */
		put_page(page);
	}
	DBG_BUGON(!list_empty(pages));

	/* the rare case (end in gaps) */
	if (bio)
		submit_bio(bio->bi_rw, bio);
	return 0;
}

static sector_t erofs_bmap(struct address_space *mapping, sector_t block)
{
	struct inode *inode = mapping->host;
	struct erofs_map_blocks map = {
		.m_la = blknr_to_addr(block),
	};

	if (EROFS_I(inode)->datalayout == EROFS_INODE_FLAT_INLINE) {
		erofs_blk_t blks = i_size_read(inode) >> LOG_BLOCK_SIZE;

		if (block >= blks)
			return 0;
	}

	if (!erofs_map_raw(inode, &map, EROFS_GET_BLOCKS_RAW))
		return erofs_blknr(map.m_pa);

	return 0;
}

/* for uncompressed (aligned) files and raw access for other files */
const struct address_space_operations erofs_raw_access_aops = {
	.readpage = erofs_raw_access_readpage,
	.readpages = erofs_raw_access_readpages,
	.bmap = erofs_bmap,
};

#ifdef CONFIG_EROFS_FS_DIO
/* This legacy block-DIO port deliberately exposes only full raw blocks of
 * regular flat-plain files. The mounted bdev (including dm-verity when in
 * use) remains the sole I/O target, never a separate backing partition.
 */
bool erofs_dio_supported(struct inode *inode)
{
	const struct erofs_inode *vi = EROFS_I(inode);
	const u64 fsblocks = EROFS_I_SB(inode)->blocks;
	const u64 first = vi->raw_blkaddr;
	const loff_t size = i_size_read(inode);

	return S_ISREG(inode->i_mode) &&
		vi->datalayout == EROFS_INODE_FLAT_PLAIN &&
		inode->i_blkbits == LOG_BLOCK_SIZE && size > 0 &&
		!(size & (EROFS_BLKSIZ - 1)) && first > 0 && first < fsblocks &&
		((u64)size >> LOG_BLOCK_SIZE) <= fsblocks - first;
}

static int erofs_dio_get_block(struct inode *inode, sector_t block,
			       struct buffer_head *bh, int create)
{
	u64 blocks, requested;
	sector_t physical;

	if (create)
		return -EROFS;
	if (!erofs_dio_supported(inode))
		return -EOPNOTSUPP;
	blocks = (u64)i_size_read(inode) >> LOG_BLOCK_SIZE;
	if (block >= blocks)
		return 0; /* The block DIO core stops reading at EOF. */
	requested = bh->b_size >> LOG_BLOCK_SIZE;
	if (!requested)
		return -EINVAL;
	blocks = min_t(u64, blocks - block, requested);
	physical = (sector_t)EROFS_I(inode)->raw_blkaddr + block;
	map_bh(bh, inode->i_sb, physical);
	bh->b_size = (size_t)blocks << LOG_BLOCK_SIZE;
	return 0;
}

static ssize_t erofs_direct_IO(int rw, struct kiocb *iocb,
			       const struct iovec *iov, loff_t offset,
			       unsigned long nr_segs)
{
	struct inode *inode = iocb->ki_filp->f_mapping->host;

	if (rw != READ)
		return -EROFS;
	if (!erofs_dio_supported(inode))
		return -EOPNOTSUPP;
	return blockdev_direct_IO(READ, iocb, inode, iov, offset, nr_segs,
				  erofs_dio_get_block);
}

const struct address_space_operations erofs_direct_access_aops = {
	.readpage = erofs_raw_access_readpage,
	.readpages = erofs_raw_access_readpages,
	.bmap = erofs_bmap,
	.direct_IO = erofs_direct_IO,
};
#endif
