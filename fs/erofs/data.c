// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2017-2018 HUAWEI, Inc.
 *             https://www.huawei.com/
 */
#include "internal.h"
#include <linux/prefetch.h>
#include <linux/fiemap.h>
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

/* Seek across the existing immutable chunk map, not the physical device.
 * The raw mapper normalizes its length to the requested byte offset and
 * releases its metadata page before returning. Commit f_pos only when
 * an ordinary seek result is known, via the existing VFS implementation.
 */
static loff_t erofs_chunk_llseek(struct file *file, loff_t offset, int whence)
{
	struct inode *inode = file->f_mapping->host;
	const loff_t size = i_size_read(inode);
	const bool seekdata = whence == SEEK_DATA;

	if (whence != SEEK_DATA && whence != SEEK_HOLE)
		return generic_file_llseek(file, offset, whence);
	if (offset < 0)
		return -EINVAL;
	if (offset >= size)
		return -ENXIO;

	while (offset < size) {
		struct erofs_map_blocks map = { .m_la = offset };
		int err = erofs_map_chunk(inode, &map);

		if (err)
			return err;
		if (!map.m_llen)
			return -EIO;
		if (!!(map.m_flags & EROFS_MAP_MAPPED) == seekdata)
			break;

		offset += min_t(u64, map.m_llen, size - offset);
		cond_resched();
	}
	if (offset == size && seekdata)
		return -ENXIO;
	return generic_file_llseek(file, offset, SEEK_SET);
}

const struct file_operations erofs_chunk_ro_fops = {
	.llseek		= erofs_chunk_llseek,
	.read		= do_sync_read,
	.aio_read	= generic_file_aio_read,
	.mmap		= generic_file_readonly_mmap,
	.splice_read	= generic_file_splice_read,
};
#endif

#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
/*
 * Report whole allocated chunk extents intersecting the requested range.
 * The existing mapper owns and releases the metadata page.  A pending
 * mapped extent permits EOF-LAST reporting without exposing holes.
 */
static int erofs_chunk_fiemap_emit(struct fiemap_extent_info *info,
				 const struct erofs_map_blocks *map, u32 flags)
{
	if (!info->fi_extents_max && info->fi_extents_mapped == UINT_MAX)
		return -EOVERFLOW;
	return fiemap_fill_next_extent(info, map->m_la, map->m_pa,
				       map->m_llen, flags);
}

int erofs_chunk_fiemap(struct inode *inode, struct fiemap_extent_info *info,
		      u64 start, u64 len)
{
	const u64 size = i_size_read(inode);
	const u64 chunklen = 1ULL << EROFS_I(inode)->chunkbits;
	struct erofs_map_blocks pending = {};
	u64 pos, end;
	int err;

	err = fiemap_check_flags(info, FIEMAP_FLAG_SYNC);
	if (err)
		return err;
	if (start >= size || !len)
		return 0;

	end = start + min_t(u64, len, size - start);
	pos = start & ~(chunklen - 1);
	while (pos < end) {
		struct erofs_map_blocks map = { .m_la = pos };

		err = erofs_map_chunk(inode, &map);
		if (err)
			return err;
		if (!map.m_llen || map.m_llen > chunklen ||
		    map.m_la != pos)
			return -EFSCORRUPTED;
		if (map.m_flags & EROFS_MAP_MAPPED) {
			if (pending.m_llen) {
				err = erofs_chunk_fiemap_emit(info, &pending, 0);
				if (err)
					return err < 0 ? err : 0;
			}
			pending = map;
		}
		pos += map.m_llen;
		cond_resched();
	}
	if (!pending.m_llen)
		return 0;
	err = erofs_chunk_fiemap_emit(info, &pending,
				     pos >= size ? FIEMAP_EXTENT_LAST : 0);
	return err < 0 ? err : 0;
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
/* This legacy block-DIO port exposes only full raw blocks of regular
 * flat-plain or admitted chunk-based files. The mounted bdev (including
 * dm-verity when in use) remains the sole I/O target.
 */
bool erofs_dio_supported(struct inode *inode)
{
	const struct erofs_inode *vi = EROFS_I(inode);
	const u64 fsblocks = EROFS_I_SB(inode)->blocks;
	const u64 first = vi->raw_blkaddr;
	const loff_t size = i_size_read(inode);

	if (!S_ISREG(inode->i_mode) || inode->i_blkbits != LOG_BLOCK_SIZE ||
	    size <= 0 || (size & (EROFS_BLKSIZ - 1)))
		return false;
#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
	if (vi->datalayout == EROFS_INODE_CHUNK_BASED) {
		erofs_off_t table;
		unsigned int unit;

		return !erofs_chunk_table(inode, &table, &unit);
	}
#endif
	return vi->datalayout == EROFS_INODE_FLAT_PLAIN &&
		first > 0 && first < fsblocks &&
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
#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
	if (EROFS_I(inode)->datalayout == EROFS_INODE_CHUNK_BASED) {
		struct erofs_map_blocks map = { .m_la = blknr_to_addr(block) };
		int err = erofs_map_chunk(inode, &map);

		if (err)
			return err;
		if (!map.m_llen || map.m_llen != map.m_plen ||
		    !PAGE_ALIGNED(map.m_llen) ||
		    (map.m_llen >> LOG_BLOCK_SIZE) > blocks - block)
			return -EFSCORRUPTED;
		requested = min_t(u64, requested, map.m_llen >> LOG_BLOCK_SIZE);
		if (map.m_flags & EROFS_MAP_MAPPED) {
			if (!PAGE_ALIGNED(map.m_pa))
				return -EFSCORRUPTED;
			map_bh(bh, inode->i_sb, erofs_blknr(map.m_pa));
		} else {
			clear_buffer_mapped(bh);
		}
		bh->b_size = (size_t)requested << LOG_BLOCK_SIZE;
		return 0;
	}
#endif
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
