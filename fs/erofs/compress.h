/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2019 HUAWEI, Inc.
 *             https://www.huawei.com/
 */
#ifndef __EROFS_FS_COMPRESS_H
#define __EROFS_FS_COMPRESS_H

#include "internal.h"

enum {
	Z_EROFS_COMPRESSION_SHIFTED = Z_EROFS_COMPRESSION_MAX,
	/* Private runtime identity, not an on-disk algorithm value. */
	Z_EROFS_COMPRESSION_INTERLACED_RUNTIME = 0xfb,
	Z_EROFS_COMPRESSION_ZSTD_RUNTIME = 0xfc,
	Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME = 0xfd,
	Z_EROFS_COMPRESSION_DEFLATE_RUNTIME = 0xfe,
	Z_EROFS_COMPRESSION_RUNTIME_MAX
};

#ifdef CONFIG_EROFS_FS_ZIP
static inline bool z_erofs_compressed_packed(struct inode *inode)
{
#ifdef CONFIG_EROFS_FS_COMPRESSED_PACKED
	struct erofs_sb_info *sbi = EROFS_I_SB(inode);

	return erofs_whole_fragments(sbi) &&
	       (!erofs_fragment_lz4_8k(sbi) ||
		(IS_ENABLED(CONFIG_EROFS_FS_PARTIAL_FRAGMENTS_LZ4_8K_PACKED) &&
		 EROFS_I(inode)->inode_isize == sizeof(struct erofs_inode_compact))) &&
	       EROFS_I(inode)->nid == sbi->packed_nid &&
	       EROFS_I(inode)->datalayout == EROFS_INODE_FLAT_COMPRESSION;
#else
	return false;
#endif
}
#ifdef CONFIG_EROFS_FS_COMPRESSED_PACKED
int z_erofs_validate_packed_inode(struct inode *inode);
#endif
static inline bool z_erofs_partial_fragment(struct inode *inode)
{
#ifdef CONFIG_EROFS_FS_PARTIAL_FRAGMENTS
	struct erofs_sb_info *sbi = EROFS_I_SB(inode);

	return erofs_whole_fragments(sbi) &&
	       EROFS_I(inode)->nid != sbi->packed_nid &&
	       EROFS_I(inode)->datalayout == EROFS_INODE_FLAT_COMPRESSION;
#else
	return false;
#endif
}
/* The fragment owner uses separate physical inputs, never metadata input.
 * The selected wide profile permits a second LZ4 input page only; the
 * packed inode has its own narrower physical limit; the interlaced
 * literal remains one page.
 */
static inline bool z_erofs_fragment_blocks_allowed(struct erofs_sb_info *sbi,
						   u8 runtime,
						   unsigned int blocks)
{
	if (runtime == Z_EROFS_COMPRESSION_INTERLACED_RUNTIME)
		return blocks == 1;
	if (runtime != Z_EROFS_COMPRESSION_LZ4)
		return false;
	return blocks == 1 || (blocks == 2 && erofs_fragment_lz4_8k(sbi) &&
			      erofs_lz4_multiblock_supported(sbi, 2 * PAGE_SIZE));
}

/* The wide ordinary file policy never widens the held packed owner. */
static inline bool z_erofs_fragment_inode_blocks_allowed(struct inode *inode,
							 u8 runtime,
							 unsigned int blocks)
{
	return z_erofs_fragment_blocks_allowed(EROFS_I_SB(inode), runtime, blocks) &&
	       (!z_erofs_compressed_packed(inode) || blocks == 1);
}

static inline bool z_erofs_compressed_fragment(struct inode *inode)
{
	return z_erofs_compressed_packed(inode) || z_erofs_partial_fragment(inode);
}
#ifdef CONFIG_EROFS_FS_PARTIAL_FRAGMENTS
int z_erofs_fill_partial_inode(struct inode *inode);
#endif
/*
 * The existing pure superblock codec policy. The mapper passes its
 * validated inode LZ4 identity; the collector still requires LZ4 for
 * non-single-codec superblocks, exactly as before.
 */
static inline u8 z_erofs_pure_runtime_format(struct erofs_sb_info *sbi,
					    bool zipped, u8 lz4_identity)
{
	if (!zipped)
		return Z_EROFS_COMPRESSION_SHIFTED;
	if (erofs_sb_is_deflate(sbi))
		return Z_EROFS_COMPRESSION_DEFLATE_RUNTIME;
	if (erofs_sb_is_microlzma(sbi))
		return Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME;
	if (erofs_sb_is_zstd(sbi))
		return Z_EROFS_COMPRESSION_ZSTD_RUNTIME;
	return lz4_identity;
}

/* Private two-page policy is distinct from disk compression records and LZ4. */
static inline bool z_erofs_pure_stream_8k(struct erofs_sb_info *sbi)
{
	return sbi->pure_stream_8k_runtime && erofs_sb_uses_single_codec(sbi) &&
	       sbi->pure_stream_8k_runtime == z_erofs_pure_runtime_format(sbi, true, 0);
}

static inline bool z_erofs_pure_stream_8k_blocks(struct erofs_sb_info *sbi,
						 unsigned int runtime, unsigned int blocks)
{
	return z_erofs_pure_stream_8k(sbi) &&
	       ((runtime == Z_EROFS_COMPRESSION_SHIFTED && blocks == 1) ||
		(runtime == sbi->pure_stream_8k_runtime && (blocks == 1 || blocks == 2)));
}

int erofs_prepare_pure_stream_8k(struct super_block *sb, u8 runtime);

#endif

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
struct z_erofs_mixed_inode_identity;
int z_erofs_mixed_map_format(const struct z_erofs_mixed_inode_identity *identity,
			    unsigned int headtype, struct erofs_map_blocks *map);
int z_erofs_mixed_map_index(struct inode *inode,
			   const struct erofs_map_blocks *map,
			   const struct z_erofs_mixed_inode_identity *identity,
			   unsigned int headtype, struct page *page,
			   u64 pos, unsigned int *index);
struct z_erofs_mixed_cfgs;
struct z_erofs_decompress_req;
int z_erofs_mixed_request_check(const struct z_erofs_mixed_cfgs *cfg,
				const struct z_erofs_decompress_req *rq);

#endif

struct z_erofs_decompress_req {
	struct super_block *sb;
	struct page **in, **out;

	unsigned short pageofs_out;
	/* Private metadata input is a byte span within a single page. */
	unsigned short pageofs_in;
	bool metadata_input;
	unsigned int inputsize, outputsize;

	/* indicate the algorithm will be used for decompression */
	unsigned int alg;
	bool inplace_io, partial_decoding;
};

/* some special page->private (unsigned long, see below) */
#define Z_EROFS_SHORTLIVED_PAGE		(-1UL << 2)
#define Z_EROFS_PREALLOCATED_PAGE	(-2UL << 2)

/*
 * For all pages in a pcluster, page->private should be one of
 * Type                         Last 2bits      page->private
 * short-lived page             00              Z_EROFS_SHORTLIVED_PAGE
 * preallocated page (tryalloc) 00              Z_EROFS_PREALLOCATED_PAGE
 * cached/managed page          00              pointer to z_erofs_pcluster
 * online page (file-backed,    01/10/11        sub-index << 2 | count
 *              some pages can be used for inplace I/O)
 *
 * page->mapping should be one of
 * Type                 page->mapping
 * short-lived page     NULL
 * preallocated page    NULL
 * cached/managed page  non-NULL or NULL (invalidated/truncated page)
 * online page          non-NULL
 *
 * For all managed pages, PG_private should be set with 1 extra refcount,
 * which is used for page reclaim / migration.
 */

/*
 * short-lived pages are pages directly from buddy system with specific
 * page->private (no need to set PagePrivate since these are non-LRU /
 * non-movable pages and bypass reclaim / migration code).
 */
static inline bool z_erofs_is_shortlived_page(struct page *page)
{
	if (page->private != Z_EROFS_SHORTLIVED_PAGE)
		return false;

	DBG_BUGON(page->mapping);
	return true;
}

static inline bool z_erofs_put_shortlivedpage(struct list_head *pagepool,
					      struct page *page)
{
	if (!z_erofs_is_shortlived_page(page))
		return false;

	/* short-lived pages should not be used by others at the same time */
	if (page_count(page) > 1) {
		put_page(page);
	} else {
		/* follow the pcluster rule above. */
		set_page_private(page, 0);
		list_add(&page->lru, pagepool);
	}
	return true;
}

struct z_erofs_deflate_ctx;
struct xz_dec_microlzma;
struct z_erofs_zstd_ctx;
int z_erofs_decompress(struct z_erofs_decompress_req *rq,
		       struct list_head *pagepool,
		       struct z_erofs_deflate_ctx *ctx,
		       struct xz_dec_microlzma *microlzma,
		       struct z_erofs_zstd_ctx *zstd);

#endif
