/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __EROFS_BOUNDED_GEOMETRY_H
#define __EROFS_BOUNDED_GEOMETRY_H

#include "internal.h"

/* The existing mixed checked owner is built-in with ZIP/XATTR/SECURITY.
 * Pure preparation has the same prerequisites and no mount caller. Keep
 * ordinary nonselected and modular builds on their original path.
 */
#if defined(CONFIG_EROFS_FS_WHOLE_FRAGMENTS) || \
    defined(CONFIG_EROFS_FS_EXTENT_DEDUPE) || \
    defined(CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP) || \
    (defined(CONFIG_EROFS_FS) && defined(CONFIG_EROFS_FS_ZIP) && \
     defined(CONFIG_EROFS_FS_XATTR) && defined(CONFIG_EROFS_FS_SECURITY) && \
     defined(CONFIG_EROFS_FS_LZ4_8K_PCLUSTER) && \
     (defined(CONFIG_EROFS_FS_ZIP_DEFLATE_SINGLE) || \
      defined(CONFIG_EROFS_FS_ZIP_MICROLZMA_SINGLE) || \
      defined(CONFIG_EROFS_FS_ZIP_ZSTD_SINGLE)))
#define EROFS_BOUNDED_GEOMETRY
#include "compress.h"
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
#include "mixed_worker.h"
#endif

static inline bool erofs_bounded_geometry_enabled(struct super_block *sb)
{
	if (erofs_whole_fragments(EROFS_SB(sb)) ||
	    erofs_extent_dedupe(EROFS_SB(sb)))
		return true;
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
	if (erofs_mixed_config(sb))
		return true;
#endif
	return z_erofs_pure_stream_8k(EROFS_SB(sb));
}

bool erofs_bounded_inode_span_valid(struct erofs_sb_info *sbi,
				   erofs_nid_t nid, u64 bytes);
int erofs_bounded_flat_geometry(struct inode *inode);
int erofs_bounded_root_geometry(struct inode *inode);
#endif
#endif
