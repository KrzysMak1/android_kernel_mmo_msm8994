/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __EROFS_MIXED_CONFIG_H
#define __EROFS_MIXED_CONFIG_H

#include "internal.h"

/*
 * An isolated CPU-order description of the validated disk records.
 * The mask is the on-disk algorithm bitmap, never a runtime codec ID.
 * Absent algorithm fields stay zero. No workspace or sbi state is owned.
 */
struct z_erofs_mixed_cfgs {
	u16 disk_mask;
	u16 record_bytes;
	u16 lz4_distance;
	u16 lz4_pcluster_blocks;
	u32 microlzma_dict;
	u8 deflate_windowbits;
	u8 zstd_windowlog;
};

int z_erofs_parse_mixed_cfg_records(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out);
#endif
