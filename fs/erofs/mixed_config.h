/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __EROFS_MIXED_CONFIG_H
#define __EROFS_MIXED_CONFIG_H

#include "internal.h"

/* Do not broaden Z_EROFS_ALL_COMPR_ALGS or the existing pure loaders. */
#define Z_EROFS_MIXED_DISK_MASK ((1U << Z_EROFS_COMPRESSION_LZ4) | \
				 Z_EROFS_MICROLZMA_DISK_MASK | \
				 Z_EROFS_DEFLATE_DISK_MASK | \
				 Z_EROFS_ZSTD_DISK_MASK)


int z_erofs_parse_mixed_cfg_records(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out);
int z_erofs_parse_mixed_cfg_records_8k(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out);
int z_erofs_parse_mixed_cfg_records_16k(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out);
int z_erofs_parse_mixed_cfg_records_32k(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out);
int z_erofs_parse_mixed_cfg_records_64k(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out);
/* Separate CPU-only description; never embedded/published by current SB. */
struct z_erofs_mixed_ztail_profile {
	struct z_erofs_mixed_cfgs records;
};

int z_erofs_parse_mixed_ztail_profile(const struct erofs_super_block *dsb,
				     size_t sb_bytes,
				     struct z_erofs_mixed_ztail_profile *out);
#endif
