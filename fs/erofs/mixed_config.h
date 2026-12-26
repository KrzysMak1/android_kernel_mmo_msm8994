/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __EROFS_MIXED_CONFIG_H
#define __EROFS_MIXED_CONFIG_H

#include "internal.h"


int z_erofs_parse_mixed_cfg_records(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out);
int z_erofs_parse_mixed_cfg_records_8k(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out);
#endif
