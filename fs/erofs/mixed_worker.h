/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __EROFS_MIXED_WORKER_H
#define __EROFS_MIXED_WORKER_H

#include "mixed_config.h"
#include "compress.h"

/* In-memory only; the worker caller pins SB and owns the sleepable lease. */
struct z_erofs_mixed_worker {
	struct super_block *sb;
	const struct z_erofs_mixed_cfgs *cfg;
	unsigned int runtime;
	struct z_erofs_deflate_ctx *deflate;
	struct xz_dec_microlzma *microlzma;
	struct z_erofs_zstd_ctx *zstd;
};

int erofs_prepare_mixed_config(struct super_block *sb,
			      struct erofs_super_block *dsb);
const struct z_erofs_mixed_cfgs *erofs_mixed_config(struct super_block *sb);
int z_erofs_mixed_worker_get(struct super_block *sb, unsigned int runtime,
			    struct z_erofs_mixed_worker *worker);
void z_erofs_mixed_worker_put(struct z_erofs_mixed_worker *worker);
int z_erofs_mixed_worker_decompress(struct z_erofs_mixed_worker *worker,
				   struct z_erofs_decompress_req *rq,
				   struct list_head *pagepool);
#endif
