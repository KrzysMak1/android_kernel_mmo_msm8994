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

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
/*
 * Caller pins the still-unpublished SB and stable read-only backing and
 * supplies the original VFS read-only request independently of s_flags.
 * Return only a caller-owned CPU description; no profile is published.
 */
int erofs_check_private_ztail_profile(struct super_block *sb,
		bool requested_ro, struct z_erofs_mixed_ztail_profile *out);
int erofs_install_checked_mixed_config(struct super_block *sb, void *block0);
int erofs_superblock_csum_verify(struct super_block *sb, void *sbdata);
#endif

int erofs_prepare_mixed_config(struct super_block *sb,
			      struct erofs_super_block *dsb);
int erofs_prepare_mixed_config_8k(struct super_block *sb,
			      struct erofs_super_block *dsb);
int erofs_prepare_mixed_config_16k(struct super_block *sb,
			      struct erofs_super_block *dsb);
int erofs_prepare_mixed_config_32k(struct super_block *sb,
			      struct erofs_super_block *dsb);
int erofs_prepare_mixed_config_64k(struct super_block *sb,
			      struct erofs_super_block *dsb);
int erofs_prepare_mixed_stream_8k_config(struct super_block *sb,
			      struct erofs_super_block *dsb, bool lz4_8k,
			      unsigned int stream_8k_mask);
const struct z_erofs_mixed_cfgs *erofs_mixed_config(struct super_block *sb);
int z_erofs_mixed_worker_get(struct super_block *sb, unsigned int runtime,
			    struct z_erofs_mixed_worker *worker);
void z_erofs_mixed_worker_put(struct z_erofs_mixed_worker *worker);
int z_erofs_mixed_worker_decompress(struct z_erofs_mixed_worker *worker,
				   struct z_erofs_decompress_req *rq,
				   struct list_head *pagepool);
#endif
