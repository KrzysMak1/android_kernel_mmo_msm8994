// SPDX-License-Identifier: GPL-2.0-only
#include "mixed_worker.h"
#include "mixed_identity.h"
#include "deflate.h"
#include "microlzma.h"
#include "zstd_workspace.h"

/*
 * Dormant immutable config owner. A future mount caller must own the
 * pinned, not-yet-published SB, its verified block 0 and its pure admission
 * checks. On any failure it must abort, never fall back to another format.
 * This function does not publish available_compr_algs or admit an image.
 */
int erofs_prepare_mixed_config(struct super_block *sb,
			      struct erofs_super_block *dsb)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	struct z_erofs_mixed_cfgs cfg;
	unsigned int mask;
	int ret;

	if (READ_ONCE(sbi->mixed_cfg_ready) || sbi->sb_size != sizeof(*dsb) ||
	    sbi->feature_compat != le32_to_cpu(dsb->feature_compat) ||
	    sbi->feature_incompat != le32_to_cpu(dsb->feature_incompat) ||
	    ((sbi->feature_compat & EROFS_FEATURE_COMPAT_XATTR_FILTER) &&
	     !IS_ENABLED(CONFIG_EROFS_FS_SINGLE_CODEC_XATTR_FILTER)))
		return -EOPNOTSUPP;
	ret = z_erofs_parse_mixed_cfg_records(dsb,
				EROFS_BLKSIZ - EROFS_SUPER_OFFSET, &cfg);
	if (ret)
		return ret;
	mask = cfg.disk_mask;
	if ((mask & Z_EROFS_DEFLATE_DISK_MASK) &&
	    (!IS_ENABLED(CONFIG_EROFS_FS_ZIP_DEFLATE_SINGLE) ||
	     !z_erofs_deflate_context_ready()))
		return -EOPNOTSUPP;
	if ((mask & Z_EROFS_MICROLZMA_DISK_MASK) &&
	    (!IS_ENABLED(CONFIG_EROFS_FS_ZIP_MICROLZMA_SINGLE) ||
	     !z_erofs_microlzma_context_ready()))
		return -EOPNOTSUPP;
	if ((mask & Z_EROFS_ZSTD_DISK_MASK) &&
	    (!IS_ENABLED(CONFIG_EROFS_FS_ZIP_ZSTD_SINGLE) ||
	     !z_erofs_zstd_context_ready()))
		return -EOPNOTSUPP;
	if (mask & (1U << Z_EROFS_COMPRESSION_LZ4)) {
		struct z_erofs_lz4_cfgs lz4 = {
			.max_distance = cpu_to_le16(cfg.lz4_distance),
			.max_pclusterblks = cpu_to_le16(cfg.lz4_pcluster_blocks),
		};

		if (!IS_ENABLED(CONFIG_EROFS_FS_LZ4_8K_PCLUSTER))
			return -EOPNOTSUPP;
		ret = z_erofs_load_lz4_config(sb, dsb, &lz4, sizeof(lz4));
		if (ret)
			return ret;
	}

	/* Embedded storage survives until SB teardown and is never replaced. */
	sbi->mixed_cfg = cfg;
	smp_store_release(&sbi->mixed_cfg_ready, 1UL);
	return 0;
}

const struct z_erofs_mixed_cfgs *erofs_mixed_config(struct super_block *sb)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);

	return smp_load_acquire(&sbi->mixed_cfg_ready) ?
				&sbi->mixed_cfg : NULL;
}

/*
 * Sleepable lease acquisition must precede collection or pagemap locks,
 * just like the existing pure worker. Exactly one optional codec
 * workspace is acquired, or none for LZ4/SHIFTED. No current worker calls.
 */
int z_erofs_mixed_worker_get(struct super_block *sb, unsigned int runtime,
			    struct z_erofs_mixed_worker *worker)
{
	struct z_erofs_mixed_worker lease = {
		.sb = sb,
		.cfg = erofs_mixed_config(sb),
		.runtime = runtime,
	};

	if (!lease.cfg || !z_erofs_mixed_runtime_allowed(lease.cfg, runtime))
		return -EOPNOTSUPP;

	switch (runtime) {
	case Z_EROFS_COMPRESSION_DEFLATE_RUNTIME:
		lease.deflate = z_erofs_deflate_context_get();
		if (!lease.deflate)
			return -EOPNOTSUPP;
		break;
	case Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME:
		lease.microlzma = z_erofs_microlzma_context_get();
		if (!lease.microlzma)
			return -EOPNOTSUPP;
		break;
	case Z_EROFS_COMPRESSION_ZSTD_RUNTIME:
		lease.zstd = z_erofs_zstd_context_get();
		if (!lease.zstd)
			return -EOPNOTSUPP;
		break;
	case Z_EROFS_COMPRESSION_LZ4:
	case Z_EROFS_COMPRESSION_SHIFTED:
		break;
	default:
		return -EOPNOTSUPP;
	}
	*worker = lease;
	return 0;
}

void z_erofs_mixed_worker_put(struct z_erofs_mixed_worker *worker)
{
	z_erofs_zstd_context_put(worker->zstd);
	z_erofs_microlzma_context_put(worker->microlzma);
	z_erofs_deflate_context_put(worker->deflate);
	memset(worker, 0, sizeof(*worker));
}

/* The caller retains the acquired lease until decode/cleanup completes. */
int z_erofs_mixed_worker_decompress(struct z_erofs_mixed_worker *worker,
				   struct z_erofs_decompress_req *rq,
				   struct list_head *pagepool)
{
	int ret;

	if (!worker->cfg || rq->sb != worker->sb ||
	    rq->alg != worker->runtime ||
	    erofs_mixed_config(worker->sb) != worker->cfg)
		return -EOPNOTSUPP;
	ret = z_erofs_mixed_request_check(worker->cfg, rq);
	if (ret)
		return ret;
	return z_erofs_decompress(rq, pagepool, worker->deflate,
				 worker->microlzma, worker->zstd);
}
