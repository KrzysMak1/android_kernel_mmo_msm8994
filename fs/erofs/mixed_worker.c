// SPDX-License-Identifier: GPL-2.0-only
#include "mixed_worker.h"
#include "bounded_geometry.h"
#include "mixed_identity.h"
#include "deflate.h"
#include "microlzma.h"
#include "zstd_workspace.h"

/*
 * Dormant immutable config owner. A future mount caller must own the
 * pinned, not-yet-published SB, its verified block 0 and its pure admission
 * checks. On any failure it must abort, never fall back to another format.
 * Only the checked installer may also publish available_compr_algs.
 * Only the checked installer has a current mount caller.
 */
static int __erofs_prepare_mixed_config(struct super_block *sb,
					struct erofs_super_block *dsb,
					bool publish_mask, unsigned int lz4_blocks,
					unsigned int stream_8k_mask)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	struct z_erofs_mixed_cfgs cfg;
	unsigned int mask;
	int ret;

#ifndef CONFIG_EROFS_FS_MIXED_LZ4_8K_ADMISSION
	if (publish_mask && lz4_blocks == 2)
		return -EOPNOTSUPP;
#endif
#ifndef CONFIG_EROFS_FS_MIXED_LZ4_16K_ADMISSION
	if (publish_mask && lz4_blocks == 4)
		return -EOPNOTSUPP;
#endif
#ifndef CONFIG_EROFS_FS_MIXED_LZ4_32K_ADMISSION
	if (publish_mask && lz4_blocks == 8)
		return -EOPNOTSUPP;
#endif
#ifndef CONFIG_EROFS_FS_MIXED_LZ4_64K_ADMISSION
	if (publish_mask && lz4_blocks == 16)
		return -EOPNOTSUPP;
#endif
	/* Exact cap4/8/16 policy; stream input remains one page. */
	if ((lz4_blocks == 4 || lz4_blocks == 8 || lz4_blocks == 16) && (stream_8k_mask ||
	    !IS_ENABLED(CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP) ||
	    !IS_ENABLED(CONFIG_EROFS_FS_LZ4_64K_PCLUSTER) ||
	    !IS_ENABLED(CONFIG_EROFS_FS_LEGACY_DONTALLOC) ||
	    IS_ENABLED(CONFIG_EROFS_FS_DIO) || sb->s_root ||
	    !(sb->s_flags & MS_RDONLY) || sbi->available_compr_algs ||
	    sbi->pure_stream_8k_runtime))
		return -EOPNOTSUPP;
	if (lz4_blocks != 1 && lz4_blocks != 2 && lz4_blocks != 4 &&
	    lz4_blocks != 8 && lz4_blocks != 16)
		return -EOPNOTSUPP;
	/* Stream physical width is explicit owner policy, never disk width. */
#ifndef CONFIG_EROFS_FS_MIXED_STREAM_8K_ADMISSION
	if (publish_mask && stream_8k_mask)
		return -EOPNOTSUPP;
#endif
	if (stream_8k_mask && !IS_ENABLED(CONFIG_EROFS_FS_LZ4_8K_PCLUSTER))
		return -EOPNOTSUPP;
	if (READ_ONCE(sbi->mixed_cfg_ready) || sbi->sb_size != sizeof(*dsb) ||
	    sbi->feature_compat != le32_to_cpu(dsb->feature_compat) ||
	    sbi->feature_incompat != le32_to_cpu(dsb->feature_incompat) ||
	    ((sbi->feature_compat & EROFS_FEATURE_COMPAT_XATTR_FILTER) &&
	     !IS_ENABLED(CONFIG_EROFS_FS_SINGLE_CODEC_XATTR_FILTER)))
		return -EOPNOTSUPP;
	if (lz4_blocks == 16)
		ret = z_erofs_parse_mixed_cfg_records_64k(dsb,
				EROFS_BLKSIZ - EROFS_SUPER_OFFSET, &cfg);
	else if (lz4_blocks == 8)
		ret = z_erofs_parse_mixed_cfg_records_32k(dsb,
				EROFS_BLKSIZ - EROFS_SUPER_OFFSET, &cfg);
	else if (lz4_blocks == 4)
		ret = z_erofs_parse_mixed_cfg_records_16k(dsb,
				EROFS_BLKSIZ - EROFS_SUPER_OFFSET, &cfg);
	else if (lz4_blocks == 2)
		ret = z_erofs_parse_mixed_cfg_records_8k(dsb,
				EROFS_BLKSIZ - EROFS_SUPER_OFFSET, &cfg);
	else
		ret = z_erofs_parse_mixed_cfg_records(dsb,
				EROFS_BLKSIZ - EROFS_SUPER_OFFSET, &cfg);
	if (ret)
		return ret;
	mask = cfg.disk_mask;
	if (stream_8k_mask & ~(Z_EROFS_MICROLZMA_DISK_MASK |
			       Z_EROFS_DEFLATE_DISK_MASK |
			       Z_EROFS_ZSTD_DISK_MASK) ||
	    (stream_8k_mask & ~mask))
		return -EOPNOTSUPP;
	cfg.stream_8k_mask = stream_8k_mask;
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
	if (publish_mask)
		sbi->available_compr_algs = cfg.disk_mask;
	smp_store_release(&sbi->mixed_cfg_ready, 1UL);
	return 0;
}

int erofs_prepare_mixed_config(struct super_block *sb,
			      struct erofs_super_block *dsb)
{
	return __erofs_prepare_mixed_config(sb, dsb, false, 1, 0);
}

/* Dormant private owner preparation: no checked installer/mount caller. */
int erofs_prepare_mixed_config_8k(struct super_block *sb,
			      struct erofs_super_block *dsb)
{
	return __erofs_prepare_mixed_config(sb, dsb, false, 2, 0);
}

/* Dormant exact mask15 cap4 LZ4 owner; other streams only one page. */
int erofs_prepare_mixed_config_16k(struct super_block *sb,
			      struct erofs_super_block *dsb)
{
	return __erofs_prepare_mixed_config(sb, dsb, false, 4, 0);
}

/* Dormant exact mask15 cap8 LZ4 owner; other streams only one page. */
int erofs_prepare_mixed_config_32k(struct super_block *sb,
			      struct erofs_super_block *dsb)
{
	return __erofs_prepare_mixed_config(sb, dsb, false, 8, 0);
}

/* Dormant exact mask15 cap16 LZ4 owner; other streams only one page. */
int erofs_prepare_mixed_config_64k(struct super_block *sb,
			      struct erofs_super_block *dsb)
{
	return __erofs_prepare_mixed_config(sb, dsb, false, 16, 0);
}

/* Dormant explicit stream authority; no checked mount caller or disk field. */
int erofs_prepare_mixed_stream_8k_config(struct super_block *sb,
			      struct erofs_super_block *dsb, bool lz4_8k,
			      unsigned int stream_8k_mask)
{
	if (!stream_8k_mask)
		return -EOPNOTSUPP;
	return __erofs_prepare_mixed_config(sb, dsb, false, lz4_8k ? 2 : 1,
					   stream_8k_mask);
}

#ifdef CONFIG_EROFS_FS_MIXED_LZ4_8K_ADMISSION
/* The checked caller owns block 0. LZ4, if present, is its first record.
 * This only selects the exact parser; all fields are checked there.
 */
static bool erofs_mixed_lz4_8k_selected(const struct erofs_super_block *dsb)
{
	const u8 *record = (const u8 *)dsb + sizeof(*dsb);
	struct z_erofs_lz4_cfgs lz4;
	__le16 len;

	if (dsb->sb_extslots)
		return false;
	switch (le16_to_cpu(dsb->u1.available_compr_algs)) {
	case 0x03:
	case 0x05:
	case 0x07:
	case 0x09:
	case 0x0b:
	case 0x0d:
	case 0x0f:
		break;
	default:
		return false;
	}
	memcpy(&len, record, sizeof(len));
	if (le16_to_cpu(len) != sizeof(lz4))
		return false;
	memcpy(&lz4, record + sizeof(len), sizeof(lz4));
	return le16_to_cpu(lz4.max_pclusterblks) == 2;
}
#endif

#ifdef CONFIG_EROFS_FS_MIXED_LZ4_16K_ADMISSION
/* Select only the exact qualified first LZ4 record in bitmap 0x0f.
 * The parser still validates every field and the checked caller owns block 0.
 */
static bool erofs_mixed_lz4_16k_selected(const struct erofs_super_block *dsb)
{
	const u8 *record = (const u8 *)dsb + sizeof(*dsb);
	struct z_erofs_lz4_cfgs lz4;
	__le16 len;

	if (dsb->sb_extslots ||
	    le16_to_cpu(dsb->u1.available_compr_algs) != Z_EROFS_MIXED_DISK_MASK)
		return false;
	memcpy(&len, record, sizeof(len));
	if (le16_to_cpu(len) != sizeof(lz4))
		return false;
	memcpy(&lz4, record + sizeof(len), sizeof(lz4));
	return le16_to_cpu(lz4.max_pclusterblks) == 4 &&
	       le16_to_cpu(lz4.max_distance) == 65535;
}
#endif

#if defined(CONFIG_EROFS_FS_MIXED_LZ4_32K_ADMISSION) || \
    defined(CONFIG_EROFS_FS_MIXED_LZ4_64K_ADMISSION)
/* The checked caller owns block 0; each exact width has its own option.
 * This only selects the parser, which still validates every field.
 */
static bool erofs_mixed_lz4_wide_selected(const struct erofs_super_block *dsb,
					 unsigned int blocks)
{
	const u8 *record = (const u8 *)dsb + sizeof(*dsb);
	struct z_erofs_lz4_cfgs lz4;
	__le16 len;

	if (dsb->sb_extslots ||
	    le16_to_cpu(dsb->u1.available_compr_algs) != Z_EROFS_MIXED_DISK_MASK)
		return false;
	memcpy(&len, record, sizeof(len));
	if (le16_to_cpu(len) != sizeof(lz4))
		return false;
	memcpy(&lz4, record + sizeof(len), sizeof(lz4));
	return le16_to_cpu(lz4.max_pclusterblks) == blocks &&
	       le16_to_cpu(lz4.max_distance) == 65535;
}
#endif

#ifdef CONFIG_EROFS_FS_MIXED_STREAM_8K_ADMISSION
/* A selected mixed bitmap may authorize its present stream codecs.
 * The checked parser still validates each record; no field encodes width.
 */
static unsigned int erofs_mixed_stream_8k_mask_selected(
				const struct erofs_super_block *dsb)
{
	unsigned int mask = le16_to_cpu(dsb->u1.available_compr_algs);

	switch (mask) {
	case 0x03:
	case 0x05:
	case 0x06:
	case 0x07:
	case 0x09:
	case 0x0a:
	case 0x0b:
	case 0x0c:
	case 0x0d:
	case 0x0e:
	case 0x0f:
		return mask & (Z_EROFS_MICROLZMA_DISK_MASK |
			       Z_EROFS_DEFLATE_DISK_MASK |
			       Z_EROFS_ZSTD_DISK_MASK);
	default:
		return 0;
	}
}
#endif

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
/*
 * Caller pins the still-unpublished SB and stable read-only backing and
 * supplies the original VFS read-only request independently of s_flags.
 * Return only a caller-owned CPU description; no profile is published.
 */
int erofs_check_private_ztail_profile(struct super_block *sb,
		bool requested_ro, struct z_erofs_mixed_ztail_profile *out)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	struct z_erofs_mixed_ztail_profile parsed;
	struct inode *bd_inode;
	struct address_space *mapping;
	struct erofs_super_block *dsb;
	struct page *page;
	void *mapped, *block0;
	loff_t bdevbytes;
	int ret = -EOPNOTSUPP;

	if (PAGE_SIZE != EROFS_BLKSIZ || !requested_ro ||
	    !(sb->s_flags & MS_RDONLY) || sb->s_root || !sbi ||
	    sb->s_blocksize != EROFS_BLKSIZ ||
	    sb->s_blocksize_bits != LOG_BLOCK_SIZE ||
	    sbi->cache_strategy != EROFS_ZIP_CACHE_DISABLED ||
	    sbi->available_compr_algs || READ_ONCE(sbi->mixed_cfg_ready) ||
	    sbi->pure_stream_8k_runtime || !out ||
	    !sb->s_bdev || !sb->s_bdev->bd_inode ||
	    !sbi->blocks || sbi->meta_blkaddr >= sbi->blocks ||
	    sbi->xattr_blkaddr >= sbi->blocks)
		return -EOPNOTSUPP;
	bd_inode = sb->s_bdev->bd_inode;
	mapping = bd_inode->i_mapping;
	bdevbytes = i_size_read(bd_inode);
	if (!mapping || mapping->host != bd_inode || bdevbytes <= 0 ||
	    blknr_to_addr((u64)sbi->blocks) > (u64)bdevbytes)
		return -EOPNOTSUPP;

	/* Allocate the snapshot before taking any metadata page lock. */
	might_sleep();
	block0 = kmalloc(EROFS_BLKSIZ, GFP_KERNEL);
	if (!block0)
		return -ENOMEM;
	page = erofs_get_meta_page(sb, 0);
	if (IS_ERR(page)) {
		ret = PTR_ERR(page);
		goto out_free;
	}
	if (page->mapping != mapping || page->index ||
	    !PageUptodate(page) || PageError(page) || PageDirty(page) ||
	    PageWriteback(page))
		goto out_page;
	mapped = kmap_atomic(page);
	memcpy(block0, mapped, EROFS_BLKSIZ);
	kunmap_atomic(mapped);
	unlock_page(page);
	put_page(page);

	/* Check the snapshot only after dropping its page lock/reference. */
	dsb = block0 + EROFS_SUPER_OFFSET;
	if (le32_to_cpu(dsb->magic) != EROFS_SUPER_MAGIC_V1 ||
	    dsb->blkszbits != LOG_BLOCK_SIZE || dsb->sb_extslots ||
	    sbi->sb_size != sizeof(*dsb) ||
	    sbi->islotbits != ilog2(sizeof(struct erofs_inode_compact)) ||
	    sbi->feature_compat != le32_to_cpu(dsb->feature_compat) ||
	    sbi->feature_incompat != le32_to_cpu(dsb->feature_incompat) ||
	    sbi->root_nid != le16_to_cpu(dsb->root_nid) ||
	    sbi->blocks != le32_to_cpu(dsb->blocks) ||
	    sbi->meta_blkaddr != le32_to_cpu(dsb->meta_blkaddr) ||
	    sbi->xattr_blkaddr != le32_to_cpu(dsb->xattr_blkaddr) ||
	    !(sbi->feature_compat & EROFS_FEATURE_COMPAT_SB_CHKSUM) ||
	    !erofs_bounded_inode_span_valid(sbi, sbi->root_nid,
					 sizeof(struct erofs_inode_compact)))
		goto out_free;
	ret = erofs_superblock_csum_verify(sb, block0);
	if (ret)
		goto out_free;
	ret = z_erofs_parse_mixed_ztail_profile(dsb,
				EROFS_BLKSIZ - EROFS_SUPER_OFFSET, &parsed);
	if (!ret)
		*out = parsed;
	goto out_free;

out_page:
	unlock_page(page);
	put_page(page);
out_free:
	kfree(block0);
	return ret;
}

/* The future caller owns the still-unpublished SB and complete block 0. */
int erofs_install_checked_mixed_config(struct super_block *sb, void *block0)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	struct erofs_super_block *dsb = block0 + EROFS_SUPER_OFFSET;
	unsigned int stream_8k_mask = 0;
	int ret;

	if (!sb->s_bdev || !sb->s_bdev->bd_inode ||
	    le32_to_cpu(dsb->magic) != EROFS_SUPER_MAGIC_V1 ||
	    !(le32_to_cpu(dsb->feature_compat) & EROFS_FEATURE_COMPAT_SB_CHKSUM) ||
	    sbi->available_compr_algs ||
	    sbi->root_nid != le16_to_cpu(dsb->root_nid) ||
	    sbi->blocks != le32_to_cpu(dsb->blocks) ||
	    sbi->meta_blkaddr != le32_to_cpu(dsb->meta_blkaddr) ||
	    sbi->xattr_blkaddr != le32_to_cpu(dsb->xattr_blkaddr) ||
	    sbi->xattr_blkaddr >= sbi->blocks ||
	    !sbi->blocks || blknr_to_addr((u64)sbi->blocks) >
				i_size_read(sb->s_bdev->bd_inode) ||
	    !erofs_bounded_inode_span_valid(sbi, sbi->root_nid,
					 sizeof(struct erofs_inode_compact)))
		return -EOPNOTSUPP;
	ret = erofs_superblock_csum_verify(sb, block0);
	if (ret)
		return ret;
#ifdef CONFIG_EROFS_FS_MIXED_LZ4_16K_ADMISSION
	/* Cap4 is a disjoint qualified profile; do not inherit stream8K. */
	if (erofs_mixed_lz4_16k_selected(dsb)) {
		if (!(sb->s_flags & MS_RDONLY))
			return -EROFS;
		return __erofs_prepare_mixed_config(sb, dsb, true, 4, 0);
	}
#endif
#ifdef CONFIG_EROFS_FS_MIXED_LZ4_32K_ADMISSION
	/* Exact cap8 is disjoint; no stream8K authority is inherited. */
	if (erofs_mixed_lz4_wide_selected(dsb, 8)) {
		if (!(sb->s_flags & MS_RDONLY))
			return -EROFS;
		return __erofs_prepare_mixed_config(sb, dsb, true, 8, 0);
	}
#endif
#ifdef CONFIG_EROFS_FS_MIXED_LZ4_64K_ADMISSION
	/* Exact cap16 is disjoint; no stream8K authority is inherited. */
	if (erofs_mixed_lz4_wide_selected(dsb, 16)) {
		if (!(sb->s_flags & MS_RDONLY))
			return -EROFS;
		return __erofs_prepare_mixed_config(sb, dsb, true, 16, 0);
	}
#endif
#ifdef CONFIG_EROFS_FS_MIXED_STREAM_8K_ADMISSION
	if (!(sb->s_flags & MS_RDONLY))
		return -EROFS;
	stream_8k_mask = erofs_mixed_stream_8k_mask_selected(dsb);
#endif
#ifdef CONFIG_EROFS_FS_MIXED_LZ4_8K_ADMISSION
	if (erofs_mixed_lz4_8k_selected(dsb)) {
		if (!(sb->s_flags & MS_RDONLY))
			return -EROFS;
		return __erofs_prepare_mixed_config(sb, dsb, true, 2,
						   stream_8k_mask);
	}
#endif
	return __erofs_prepare_mixed_config(sb, dsb, true, 1,
					   stream_8k_mask);
}

#endif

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
	/* Only the explicitly authorized stream width reaches
	 * these private lower entries; pure and LZ4 routing stays unchanged.
	 */
	if (rq->inputsize == 2 * PAGE_SIZE) {
		switch (rq->alg) {
#ifdef CONFIG_EROFS_FS_ZIP_DEFLATE_WORKSPACE
		case Z_EROFS_COMPRESSION_DEFLATE_RUNTIME:
			return worker->deflate ?
				z_erofs_deflate_decompress_8k(rq, worker->deflate->workspace,
							    worker->deflate->scratch) :
				-EOPNOTSUPP;
#endif
#ifdef CONFIG_EROFS_FS_ZIP_MICROLZMA_WORKSPACE
		case Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME:
			return worker->microlzma ?
				z_erofs_microlzma_decompress_8k(rq, worker->microlzma) :
				-EOPNOTSUPP;
#endif
#ifdef CONFIG_EROFS_FS_ZIP_ZSTD_WORKSPACE
		case Z_EROFS_COMPRESSION_ZSTD_RUNTIME:
			return worker->zstd ?
				z_erofs_zstd_decompress_8k(rq, worker->zstd) :
				-EOPNOTSUPP;
#endif
		default:
			break;
		}
	}
	return z_erofs_decompress(rq, pagepool, worker->deflate,
				 worker->microlzma, worker->zstd);
}
