// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2017-2018 HUAWEI, Inc.
 *             https://www.huawei.com/
 */
#include <linux/module.h>
#include <linux/buffer_head.h>
#include <linux/statfs.h>
#include <linux/parser.h>
#include <linux/seq_file.h>
#include <linux/crc32c.h>
#include "xattr.h"
#include "compress.h"
#include "bounded_geometry.h"
#include "deflate.h"
#include "microlzma.h"
#include "zstd_workspace.h"
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
#include "mixed_worker.h"
#endif

#define CREATE_TRACE_POINTS
#include <trace/events/erofs.h>

static struct kmem_cache *erofs_inode_cachep __read_mostly;

void _erofs_err(struct super_block *sb, const char *function,
		const char *fmt, ...)
{
	struct va_format vaf;
	va_list args;

	va_start(args, fmt);

	vaf.fmt = fmt;
	vaf.va = &args;

	pr_err("(device %s): %s: %pV", sb->s_id, function, &vaf);
	va_end(args);
}

void _erofs_info(struct super_block *sb, const char *function,
		 const char *fmt, ...)
{
	struct va_format vaf;
	va_list args;

	va_start(args, fmt);

	vaf.fmt = fmt;
	vaf.va = &args;

	pr_info("(device %s): %pV", sb->s_id, &vaf);
	va_end(args);
}

#ifndef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
static
#endif
int erofs_superblock_csum_verify(struct super_block *sb, void *sbdata)
{
	struct erofs_super_block *dsb;
	u32 expected_crc, crc;

	dsb = kmemdup(sbdata + EROFS_SUPER_OFFSET,
		      EROFS_BLKSIZ - EROFS_SUPER_OFFSET, GFP_KERNEL);
	if (!dsb)
		return -ENOMEM;

	expected_crc = le32_to_cpu(dsb->checksum);
	dsb->checksum = 0;
	/* to allow for x86 boot sectors and other oddities. */
	crc = crc32c(~0, dsb, EROFS_BLKSIZ - EROFS_SUPER_OFFSET);
	kfree(dsb);

	if (crc != expected_crc) {
		erofs_err(sb, "invalid checksum 0x%08x, 0x%08x expected",
			  crc, expected_crc);
		return -EBADMSG;
	}
	return 0;
}

static void erofs_inode_init_once(void *ptr)
{
	struct erofs_inode *vi = ptr;

	inode_init_once(&vi->vfs_inode);
}

static struct inode *erofs_alloc_inode(struct super_block *sb)
{
	struct erofs_inode *vi =
		kmem_cache_alloc(erofs_inode_cachep, GFP_KERNEL);

	if (!vi)
		return NULL;

	/* zero out everything except vfs_inode */
	memset(vi, 0, offsetof(struct erofs_inode, vfs_inode));
	return &vi->vfs_inode;
}

static void i_callback(struct rcu_head *head)
{
	struct inode *inode = container_of(head, struct inode, i_rcu);
	struct erofs_inode *vi = EROFS_I(inode);

	/* be careful of RCU symlink path */
	if (inode->i_op == &erofs_fast_symlink_iops)
		kfree(vi->inline_symlink);
	kfree(vi->xattr_shared_xattrs);

	kmem_cache_free(erofs_inode_cachep, vi);
}

static void erofs_destroy_inode(struct inode *inode)
{
	call_rcu(&inode->i_rcu, i_callback);
}

/* The shared bit identifies separate producer formats. A normal extent
 * dedupe image has no packed inode or other superblock extension fields.
 */
static bool erofs_dedupe_disk_profile(const struct erofs_super_block *dsb)
{
	const u32 feature = le32_to_cpu(dsb->feature_incompat);
	const u32 base = EROFS_FEATURE_INCOMPAT_FRAGMENTS |
			 EROFS_FEATURE_INCOMPAT_LZ4_0PADDING;

	if (!IS_ENABLED(CONFIG_EROFS_FS_EXTENT_DEDUPE) ||
	    le32_to_cpu(dsb->feature_compat) !=
		(EROFS_FEATURE_COMPAT_SB_CHKSUM | EROFS_FEATURE_COMPAT_MTIME) ||
	    dsb->sb_extslots ||
	    memchr_inv(dsb->reserved2, 0, sizeof(dsb->reserved2)))
		return false;
	if (feature == base)
		return le16_to_cpu(dsb->u1.lz4_max_distance) == 65535;
	return IS_ENABLED(CONFIG_EROFS_FS_EXTENT_DEDUPE_LZ4_8K) &&
	       feature == (base | EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER) &&
	       le16_to_cpu(dsb->u1.available_compr_algs) ==
				(1U << Z_EROFS_COMPRESSION_LZ4);
}

static bool check_layout_compatibility(struct super_block *sb,
				       struct erofs_super_block *dsb)
{
	const unsigned int feature = le32_to_cpu(dsb->feature_incompat);

	EROFS_SB(sb)->feature_incompat = feature;

	/* check if current kernel meets all mandatory requirements */
	if (feature & (~EROFS_ALL_FEATURE_INCOMPAT)) {
		erofs_err(sb,
			  "unidentified incompatible feature %x, please upgrade kernel version",
			   feature & ~EROFS_ALL_FEATURE_INCOMPAT);
		return false;
	}
	if (feature & EROFS_FEATURE_INCOMPAT_FRAGMENTS) {
		if (!(sb->s_flags & MS_RDONLY) ||
		    (!erofs_dedupe_disk_profile(dsb) &&
		     (!IS_ENABLED(CONFIG_EROFS_FS_WHOLE_FRAGMENTS) ||
		      (feature != (EROFS_FEATURE_INCOMPAT_FRAGMENTS |
				   EROFS_FEATURE_INCOMPAT_LZ4_0PADDING) &&
		       !erofs_fragment_lz4_8k(EROFS_SB(sb))))))
			return false;
	}
	/*
	 * Inline compressed-file tails are separately selected, only with
	 * the qualified single-device 4 KiB LZ4 format (0x10 or 0x11).
	 * Do not infer support for combinations with other format features.
	 */
	if (feature & EROFS_FEATURE_INCOMPAT_ZTAILPACKING) {
		if (!IS_ENABLED(CONFIG_EROFS_FS_ZTAILPACKING) ||
		    dsb->sb_extslots ||
		    (feature & ~(EROFS_FEATURE_INCOMPAT_ZTAILPACKING |
				 EROFS_FEATURE_INCOMPAT_LZ4_0PADDING))) {
			erofs_err(sb, "inline tails outside selected profile");
			return false;
		}
	}
	if ((feature & EROFS_FEATURE_INCOMPAT_CHUNKED_FILE) &&
	    !IS_ENABLED(CONFIG_EROFS_FS_CHUNKED_FILE))
		return false;
	/*
	 * The Android 12L profile stays single-block by default. The shared
	 * COMPR_CFGS/BIG_PCLUSTER bit is supported only by the separately
	 * selected bounded profiles, with their configs checked below.
	 */
	if (feature & EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER) {
		if ((!IS_ENABLED(CONFIG_EROFS_FS_LZ4_8K_PCLUSTER) &&
		     !(feature == (EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER |
				   EROFS_FEATURE_INCOMPAT_LZ4_0PADDING) &&
		       ((IS_ENABLED(CONFIG_EROFS_FS_ZIP_DEFLATE_SINGLE) &&
			 le16_to_cpu(dsb->u1.available_compr_algs) ==
				   Z_EROFS_DEFLATE_DISK_MASK) ||
			(IS_ENABLED(CONFIG_EROFS_FS_ZIP_MICROLZMA_SINGLE) &&
			 le16_to_cpu(dsb->u1.available_compr_algs) ==
				   Z_EROFS_MICROLZMA_DISK_MASK) ||
			(IS_ENABLED(CONFIG_EROFS_FS_ZIP_ZSTD_SINGLE) &&
			 le16_to_cpu(dsb->u1.available_compr_algs) ==
				   Z_EROFS_ZSTD_DISK_MASK)))) ||
		    !(feature & EROFS_FEATURE_INCOMPAT_LZ4_0PADDING)) {
			erofs_err(sb, "compression configuration outside selected profile");
			return false;
		}
	}
	return true;
}

#ifdef CONFIG_EROFS_FS_ZIP
/*
 * The standard name filter occupies the existing xattr ibody header
 * and is only an optional lookup acceleration. Our xattr reader still
 * visits the real inline and shared entries; no negative filter lookup
 * is performed. Keep the existing stricter pure codec admission policy
 * unless explicitly selected, and retain every reserved-byte check in
 * the respective profile loader.
 */
static bool erofs_single_codec_compat(struct erofs_sb_info *sbi)
{
	const unsigned int compat = EROFS_FEATURE_COMPAT_SB_CHKSUM |
				    EROFS_FEATURE_COMPAT_MTIME;

	return sbi->feature_compat == compat ||
	       (IS_ENABLED(CONFIG_EROFS_FS_SINGLE_CODEC_XATTR_FILTER) &&
		sbi->feature_compat == (compat | EROFS_FEATURE_COMPAT_XATTR_FILTER));
}

/*
 * Dormant private owner: caller must hold the unpublished superblock after
 * verified block 0/pure record loading and default/cache option selection.
 * No current mount caller supplies this policy; no disk width is inferred.
 */
#ifdef CONFIG_EROFS_FS_ZIP
int erofs_prepare_pure_stream_8k(struct super_block *sb, u8 runtime)
{
#ifndef EROFS_BOUNDED_GEOMETRY
	return -EOPNOTSUPP;
#else
	struct erofs_sb_info *sbi = EROFS_SB(sb);

	if (!IS_BUILTIN(CONFIG_EROFS_FS) ||
	    !IS_ENABLED(CONFIG_EROFS_FS_LZ4_8K_PCLUSTER) ||
	    !IS_ENABLED(CONFIG_EROFS_FS_LEGACY_DONTALLOC) ||
	    IS_ENABLED(CONFIG_EROFS_FS_DIO) || sb->s_root ||
	    !(sb->s_flags & MS_RDONLY) || sbi->pure_stream_8k_runtime ||
	    sbi->cache_strategy != EROFS_ZIP_CACHE_DISABLED ||
	    !erofs_sb_uses_single_codec(sbi) ||
	    runtime != z_erofs_pure_runtime_format(sbi, true, 0) ||
	    !erofs_single_codec_compat(sbi) ||
	    sbi->feature_incompat != (EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER |
				     EROFS_FEATURE_INCOMPAT_LZ4_0PADDING))
		return -EOPNOTSUPP;
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
	if (READ_ONCE(sbi->mixed_cfg_ready))
		return -EOPNOTSUPP;
#endif
	if (!sb->s_bdev || !sb->s_bdev->bd_inode || !sbi->blocks ||
	    sbi->xattr_blkaddr >= sbi->blocks ||
	    blknr_to_addr((u64)sbi->blocks) > i_size_read(sb->s_bdev->bd_inode) ||
	    !erofs_bounded_inode_span_valid(sbi, sbi->root_nid,
					   sizeof(struct erofs_inode_compact)))
		return -EOPNOTSUPP;
	sbi->pure_stream_8k_runtime = runtime;
	return 0;
#endif
}
#endif

static int erofs_load_deflate_profile(struct super_block *sb,
				     struct erofs_super_block *dsb)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	const u8 *record = (const u8 *)dsb + sizeof(*dsb);
	struct z_erofs_deflate_cfgs cfg;
	__le16 len;

	BUILD_BUG_ON(sizeof(cfg) != 6);
	BUILD_BUG_ON(EROFS_SUPER_OFFSET + sizeof(*dsb) + sizeof(len) +
		     sizeof(cfg) > EROFS_BLKSIZ);
	if (!IS_ENABLED(CONFIG_EROFS_FS_ZIP_DEFLATE_SINGLE) ||
	    !erofs_single_codec_compat(sbi) ||
	    le16_to_cpu(dsb->u1.available_compr_algs) != Z_EROFS_DEFLATE_DISK_MASK ||
	    sbi->feature_incompat != (EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER |
				     EROFS_FEATURE_INCOMPAT_LZ4_0PADDING) ||
	    sbi->sb_size != sizeof(*dsb) ||
	    memchr_inv(dsb->reserved2, 0, sizeof(dsb->reserved2)))
		return -EOPNOTSUPP;
	memcpy(&len, record, sizeof(len));
	if (le16_to_cpu(len) != sizeof(cfg))
		return -EOPNOTSUPP;
	memcpy(&cfg, record + sizeof(len), sizeof(cfg));
	if (cfg.windowbits != 15 || memchr_inv(cfg.reserved, 0, sizeof(cfg.reserved)))
		return -EOPNOTSUPP;
	if (!z_erofs_deflate_context_ready()) {
		erofs_err(sb, "DEFLATE workspace unavailable");
		return -ENOMEM;
	}
	sbi->available_compr_algs = Z_EROFS_DEFLATE_DISK_MASK;
	return 0;
}

static int erofs_load_microlzma_profile(struct super_block *sb,
				       struct erofs_super_block *dsb)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	const u8 *record = (const u8 *)dsb + sizeof(*dsb);
	struct z_erofs_microlzma_cfgs cfg;
	__le16 len;

	BUILD_BUG_ON(sizeof(cfg) != 14);
	BUILD_BUG_ON(EROFS_SUPER_OFFSET + sizeof(*dsb) + sizeof(len) +
		     sizeof(cfg) > EROFS_BLKSIZ);
	if (!IS_ENABLED(CONFIG_EROFS_FS_ZIP_MICROLZMA_SINGLE) ||
	    !erofs_single_codec_compat(sbi) ||
	    le16_to_cpu(dsb->u1.available_compr_algs) != Z_EROFS_MICROLZMA_DISK_MASK ||
	    sbi->feature_incompat != (EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER |
				     EROFS_FEATURE_INCOMPAT_LZ4_0PADDING) ||
	    sbi->sb_size != sizeof(*dsb) ||
	    memchr_inv(dsb->reserved2, 0, sizeof(dsb->reserved2)))
		return -EOPNOTSUPP;
	memcpy(&len, record, sizeof(len));
	if (le16_to_cpu(len) != sizeof(cfg))
		return -EOPNOTSUPP;
	memcpy(&cfg, record + sizeof(len), sizeof(cfg));
	if (le32_to_cpu(cfg.dict_size) != Z_EROFS_MICROLZMA_DICT_SIZE ||
	    le16_to_cpu(cfg.format) ||
	    memchr_inv(cfg.reserved, 0, sizeof(cfg.reserved)))
		return -EOPNOTSUPP;
	if (!z_erofs_microlzma_context_ready()) {
		erofs_err(sb, "MicroLZMA workspace unavailable");
		return -ENOMEM;
	}
	sbi->available_compr_algs = Z_EROFS_MICROLZMA_DISK_MASK;
	return 0;
}

static int erofs_load_zstd_profile(struct super_block *sb,
				       struct erofs_super_block *dsb)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	const u8 *record = (const u8 *)dsb + sizeof(*dsb);
	struct z_erofs_zstd_cfgs cfg;
	__le16 len;

	BUILD_BUG_ON(sizeof(cfg) != 6);
	BUILD_BUG_ON(EROFS_SUPER_OFFSET + sizeof(*dsb) + sizeof(len) +
		     sizeof(cfg) > EROFS_BLKSIZ);
	if (!IS_ENABLED(CONFIG_EROFS_FS_ZIP_ZSTD_SINGLE) ||
	    !erofs_single_codec_compat(sbi) ||
	    le16_to_cpu(dsb->u1.available_compr_algs) != Z_EROFS_ZSTD_DISK_MASK ||
	    sbi->feature_incompat != (EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER |
				     EROFS_FEATURE_INCOMPAT_LZ4_0PADDING) ||
	    sbi->sb_size != sizeof(*dsb) ||
	    memchr_inv(dsb->reserved2, 0, sizeof(dsb->reserved2)))
		return -EOPNOTSUPP;
	memcpy(&len, record, sizeof(len));
	if (le16_to_cpu(len) != sizeof(cfg))
		return -EOPNOTSUPP;
	memcpy(&cfg, record + sizeof(len), sizeof(cfg));
	if (cfg.windowlog != 5 || cfg.format ||
	    memchr_inv(cfg.reserved, 0, sizeof(cfg.reserved)))
		return -EOPNOTSUPP;
	if (!z_erofs_zstd_context_ready()) {
		erofs_err(sb, "Zstd workspace unavailable");
		return -ENOMEM;
	}
	sbi->available_compr_algs = Z_EROFS_ZSTD_DISK_MASK;
	return 0;
}

/*
 * The selected bounded profile has exactly the original LZ4 config record,
 * adjacent to the unextended superblock in the already-held block 0.
 */
static int erofs_load_compr_cfgs(struct super_block *sb,
				 struct erofs_super_block *dsb)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	const u8 *record = (const u8 *)dsb + sizeof(*dsb);
	struct z_erofs_lz4_cfgs cfg;
	__le16 len;

	BUILD_BUG_ON(EROFS_SUPER_OFFSET + sizeof(*dsb) + sizeof(len) +
		     sizeof(cfg) > EROFS_BLKSIZ);
	if (le16_to_cpu(dsb->u1.available_compr_algs) == Z_EROFS_DEFLATE_DISK_MASK)
		return erofs_load_deflate_profile(sb, dsb);
	if (le16_to_cpu(dsb->u1.available_compr_algs) == Z_EROFS_MICROLZMA_DISK_MASK)
		return erofs_load_microlzma_profile(sb, dsb);
	if (le16_to_cpu(dsb->u1.available_compr_algs) == Z_EROFS_ZSTD_DISK_MASK)
		return erofs_load_zstd_profile(sb, dsb);
	if (!IS_ENABLED(CONFIG_EROFS_FS_LZ4_8K_PCLUSTER) ||
	    sbi->sb_size != sizeof(*dsb) ||
	    le16_to_cpu(dsb->u1.available_compr_algs) !=
					(1 << Z_EROFS_COMPRESSION_LZ4))
		return -EOPNOTSUPP;
	memcpy(&len, record, sizeof(len));
	if (le16_to_cpu(len) != sizeof(cfg))
		return -EOPNOTSUPP;
	memcpy(&cfg, record + sizeof(len), sizeof(cfg));
	if (memchr_inv(cfg.reserved, 0, sizeof(cfg.reserved)))
		return -EOPNOTSUPP;
	if ((erofs_fragment_lz4_8k(sbi) || erofs_extent_dedupe_lz4_8k(sbi)) &&
	    (le16_to_cpu(cfg.max_pclusterblks) != 2 ||
	     le16_to_cpu(cfg.max_distance) != 65535))
		return -EOPNOTSUPP;
	sbi->available_compr_algs = 1 << Z_EROFS_COMPRESSION_LZ4;
	return z_erofs_load_lz4_config(sb, dsb, &cfg, sizeof(cfg));
}

#else
static int erofs_load_compr_cfgs(struct super_block *sb,
				 struct erofs_super_block *dsb)
{
	if (dsb->u1.available_compr_algs) {
		erofs_err(sb, "try to load compressed fs when compression is disabled");
		return -EINVAL;
	}
	return 0;
}
#endif

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_SUBSETS
static bool erofs_mixed_subset_mask(unsigned int mask)
{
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
		return true;
	default:
		return false;
	}
}
#endif

static int erofs_read_superblock(struct super_block *sb)
{
	struct erofs_sb_info *sbi;
	struct page *page;
	struct erofs_super_block *dsb;
	unsigned int blkszbits;
	void *data;
	int ret;

	page = read_mapping_page(sb->s_bdev->bd_inode->i_mapping, 0, NULL);
	if (IS_ERR(page)) {
		erofs_err(sb, "cannot read erofs superblock");
		return PTR_ERR(page);
	}

	sbi = EROFS_SB(sb);

	data = kmap(page);
	dsb = (struct erofs_super_block *)(data + EROFS_SUPER_OFFSET);

	ret = -EINVAL;
	if (le32_to_cpu(dsb->magic) != EROFS_SUPER_MAGIC_V1) {
		erofs_err(sb, "cannot find valid erofs superblock");
		goto out;
	}

	sbi->feature_compat = le32_to_cpu(dsb->feature_compat);
	if (erofs_sb_has_sb_chksum(sbi)) {
		ret = erofs_superblock_csum_verify(sb, data);
		if (ret)
			goto out;
	}

	ret = -EINVAL;
	blkszbits = dsb->blkszbits;
	/* 9(512 bytes) + LOG_SECTORS_PER_BLOCK == LOG_BLOCK_SIZE */
	if (blkszbits != LOG_BLOCK_SIZE) {
		erofs_err(sb, "blkszbits %u isn't supported on this platform",
			  blkszbits);
		goto out;
	}

	if (!check_layout_compatibility(sb, dsb))
		goto out;

	sbi->sb_size = 128 + dsb->sb_extslots * EROFS_SB_EXTSLOT_SIZE;
	if (sbi->sb_size > EROFS_BLKSIZ) {
		erofs_err(sb, "invalid sb_extslots %u (more than a fs block)",
			  sbi->sb_size);
		goto out;
	}
	sbi->blocks = le32_to_cpu(dsb->blocks);
	sbi->meta_blkaddr = le32_to_cpu(dsb->meta_blkaddr);
#ifdef CONFIG_EROFS_FS_XATTR
	sbi->xattr_blkaddr = le32_to_cpu(dsb->xattr_blkaddr);
#endif
	sbi->islotbits = ilog2(sizeof(struct erofs_inode_compact));
	sbi->root_nid = le16_to_cpu(dsb->root_nid);
	sbi->inos = le64_to_cpu(dsb->inos);
#ifdef CONFIG_EROFS_FS_EXTENT_DEDUPE
	if (erofs_dedupe_disk_profile(dsb)) {
		ret = -EOPNOTSUPP;
		if (!sbi->blocks || sbi->meta_blkaddr >= sbi->blocks ||
		    sbi->xattr_blkaddr >= sbi->blocks ||
		    blknr_to_addr((u64)sbi->blocks) > i_size_read(sb->s_bdev->bd_inode) ||
		    !erofs_bounded_inode_span_valid(sbi, sbi->root_nid,
						   sizeof(struct erofs_inode_compact)))
			goto out;
		sbi->extent_dedupe = true;
	}
#endif
#ifdef CONFIG_EROFS_FS_WHOLE_FRAGMENTS
	if (erofs_whole_fragments(sbi)) {
		ret = erofs_fragment_super(sb, dsb);
		if (ret)
			goto out;
	}
#endif

	sbi->build_time = le64_to_cpu(dsb->build_time);
	sbi->build_time_nsec = le32_to_cpu(dsb->build_time_nsec);

	memcpy(&sb->s_uuid, dsb->uuid, sizeof(dsb->uuid));

	ret = strnlen(dsb->volume_name, sizeof(dsb->volume_name));
	if (ret == sizeof(dsb->volume_name)) {
		erofs_err(sb, "bad volume name without NIL terminator");
		ret = -EFSCORRUPTED;
		goto out;
	}

	memcpy(sbi->volume_name, dsb->volume_name, ret + 1);

	/* parse on-disk compression configurations */
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_ADMISSION
	/* Only explicitly selected, qualified bounded mixed profiles. */
	if (sbi->feature_incompat == (EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER |
				     EROFS_FEATURE_INCOMPAT_LZ4_0PADDING) &&
	    (le16_to_cpu(dsb->u1.available_compr_algs) ==
		((1U << Z_EROFS_COMPRESSION_LZ4) | Z_EROFS_MICROLZMA_DISK_MASK |
		 Z_EROFS_DEFLATE_DISK_MASK | Z_EROFS_ZSTD_DISK_MASK)
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_SUBSETS
	     || erofs_mixed_subset_mask(le16_to_cpu(dsb->u1.available_compr_algs))
#endif
	    )) {
		ret = -EROFS;
		if (sb->s_flags & MS_RDONLY)
			ret = erofs_install_checked_mixed_config(sb, data);
		goto out;
	}
#endif
	if (erofs_sb_has_compr_cfgs(sbi))
		ret = erofs_load_compr_cfgs(sb, dsb);
	else
		ret = z_erofs_load_lz4_config(sb, dsb, NULL, 0);
out:
	kunmap(page);
	put_page(page);
	return ret;
}

#ifdef CONFIG_EROFS_FS_ZIP
static int erofs_build_cache_strategy(struct super_block *sb,
				      substring_t *args, bool remount)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	const char *cs = match_strdup(args);
	unsigned int strategy;
	int err = 0;

	if (!cs) {
		erofs_err(sb, "Not enough memory to store cache strategy");
		return -ENOMEM;
	}

	if (!strcmp(cs, "disabled")) {
		strategy = EROFS_ZIP_CACHE_DISABLED;
#if defined(CONFIG_EROFS_FS_LEGACY_DONTALLOC) && !defined(CONFIG_EROFS_FS_LEGACY_DELAYED_CACHE)
	} else if (!strcmp(cs, "readahead") || !strcmp(cs, "readaround")) {
		erofs_err(sb, "legacy profile supports only cache_strategy=disabled");
		err = -EOPNOTSUPP;
#else
	} else if (!strcmp(cs, "readahead")) {
		strategy = EROFS_ZIP_CACHE_READAHEAD;
	} else if (!strcmp(cs, "readaround")) {
		strategy = EROFS_ZIP_CACHE_READAROUND;
#endif
	} else {
		erofs_err(sb, "Unrecognized cache strategy \"%s\"", cs);
		err = -EINVAL;
	}
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_ADMISSION
	if (!err && erofs_mixed_config(sb) && strategy != EROFS_ZIP_CACHE_DISABLED)
		err = -EOPNOTSUPP;
#endif
#ifdef CONFIG_EROFS_FS_COMPRESSED_PACKED
	if (!err && ((IS_ENABLED(CONFIG_EROFS_FS_PARTIAL_FRAGMENTS) &&
		      erofs_whole_fragments(sbi)) ||
		     (sbi->packed_inode && z_erofs_compressed_packed(sbi->packed_inode))) &&
	    strategy != EROFS_ZIP_CACHE_DISABLED)
		err = -EOPNOTSUPP;
#endif
	if (!err && erofs_extent_dedupe(sbi) &&
	    strategy != EROFS_ZIP_CACHE_DISABLED)
		err = -EOPNOTSUPP;
#ifdef CONFIG_EROFS_FS_PURE_STREAM_8K_ADMISSION
	if (!err && z_erofs_pure_stream_8k(sbi) && strategy != EROFS_ZIP_CACHE_DISABLED)
		err = -EOPNOTSUPP;
#endif
	if (!err) {
#ifdef CONFIG_EROFS_FS_LEGACY_DELAYED_CACHE
		/* Do not change the cache policy of active collections. */
		if (remount && sbi->cache_strategy != strategy)
			err = -EOPNOTSUPP;
		else
#endif
			sbi->cache_strategy = strategy;
	}
	kfree(cs);
	return err;
}
#else
static int erofs_build_cache_strategy(struct super_block *sb,
				      substring_t *args, bool remount)
{
	erofs_info(sb, "EROFS compression is disabled, so cache strategy is ignored");
	return 0;
}
#endif

/* set up default EROFS parameters */
static void erofs_default_options(struct erofs_sb_info *sbi)
{
#ifdef CONFIG_EROFS_FS_ZIP
#ifdef CONFIG_EROFS_FS_LEGACY_DONTALLOC
	sbi->cache_strategy = EROFS_ZIP_CACHE_DISABLED;
#else
	sbi->cache_strategy = EROFS_ZIP_CACHE_READAROUND;
#endif
	sbi->max_sync_decompress_pages = 3;
	sbi->readahead_sync_decompress = false;
#endif
#ifdef CONFIG_EROFS_FS_XATTR
	set_opt(sbi, XATTR_USER);
#endif
#ifdef CONFIG_EROFS_FS_POSIX_ACL
	set_opt(sbi, POSIX_ACL);
#endif
}

enum {
	Opt_user_xattr,
	Opt_nouser_xattr,
	Opt_acl,
	Opt_noacl,
	Opt_cache_strategy,
#ifdef CONFIG_EROFS_FS_PURE_STREAM_8K_ADMISSION
	Opt_pure_stream_8k,
#endif
	Opt_err
};

static match_table_t erofs_tokens = {
	{Opt_user_xattr, "user_xattr"},
	{Opt_nouser_xattr, "nouser_xattr"},
	{Opt_acl, "acl"},
	{Opt_noacl, "noacl"},
	{Opt_cache_strategy, "cache_strategy=%s"},
#ifdef CONFIG_EROFS_FS_PURE_STREAM_8K_ADMISSION
	{Opt_pure_stream_8k, "pure_stream_8k"},
#endif
	{Opt_err, NULL}
};

/* mount_bdev skips fill_super and the destructive option parser on reuse.
 * Observe only the exact private token and its required cache policy before
 * that call, even when the feature is not built. Ordinary mounts retain
 * the existing option handling.
 */
static int erofs_scan_pure_stream_8k_options(const char *options, bool *requested)
{
	const char *p = options;
	bool cache_disabled = true;

	*requested = false;
	while (p && *p) {
		const char *end = strchr(p, ',');
		size_t len = end ? end - p : strlen(p);

		if (len == sizeof("pure_stream_8k") - 1 &&
		    !memcmp(p, "pure_stream_8k", len))
			*requested = true;
		else if (len >= sizeof("cache_strategy=") - 1 &&
			 !memcmp(p, "cache_strategy=", sizeof("cache_strategy=") - 1) &&
			 (len != sizeof("cache_strategy=disabled") - 1 ||
			  memcmp(p, "cache_strategy=disabled", len)))
			cache_disabled = false;
		p = end ? end + 1 : NULL;
	}
	return *requested && !cache_disabled ? -EOPNOTSUPP : 0;
}

static int erofs_parse_options(struct super_block *sb, char *options,
			       bool remount)
{
	substring_t args[MAX_OPT_ARGS];
	char *p;
	int err;

	if (!options)
		return 0;

	while ((p = strsep(&options, ","))) {
		int token;

		if (!*p)
			continue;

		args[0].to = args[0].from = NULL;
		token = match_token(p, erofs_tokens, args);

		switch (token) {
#ifdef CONFIG_EROFS_FS_XATTR
		case Opt_user_xattr:
			set_opt(EROFS_SB(sb), XATTR_USER);
			break;
		case Opt_nouser_xattr:
			clear_opt(EROFS_SB(sb), XATTR_USER);
			break;
#else
		case Opt_user_xattr:
			erofs_info(sb, "user_xattr options not supported");
			break;
		case Opt_nouser_xattr:
			erofs_info(sb, "nouser_xattr options not supported");
			break;
#endif
#ifdef CONFIG_EROFS_FS_POSIX_ACL
		case Opt_acl:
			set_opt(EROFS_SB(sb), POSIX_ACL);
			break;
		case Opt_noacl:
			clear_opt(EROFS_SB(sb), POSIX_ACL);
			break;
#else
		case Opt_acl:
			erofs_info(sb, "acl options not supported");
			break;
		case Opt_noacl:
			erofs_info(sb, "noacl options not supported");
			break;
#endif
		case Opt_cache_strategy:
			err = erofs_build_cache_strategy(sb, args, remount);
			if (err)
				return err;
			break;
#ifdef CONFIG_EROFS_FS_PURE_STREAM_8K_ADMISSION
		case Opt_pure_stream_8k:
			/* Selection occurs only in fill_super, not this parser. */
			break;
#endif
		default:
			erofs_err(sb, "Unrecognized mount option \"%s\" or missing value", p);
			return -EINVAL;
		}
	}
	return 0;
}

#ifdef CONFIG_EROFS_FS_ZIP
static const struct address_space_operations managed_cache_aops;

static int erofs_managed_cache_releasepage(struct page *page, gfp_t gfp_mask)
{
	int ret = 1;	/* 0 - busy */
	struct address_space *const mapping = page->mapping;

	DBG_BUGON(!PageLocked(page));
	DBG_BUGON(mapping->a_ops != &managed_cache_aops);

	if (PagePrivate(page))
		ret = erofs_try_to_free_cached_page(mapping, page);

	return ret;
}

static void erofs_managed_cache_invalidatepage(struct page *page,
					       unsigned long offset)
{
	DBG_BUGON(!PageLocked(page));
	DBG_BUGON(offset > PAGE_SIZE);

	/* The 3.10 invalidatepage API invalidates from offset to page end. */
	if (!offset)
		while (!erofs_managed_cache_releasepage(page, GFP_NOFS))
			cond_resched();
}

static const struct address_space_operations managed_cache_aops = {
	.releasepage = erofs_managed_cache_releasepage,
	.invalidatepage = erofs_managed_cache_invalidatepage,
};

static int erofs_init_managed_cache(struct super_block *sb)
{
	struct erofs_sb_info *const sbi = EROFS_SB(sb);
	struct inode *const inode = new_inode(sb);

	if (!inode)
		return -ENOMEM;

	set_nlink(inode, 1);
	inode->i_size = OFFSET_MAX;

	inode->i_mapping->a_ops = &managed_cache_aops;
	mapping_set_gfp_mask(inode->i_mapping,
			     GFP_NOFS | __GFP_HIGHMEM | __GFP_MOVABLE);
	sbi->managed_cache = inode;
	return 0;
}
#else
static int erofs_init_managed_cache(struct super_block *sb) { return 0; }
#endif

static int erofs_fill_super(struct super_block *sb, void *data, int silent)
{
	struct inode *inode;
	struct erofs_sb_info *sbi;
	int err;
#ifdef CONFIG_EROFS_FS_PURE_STREAM_8K_ADMISSION
	bool pure_stream_8k;
#endif

	sb->s_magic = EROFS_SUPER_MAGIC;
#ifdef CONFIG_EROFS_FS_PURE_STREAM_8K_ADMISSION
	err = erofs_scan_pure_stream_8k_options(data, &pure_stream_8k);
	if (err)
		return err;
	/* Test the original VFS request before the legacy forced RO flag. */
	if (pure_stream_8k && !(sb->s_flags & MS_RDONLY))
		return -EROFS;
#endif

	if (!sb_set_blocksize(sb, EROFS_BLKSIZ)) {
		erofs_err(sb, "failed to set erofs blksize");
		return -EINVAL;
	}

	sbi = kzalloc(sizeof(*sbi), GFP_KERNEL);
	if (!sbi)
		return -ENOMEM;

	sb->s_fs_info = sbi;
	err = erofs_read_superblock(sb);
	if (err)
		return err;

	sb->s_flags |= MS_RDONLY | MS_NOATIME;
	/* The legacy mapper uses 32-bit filesystem block counts. */
	sb->s_maxbytes = min_t(loff_t, MAX_LFS_FILESIZE,
			       (loff_t)U32_MAX << LOG_BLOCK_SIZE);
	sb->s_time_gran = 1;

	sb->s_op = &erofs_sops;
	sb->s_xattr = erofs_xattr_handlers;

	/* set erofs default mount options */
	erofs_default_options(sbi);

	err = erofs_parse_options(sb, data, false);
	if (err)
		return err;
#ifdef CONFIG_EROFS_FS_PURE_STREAM_8K_ADMISSION
	if (pure_stream_8k) {
		err = erofs_prepare_pure_stream_8k(sb,
				z_erofs_pure_runtime_format(sbi, true, 0));
		if (err)
			return err;
	}
#endif

	if (test_opt(sbi, POSIX_ACL))
		sb->s_flags |= MS_POSIXACL;
	else
		sb->s_flags &= ~MS_POSIXACL;

#ifdef CONFIG_EROFS_FS_ZIP
	INIT_RADIX_TREE(&sbi->workstn_tree, GFP_ATOMIC);
	spin_lock_init(&sbi->workstn_lock);
#endif

	/* get the root inode */
	inode = erofs_iget(sb, ROOT_NID(sbi), true);
	if (IS_ERR(inode))
		return PTR_ERR(inode);

	if (!S_ISDIR(inode->i_mode)) {
		erofs_err(sb, "rootino(nid %llu) is not a directory(i_mode %o)",
			  ROOT_NID(sbi), inode->i_mode);
		iput(inode);
		return -EINVAL;
	}

	sb->s_root = d_make_root(inode);
	if (!sb->s_root)
		return -ENOMEM;

	erofs_shrinker_register(sb);
	/* sb->s_umount is already locked, SB_ACTIVE and SB_BORN are not set */
	err = erofs_init_managed_cache(sb);
	if (err)
		return err;
#ifdef CONFIG_EROFS_FS_WHOLE_FRAGMENTS
	if (erofs_whole_fragments(sbi)) {
		err = erofs_fragment_get_packed(sb);
		if (err)
			return err;
	}
#endif

	erofs_info(sb, "mounted with opts: %s, root inode @ nid %llu.",
		   (char *)data, ROOT_NID(sbi));
	return 0;
}

static struct dentry *erofs_mount(struct file_system_type *fs_type, int flags,
				  const char *dev_name, void *data)
{
#ifdef CONFIG_EROFS_FS_PURE_STREAM_8K_ADMISSION
	struct dentry *root;
	struct super_block *sb;
	struct erofs_sb_info *sbi;
#endif
	bool requested;
	int err;

	err = erofs_scan_pure_stream_8k_options(data, &requested);
	if (err)
		return ERR_PTR(err);
#ifdef CONFIG_EROFS_FS_PURE_STREAM_8K_ADMISSION
	if (requested && !(flags & MS_RDONLY))
		return ERR_PTR(-EROFS);
	root = mount_bdev(fs_type, flags, dev_name, data, erofs_fill_super);
	if (IS_ERR(root))
		return root;
	/* mount_bdev returns a root reference and active SB with s_umount
	 * write-held, including reuse. Match the immutable selected policy
	 * before handing ownership to mount_fs. Use its standard unwind.
	 */
	sb = root->d_sb;
	sbi = EROFS_SB(sb);
	if (requested != z_erofs_pure_stream_8k(sbi) ||
	    (requested && (!(sb->s_flags & MS_RDONLY) ||
			  sbi->cache_strategy != EROFS_ZIP_CACHE_DISABLED))) {
		dput(root);
		deactivate_locked_super(sb);
		return ERR_PTR(-EBUSY);
	}
	return root;
#else
	if (requested)
		return ERR_PTR(-EOPNOTSUPP);
	return mount_bdev(fs_type, flags, dev_name, data, erofs_fill_super);
#endif
}

/*
 * could be triggered after deactivate_locked_super()
 * is called, thus including umount and failed to initialize.
 */
static void erofs_kill_sb(struct super_block *sb)
{
	struct erofs_sb_info *sbi;

	WARN_ON(sb->s_magic != EROFS_SUPER_MAGIC);

	kill_block_super(sb);

	sbi = EROFS_SB(sb);
	if (!sbi)
		return;
	kfree(sbi);
	sb->s_fs_info = NULL;
}

/* called when ->s_root is non-NULL */
static void erofs_put_super(struct super_block *sb)
{
	struct erofs_sb_info *const sbi = EROFS_SB(sb);

	DBG_BUGON(!sbi);

#ifdef CONFIG_EROFS_FS_WHOLE_FRAGMENTS
	iput(sbi->packed_inode);
	sbi->packed_inode = NULL;
#endif
	erofs_shrinker_unregister(sb);
#ifdef CONFIG_EROFS_FS_ZIP
	iput(sbi->managed_cache);
	sbi->managed_cache = NULL;
#endif
}

static struct file_system_type erofs_fs_type = {
	.owner          = THIS_MODULE,
	.name           = "erofs",
	.mount          = erofs_mount,
	.kill_sb        = erofs_kill_sb,
	.fs_flags       = FS_REQUIRES_DEV,
};
MODULE_ALIAS_FS("erofs");

static int __init erofs_module_init(void)
{
	int err;

	erofs_check_ondisk_layout_definitions();

	erofs_inode_cachep = kmem_cache_create("erofs_inode",
					       sizeof(struct erofs_inode), 0,
					       SLAB_RECLAIM_ACCOUNT,
					       erofs_inode_init_once);
	if (!erofs_inode_cachep) {
		err = -ENOMEM;
		goto icache_err;
	}

	err = erofs_init_shrinker();
	if (err)
		goto shrinker_err;

	erofs_pcpubuf_init();
	err = z_erofs_init_zip_subsystem();
	if (err)
		goto zip_err;

	err = register_filesystem(&erofs_fs_type);
	if (err)
		goto fs_err;

	return 0;

fs_err:
	z_erofs_exit_zip_subsystem();
zip_err:
	erofs_exit_shrinker();
shrinker_err:
	kmem_cache_destroy(erofs_inode_cachep);
icache_err:
	return err;
}

static void __exit erofs_module_exit(void)
{
	unregister_filesystem(&erofs_fs_type);
	z_erofs_exit_zip_subsystem();
	erofs_exit_shrinker();

	/* Ensure all RCU free inodes are safe before cache is destroyed. */
	rcu_barrier();
	kmem_cache_destroy(erofs_inode_cachep);
	erofs_pcpubuf_exit();
}

/* get filesystem statistics */
static int erofs_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct super_block *sb = dentry->d_sb;
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	u64 id = huge_encode_dev(sb->s_bdev->bd_dev);

	buf->f_type = sb->s_magic;
	buf->f_bsize = EROFS_BLKSIZ;
	buf->f_blocks = sbi->blocks;
	buf->f_bfree = buf->f_bavail = 0;

	buf->f_files = ULLONG_MAX;
	buf->f_ffree = ULLONG_MAX - sbi->inos;

	buf->f_namelen = EROFS_NAME_LEN;

	buf->f_fsid.val[0] = (u32)id;
	buf->f_fsid.val[1] = (u32)(id >> 32);
	return 0;
}

static int erofs_show_options(struct seq_file *seq, struct dentry *root)
{
	struct erofs_sb_info *sbi __maybe_unused = EROFS_SB(root->d_sb);

#ifdef CONFIG_EROFS_FS_XATTR
	if (test_opt(sbi, XATTR_USER))
		seq_puts(seq, ",user_xattr");
	else
		seq_puts(seq, ",nouser_xattr");
#endif
#ifdef CONFIG_EROFS_FS_POSIX_ACL
	if (test_opt(sbi, POSIX_ACL))
		seq_puts(seq, ",acl");
	else
		seq_puts(seq, ",noacl");
#endif
#ifdef CONFIG_EROFS_FS_ZIP
#ifdef CONFIG_EROFS_FS_PURE_STREAM_8K_ADMISSION
	if (z_erofs_pure_stream_8k(sbi))
		seq_puts(seq, ",pure_stream_8k");
#endif
	if (sbi->cache_strategy == EROFS_ZIP_CACHE_DISABLED) {
		seq_puts(seq, ",cache_strategy=disabled");
	} else if (sbi->cache_strategy == EROFS_ZIP_CACHE_READAHEAD) {
		seq_puts(seq, ",cache_strategy=readahead");
	} else if (sbi->cache_strategy == EROFS_ZIP_CACHE_READAROUND) {
		seq_puts(seq, ",cache_strategy=readaround");
	}
#endif
	return 0;
}

static int erofs_remount(struct super_block *sb, int *flags, char *data)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	unsigned int org_mnt_opt = sbi->mount_opt;
	int err;
#ifdef CONFIG_EROFS_FS_PURE_STREAM_8K_ADMISSION
	bool requested;
#endif

	DBG_BUGON(!(sb->s_flags & MS_RDONLY));
	if ((erofs_whole_fragments(sbi) || erofs_extent_dedupe(sbi)) &&
	    !(*flags & MS_RDONLY))
		return -EROFS;
#ifdef CONFIG_EROFS_FS_PURE_STREAM_8K_ADMISSION
	err = erofs_scan_pure_stream_8k_options(data, &requested);
	if (err)
		return err;
	if (requested && !z_erofs_pure_stream_8k(sbi))
		return -EOPNOTSUPP;
	if (z_erofs_pure_stream_8k(sbi) && !(*flags & MS_RDONLY))
		return -EROFS;
#endif
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_ADMISSION
	if (erofs_mixed_config(sb) && !(*flags & MS_RDONLY))
		return -EROFS;
#endif
	err = erofs_parse_options(sb, data, true);
	if (err)
		goto out;

	if (test_opt(sbi, POSIX_ACL))
		sb->s_flags |= MS_POSIXACL;
	else
		sb->s_flags &= ~MS_POSIXACL;

	*flags |= MS_RDONLY;
	return 0;
out:
	sbi->mount_opt = org_mnt_opt;
	return err;
}

const struct super_operations erofs_sops = {
	.put_super = erofs_put_super,
	.alloc_inode = erofs_alloc_inode,
	.destroy_inode = erofs_destroy_inode,
	.statfs = erofs_statfs,
	.show_options = erofs_show_options,
	.remount_fs = erofs_remount,
};

module_init(erofs_module_init);
module_exit(erofs_module_exit);

MODULE_DESCRIPTION("Enhanced ROM File System");
MODULE_AUTHOR("Gao Xiang, Chao Yu, Miao Xie, CONSUMER BG, HUAWEI Inc.");
MODULE_LICENSE("GPL");
