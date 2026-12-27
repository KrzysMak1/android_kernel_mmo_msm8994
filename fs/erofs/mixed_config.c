// SPDX-License-Identifier: GPL-2.0-only
#include "mixed_config.h"
#include "microlzma.h"


/*
 * Canonical Linux v6.18 and erofs-utils v1.8.4 serialize one length-prefixed
 * config for each set disk algorithm bit, ascending by disk ID (not the
 * producer's compressor option order). All currently selected records plus
 * their length word are four-byte aligned. Stay within the unextended
 * superblock's first block: no metadata IO, workspace lifecycle, mapping,
 * runtime codec identity or on-disk format admission is performed here.
 *
 * A future caller must own the complete stable superblock region and verify
 * its checksum and all mount policy independently. The caller-owned output
 * is published only after every requested config record has been decoded.
 */
static int __z_erofs_parse_mixed_cfg_records(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out,
				   unsigned int lz4_blocks, bool ztail)
{
	struct z_erofs_mixed_cfgs parsed = { 0 };
	const unsigned int compat = EROFS_FEATURE_COMPAT_SB_CHKSUM |
				    EROFS_FEATURE_COMPAT_MTIME;
	const u8 *record;
	size_t left, size;
	unsigned int bits, alg, feature_compat, feature_incompat;
	__le16 len;
	union {
		struct z_erofs_lz4_cfgs lz4;
		struct z_erofs_microlzma_cfgs microlzma;
		struct z_erofs_deflate_cfgs deflate;
		struct z_erofs_zstd_cfgs zstd;
	} cfg;

	BUILD_BUG_ON(sizeof(*dsb) != 128);
	BUILD_BUG_ON(sizeof(cfg.lz4) != 14);
	BUILD_BUG_ON(sizeof(cfg.microlzma) != 14);
	BUILD_BUG_ON(sizeof(cfg.deflate) != 6);
	BUILD_BUG_ON(sizeof(cfg.zstd) != 6);

	if ((lz4_blocks != 1 && lz4_blocks != 2 && lz4_blocks != 4 &&
	     lz4_blocks != 8 && lz4_blocks != 16) ||
	    sb_bytes < sizeof(*dsb) ||
	    sb_bytes > EROFS_BLKSIZ - EROFS_SUPER_OFFSET)
		return -EOPNOTSUPP;
	feature_compat = le32_to_cpu(dsb->feature_compat);
	feature_incompat = EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER |
			   EROFS_FEATURE_INCOMPAT_LZ4_0PADDING;
	/* Only the separately observed private cap1/compat3 tail profile. */
	if (ztail) {
		if (lz4_blocks != 1 || feature_compat != compat)
			return -EOPNOTSUPP;
		feature_incompat |= EROFS_FEATURE_INCOMPAT_ZTAILPACKING;
	}
	if (dsb->sb_extslots || dsb->blkszbits != LOG_BLOCK_SIZE ||
	    (feature_compat != compat &&
	     feature_compat != (compat | EROFS_FEATURE_COMPAT_XATTR_FILTER)) ||
	    le32_to_cpu(dsb->feature_incompat) != feature_incompat ||
	    memchr_inv(dsb->reserved2, 0, sizeof(dsb->reserved2)))
		return -EOPNOTSUPP;

	parsed.disk_mask = le16_to_cpu(dsb->u1.available_compr_algs);
	bits = parsed.disk_mask;
	if (!bits || !(bits & (bits - 1)) ||
	    (bits & ~Z_EROFS_MIXED_DISK_MASK) ||
	    (lz4_blocks != 1 && !(bits & (1U << Z_EROFS_COMPRESSION_LZ4))) ||
	    ((lz4_blocks >= 4 || ztail) && bits != Z_EROFS_MIXED_DISK_MASK))
		return -EOPNOTSUPP;

	record = (const u8 *)dsb + sizeof(*dsb);
	left = sb_bytes - sizeof(*dsb);
	for (alg = 0; bits; bits >>= 1, ++alg) {
		if (!(bits & 1))
			continue;

		switch (alg) {
		case Z_EROFS_COMPRESSION_LZ4:
			size = sizeof(cfg.lz4);
			break;
		case Z_EROFS_COMPRESSION_MICROLZMA_DISK:
			size = sizeof(cfg.microlzma);
			break;
		case Z_EROFS_COMPRESSION_DEFLATE_DISK:
			size = sizeof(cfg.deflate);
			break;
		case Z_EROFS_COMPRESSION_ZSTD_DISK:
			size = sizeof(cfg.zstd);
			break;
		default:
			return -EOPNOTSUPP;
		}

		if (left < sizeof(len) + size)
			return -EOPNOTSUPP;
		memcpy(&len, record, sizeof(len));
		if (le16_to_cpu(len) != size)
			return -EOPNOTSUPP;
		memcpy(&cfg, record + sizeof(len), size);

		switch (alg) {
		case Z_EROFS_COMPRESSION_LZ4:
			if (le16_to_cpu(cfg.lz4.max_pclusterblks) != lz4_blocks ||
			    ((lz4_blocks >= 4 || ztail) &&
			     le16_to_cpu(cfg.lz4.max_distance) != 65535) ||
			    memchr_inv(cfg.lz4.reserved, 0, sizeof(cfg.lz4.reserved)))
				return -EOPNOTSUPP;
			parsed.lz4_distance = le16_to_cpu(cfg.lz4.max_distance);
			parsed.lz4_pcluster_blocks = lz4_blocks;
			break;
		case Z_EROFS_COMPRESSION_MICROLZMA_DISK:
			if (le32_to_cpu(cfg.microlzma.dict_size) != Z_EROFS_MICROLZMA_DICT_SIZE ||
			    le16_to_cpu(cfg.microlzma.format) ||
			    memchr_inv(cfg.microlzma.reserved, 0,
				       sizeof(cfg.microlzma.reserved)))
				return -EOPNOTSUPP;
			parsed.microlzma_dict = le32_to_cpu(cfg.microlzma.dict_size);
			break;
		case Z_EROFS_COMPRESSION_DEFLATE_DISK:
			if (cfg.deflate.windowbits != 15 ||
			    memchr_inv(cfg.deflate.reserved, 0, sizeof(cfg.deflate.reserved)))
				return -EOPNOTSUPP;
			parsed.deflate_windowbits = cfg.deflate.windowbits;
			break;
		case Z_EROFS_COMPRESSION_ZSTD_DISK:
			if (cfg.zstd.windowlog != 5 || cfg.zstd.format ||
			    memchr_inv(cfg.zstd.reserved, 0, sizeof(cfg.zstd.reserved)))
				return -EOPNOTSUPP;
			parsed.zstd_windowlog = cfg.zstd.windowlog;
			break;
		}
		record += sizeof(len) + size;
		left -= sizeof(len) + size;
		parsed.record_bytes += sizeof(len) + size;
	}
	*out = parsed;
	return 0;
}

/* Current mount/owner path continues to require the one-page profile. */
int z_erofs_parse_mixed_cfg_records(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out)
{
	return __z_erofs_parse_mixed_cfg_records(dsb, sb_bytes, out, 1, false);
}

/* Dormant 8 KiB LZ4-only width preparation; no disk admission caller. */
int z_erofs_parse_mixed_cfg_records_8k(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out)
{
	return __z_erofs_parse_mixed_cfg_records(dsb, sb_bytes, out, 2, false);
}

/* Dormant exact mask15, four-page LZ4 record; no checked mount caller. */
int z_erofs_parse_mixed_cfg_records_16k(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out)
{
	return __z_erofs_parse_mixed_cfg_records(dsb, sb_bytes, out, 4, false);
}

/* Dormant exact mask15 LZ4 record; no checked mount caller. */
int z_erofs_parse_mixed_cfg_records_32k(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out)
{
	return __z_erofs_parse_mixed_cfg_records(dsb, sb_bytes, out, 8, false);
}

/* Dormant exact mask15 LZ4 record; no checked mount caller. */
int z_erofs_parse_mixed_cfg_records_64k(const struct erofs_super_block *dsb,
				   size_t sb_bytes,
				   struct z_erofs_mixed_cfgs *out)
{
	return __z_erofs_parse_mixed_cfg_records(dsb, sb_bytes, out, 16, false);
}

/* Private typed description only; no owner or checked mount caller. */
int z_erofs_parse_mixed_ztail_profile(const struct erofs_super_block *dsb,
				     size_t sb_bytes,
				     struct z_erofs_mixed_ztail_profile *out)
{
	struct z_erofs_mixed_ztail_profile parsed;
	int ret = __z_erofs_parse_mixed_cfg_records(dsb, sb_bytes,
						  &parsed.records, 1, true);

	if (!ret)
		*out = parsed;
	return ret;
}
