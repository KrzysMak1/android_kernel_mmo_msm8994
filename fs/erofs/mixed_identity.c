// SPDX-License-Identifier: GPL-2.0-only
#include "mixed_identity.h"
#include "compress.h"

/* Disk 1 is MicroLZMA, not the existing private runtime literal ID 1. */
static int z_erofs_mixed_disk_runtime(unsigned int disk_id, u8 *runtime)
{
	switch (disk_id) {
	case Z_EROFS_COMPRESSION_LZ4:
		*runtime = Z_EROFS_COMPRESSION_LZ4;
		break;
	case Z_EROFS_COMPRESSION_MICROLZMA_DISK:
		*runtime = Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME;
		break;
	case Z_EROFS_COMPRESSION_DEFLATE_DISK:
		*runtime = Z_EROFS_COMPRESSION_DEFLATE_RUNTIME;
		break;
	case Z_EROFS_COMPRESSION_ZSTD_DISK:
		*runtime = Z_EROFS_COMPRESSION_ZSTD_RUNTIME;
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

/* Reconstruct the identity from a previously validated stable inode ID. */
int z_erofs_mixed_identity_from_disk(const struct z_erofs_mixed_cfgs *cfg,
                                    unsigned int disk_id,
                                    struct z_erofs_mixed_inode_identity *out)
{
	struct z_erofs_mixed_inode_identity identity;
	int ret = z_erofs_mixed_disk_runtime(disk_id, &identity.runtime_id);

	if (ret)
		return ret;
	if (!(cfg->disk_mask & (1U << disk_id)) ||
	    !z_erofs_mixed_runtime_allowed(cfg, identity.runtime_id))
		return -EOPNOTSUPP;
	identity.disk_id = disk_id;
	*out = identity;
	return 0;
}

/*
 * Official erofs-utils v1.8.4 chooses one compressed codec per inode:
 * low nibble = HEAD1 disk ID, high nibble = 0. Only its genuinely tested
 * unextended legacy/compact 4 KiB geometry is described here. A future
 * caller must own the complete stable header and already-validated mixed
 * config; this is not inode validation, admission or map publication.
 */
int z_erofs_mixed_decode_inode_identity(
		const struct z_erofs_mixed_cfgs *cfg,
		const struct z_erofs_map_header *h, unsigned int datalayout,
		struct z_erofs_mixed_inode_identity *out)
{
	struct z_erofs_mixed_inode_identity identity;
	unsigned int advise;
	int ret;

	if (!cfg->disk_mask || !(cfg->disk_mask & (cfg->disk_mask - 1)))
		return -EOPNOTSUPP;
	if (datalayout == EROFS_INODE_FLAT_COMPRESSION_LEGACY)
		advise = Z_EROFS_ADVISE_BIG_PCLUSTER_1;
	else if (datalayout == EROFS_INODE_FLAT_COMPRESSION)
		advise = Z_EROFS_ADVISE_COMPACTED_2B |
			 Z_EROFS_ADVISE_BIG_PCLUSTER_1 |
			 Z_EROFS_ADVISE_BIG_PCLUSTER_2;
	else
		return -EOPNOTSUPP;

	if (h->h_reserved1 || h->h_idata_size || h->h_clusterbits ||
	    (h->h_algorithmtype >> 4) ||
	    le16_to_cpu(h->h_advise) != advise)
		return -EOPNOTSUPP;

	identity.disk_id = h->h_algorithmtype & 15;
	ret = z_erofs_mixed_disk_runtime(identity.disk_id, &identity.runtime_id);
	if (ret)
		return ret;
	if (!(cfg->disk_mask & (1U << identity.disk_id)))
		return -EOPNOTSUPP;
	*out = identity;
	return 0;
}

/*
 * Input must be the resolved extent head, after the caller's own lookback.
 * A literal PLAIN head uses SHIFTED, irrespective of the inode compressor.
 * NONHEAD and reserved HEAD2 are not resolved/qualified identities here.
 */
int z_erofs_mixed_resolved_runtime(
		const struct z_erofs_mixed_inode_identity *identity,
		unsigned int headtype, u8 *runtime)
{
	u8 compressed;
	int ret = z_erofs_mixed_disk_runtime(identity->disk_id, &compressed);

	if (ret)
		return ret;
	if (compressed != identity->runtime_id)
		return -EOPNOTSUPP;
	switch (headtype) {
	case Z_EROFS_VLE_CLUSTER_TYPE_PLAIN:
		*runtime = Z_EROFS_COMPRESSION_SHIFTED;
		return 0;
	case Z_EROFS_VLE_CLUSTER_TYPE_HEAD:
		*runtime = compressed;
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

/* Only a validated mixed disk mask and its real runtime identities. */
bool z_erofs_mixed_runtime_allowed(const struct z_erofs_mixed_cfgs *cfg,
				  unsigned int runtime)
{
	unsigned int bits = cfg->disk_mask, alg;
	u8 value;

	if (!bits || !(bits & (bits - 1)) ||
	    (bits & ~(Z_EROFS_MICROLZMA_DISK_MASK |
		      Z_EROFS_DEFLATE_DISK_MASK | Z_EROFS_ZSTD_DISK_MASK |
		      (1U << Z_EROFS_COMPRESSION_LZ4))))
		return false;
	if (runtime == Z_EROFS_COMPRESSION_SHIFTED)
		return true;
	for (alg = 0; bits; bits >>= 1, ++alg)
		if ((bits & 1) && !z_erofs_mixed_disk_runtime(alg, &value) &&
		    runtime == value)
			return true;
	return false;
}

/* Only the immutable LZ4 record may authorize a second physical page. */
bool z_erofs_mixed_physical_blocks_allowed(const struct z_erofs_mixed_cfgs *cfg,
					  unsigned int runtime,
					  u64 blocks)
{
	if (!cfg || !z_erofs_mixed_runtime_allowed(cfg, runtime))
		return false;
	if (blocks == 1)
		return true;
	/* A separately prepared exact cap4/8/16 record authorizes only LZ4.
	 * Other streams remain cap1; current cap1/2 policies are unchanged.
	 */
	if (cfg->lz4_pcluster_blocks == 4 ||
	    cfg->lz4_pcluster_blocks == 8 || cfg->lz4_pcluster_blocks == 16)
		return IS_ENABLED(CONFIG_EROFS_FS_LZ4_64K_PCLUSTER) &&
		       cfg->disk_mask == Z_EROFS_MIXED_DISK_MASK &&
		       !cfg->stream_8k_mask && runtime == Z_EROFS_COMPRESSION_LZ4 &&
		       blocks >= 2 && blocks <= cfg->lz4_pcluster_blocks;
	if (blocks != 2)
		return false;
	switch (runtime) {
	case Z_EROFS_COMPRESSION_LZ4:
		return cfg->lz4_pcluster_blocks == 2;
	case Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME:
		return cfg->stream_8k_mask & Z_EROFS_MICROLZMA_DISK_MASK;
	case Z_EROFS_COMPRESSION_DEFLATE_RUNTIME:
		return cfg->stream_8k_mask & Z_EROFS_DEFLATE_DISK_MASK;
	case Z_EROFS_COMPRESSION_ZSTD_RUNTIME:
		return cfg->stream_8k_mask & Z_EROFS_ZSTD_DISK_MASK;
	default:
		return false;
	}
}
