// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2018-2019 HUAWEI, Inc.
 *             https://www.huawei.com/
 */
#include "compress.h"
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
#include "mixed_identity.h"
#include "mixed_worker.h"
#endif
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
#include "bounded_geometry.h"
#endif
#include <asm/unaligned.h>
#include <trace/events/erofs.h>

static int z_erofs_do_map_blocks(struct inode *inode,
				struct erofs_map_blocks *map, int flags,
				bool findtail);

int z_erofs_fill_inode(struct inode *inode)
{
	struct erofs_inode *const vi = EROFS_I(inode);
	struct erofs_sb_info *sbi = EROFS_SB(inode->i_sb);

	if (!erofs_sb_has_big_pcluster(sbi) &&
	    !erofs_sb_has_ztailpacking(sbi) &&
	    vi->datalayout == EROFS_INODE_FLAT_COMPRESSION_LEGACY) {
		vi->z_advise = 0;
		vi->z_idata_size = 0;
		vi->z_algorithmtype[0] = 0;
		vi->z_algorithmtype[1] = 0;
		vi->z_logical_clusterbits = LOG_BLOCK_SIZE;
		set_bit(EROFS_I_Z_INITED_BIT, &vi->flags);
	}
	inode->i_mapping->a_ops = &z_erofs_aops;
	return 0;
}

static int z_erofs_fill_inode_lazy(struct inode *inode)
{
	struct erofs_inode *const vi = EROFS_I(inode);
	struct super_block *const sb = inode->i_sb;
	int err;
	erofs_off_t pos;
	struct page *page;
	void *kaddr;
	struct z_erofs_map_header *h;

	if (test_bit(EROFS_I_Z_INITED_BIT, &vi->flags)) {
		/*
		 * paired with smp_mb() at the end of the function to ensure
		 * fields will only be observed after the bit is set.
		 */
		smp_mb();
		return 0;
	}

	if (wait_on_bit_lock(&vi->flags, EROFS_I_BL_Z_BIT,
			     erofs_wait_bit_killable, TASK_KILLABLE))
		return -ERESTARTSYS;

	err = 0;
	if (test_bit(EROFS_I_Z_INITED_BIT, &vi->flags))
		goto out_unlock;

	DBG_BUGON(!erofs_sb_has_big_pcluster(EROFS_SB(sb)) &&
		  !erofs_sb_has_ztailpacking(EROFS_SB(sb)) &&
		  vi->datalayout == EROFS_INODE_FLAT_COMPRESSION_LEGACY);

	pos = ALIGN(iloc(EROFS_SB(sb), vi->nid) + vi->inode_isize +
		    vi->xattr_isize, 8);
	page = erofs_get_meta_page(sb, erofs_blknr(pos));
	if (IS_ERR(page)) {
		err = PTR_ERR(page);
		goto out_unlock;
	}

	kaddr = kmap_atomic(page);

	h = kaddr + erofs_blkoff(pos);
	vi->z_advise = le16_to_cpu(h->h_advise);
	vi->z_algorithmtype[0] = h->h_algorithmtype & 15;
	vi->z_algorithmtype[1] = h->h_algorithmtype >> 4;

	#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
	if (erofs_mixed_config(sb)) {
		struct z_erofs_mixed_inode_identity identity;

		err = z_erofs_mixed_decode_inode_identity(erofs_mixed_config(sb),
					h, vi->datalayout, &identity);
		if (err)
			goto unmap_done;
		vi->z_logical_clusterbits = LOG_BLOCK_SIZE;
	} else
#endif
	if (erofs_sb_uses_single_codec(EROFS_SB(sb))) {
		if (h->h_algorithmtype !=
		    (erofs_sb_is_deflate(EROFS_SB(sb)) ?
		     Z_EROFS_COMPRESSION_DEFLATE_DISK :
		     erofs_sb_is_microlzma(EROFS_SB(sb)) ?
		     Z_EROFS_COMPRESSION_MICROLZMA_DISK :
		     Z_EROFS_COMPRESSION_ZSTD_DISK) ||
		    h->h_reserved1 || h->h_idata_size || h->h_clusterbits ||
		    (vi->datalayout == EROFS_INODE_FLAT_COMPRESSION_LEGACY ?
		     vi->z_advise != Z_EROFS_ADVISE_BIG_PCLUSTER_1 :
		     vi->z_advise != (Z_EROFS_ADVISE_COMPACTED_2B |
				      Z_EROFS_ADVISE_BIG_PCLUSTER_1 |
				      Z_EROFS_ADVISE_BIG_PCLUSTER_2))) {
			err = -EOPNOTSUPP;
			goto unmap_done;
		}
		vi->z_logical_clusterbits = LOG_BLOCK_SIZE;
	} else {
		if (vi->z_algorithmtype[0] >= Z_EROFS_COMPRESSION_MAX) {
			erofs_err(sb, "unknown compression format %u for nid %llu, please upgrade kernel",
				  vi->z_algorithmtype[0], vi->nid);
			err = -EOPNOTSUPP;
			goto unmap_done;
		}

		vi->z_logical_clusterbits = LOG_BLOCK_SIZE + (h->h_clusterbits & 7);
		if ((erofs_sb_has_big_pcluster(EROFS_SB(sb)) ||
		     erofs_sb_has_ztailpacking(EROFS_SB(sb))) &&
		    (h->h_reserved1 || h->h_algorithmtype || h->h_clusterbits ||
		     (vi->z_advise & ~(Z_EROFS_ADVISE_COMPACTED_2B |
			Z_EROFS_ADVISE_BIG_PCLUSTER_1 | Z_EROFS_ADVISE_BIG_PCLUSTER_2 |
			(erofs_sb_has_ztailpacking(EROFS_SB(sb)) ?
			 Z_EROFS_ADVISE_INLINE_PCLUSTER : 0))))) {
			err = -EOPNOTSUPP;
			goto unmap_done;
		}
	}
	if (!erofs_sb_has_big_pcluster(EROFS_SB(sb)) &&
	    vi->z_advise & (Z_EROFS_ADVISE_BIG_PCLUSTER_1 |
			    Z_EROFS_ADVISE_BIG_PCLUSTER_2)) {
		erofs_err(sb, "per-inode big pcluster without sb feature for nid %llu",
			  vi->nid);
		err = -EFSCORRUPTED;
		goto unmap_done;
	}
	if (vi->datalayout == EROFS_INODE_FLAT_COMPRESSION &&
	    !(vi->z_advise & Z_EROFS_ADVISE_BIG_PCLUSTER_1) ^
	    !(vi->z_advise & Z_EROFS_ADVISE_BIG_PCLUSTER_2)) {
		erofs_err(sb, "big pcluster head1/2 of compact indexes should be consistent for nid %llu",
			  vi->nid);
		err = -EFSCORRUPTED;
		goto unmap_done;
	}
	vi->z_idata_size = 0;
	if (vi->z_advise & Z_EROFS_ADVISE_INLINE_PCLUSTER) {
		if (!erofs_sb_has_ztailpacking(EROFS_SB(sb)) ||
		    !inode->i_size || !h->h_idata_size) {
			err = -EOPNOTSUPP;
			goto unmap_done;
		}
		/* Copy the declared span before releasing the metadata mapping. */
		vi->z_idata_size = le16_to_cpu(h->h_idata_size);
	} else if ((erofs_sb_has_big_pcluster(EROFS_SB(sb)) ||
		    erofs_sb_has_ztailpacking(EROFS_SB(sb))) && h->h_idata_size) {
		err = -EOPNOTSUPP;
	}
unmap_done:
	kunmap_atomic(kaddr);
	unlock_page(page);
	put_page(page);
	if (!err && vi->z_idata_size) {
		struct erofs_map_blocks tail = { .m_la = inode->i_size - 1 };

		err = z_erofs_do_map_blocks(inode, &tail, 0, true);
		if (tail.mpage)
			put_page(tail.mpage);
	}
	if (!err) {
		/* paired with smp_mb() at the beginning of the function */
		smp_mb();
		set_bit(EROFS_I_Z_INITED_BIT, &vi->flags);
	}
out_unlock:
	erofs_clear_and_wake_up_bit(EROFS_I_BL_Z_BIT, &vi->flags);
	return err;
}

struct z_erofs_maprecorder {
	struct inode *inode;
	struct erofs_map_blocks *map;
	void *kaddr;

	unsigned long lcn;
	/* compression extent information gathered */
	u8  type;
	u16 clusterofs;
	u16 delta[2];
	erofs_blk_t pblk, compressedlcs;
	erofs_off_t nextpackoff;
};

static int z_erofs_reload_indexes(struct z_erofs_maprecorder *m,
				  erofs_blk_t eblk)
{
	struct super_block *const sb = m->inode->i_sb;
	struct erofs_map_blocks *const map = m->map;
	struct page *mpage = map->mpage;

	if (mpage) {
		if (mpage->index == eblk) {
			if (!m->kaddr)
				m->kaddr = kmap_atomic(mpage);
			return 0;
		}

		if (m->kaddr) {
			kunmap_atomic(m->kaddr);
			m->kaddr = NULL;
		}
		put_page(mpage);
	}

	mpage = erofs_get_meta_page(sb, eblk);
	if (IS_ERR(mpage)) {
		map->mpage = NULL;
		return PTR_ERR(mpage);
	}
	m->kaddr = kmap_atomic(mpage);
	unlock_page(mpage);
	map->mpage = mpage;
	return 0;
}

static int legacy_load_cluster_from_disk(struct z_erofs_maprecorder *m,
					 unsigned long lcn)
{
	struct inode *const inode = m->inode;
	struct erofs_inode *const vi = EROFS_I(inode);
	const erofs_off_t ibase = iloc(EROFS_I_SB(inode), vi->nid);
	const erofs_off_t pos =
		Z_EROFS_VLE_LEGACY_INDEX_ALIGN(ibase + vi->inode_isize +
					       vi->xattr_isize) +
		lcn * sizeof(struct z_erofs_vle_decompressed_index);
	struct z_erofs_vle_decompressed_index *di;
	unsigned int advise, type;
	int err;

	err = z_erofs_reload_indexes(m, erofs_blknr(pos));
	if (err)
		return err;

	m->nextpackoff = pos + sizeof(*di);
	m->lcn = lcn;
	di = m->kaddr + erofs_blkoff(pos);

	advise = le16_to_cpu(di->di_advise);
	type = (advise >> Z_EROFS_VLE_DI_CLUSTER_TYPE_BIT) &
		((1 << Z_EROFS_VLE_DI_CLUSTER_TYPE_BITS) - 1);
	switch (type) {
	case Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD:
		m->clusterofs = 1 << vi->z_logical_clusterbits;
		m->delta[0] = le16_to_cpu(di->di_u.delta[0]);
		if (m->delta[0] & Z_EROFS_VLE_DI_D0_CBLKCNT) {
			if (!(vi->z_advise & Z_EROFS_ADVISE_BIG_PCLUSTER_1)) {
				DBG_BUGON(1);
				return -EFSCORRUPTED;
			}
			m->compressedlcs = m->delta[0] &
				~Z_EROFS_VLE_DI_D0_CBLKCNT;
			m->delta[0] = 1;
		}
		m->delta[1] = le16_to_cpu(di->di_u.delta[1]);
		break;
	case Z_EROFS_VLE_CLUSTER_TYPE_PLAIN:
	case Z_EROFS_VLE_CLUSTER_TYPE_HEAD:
		m->clusterofs = le16_to_cpu(di->di_clusterofs);
		if (m->clusterofs >= (1U << vi->z_logical_clusterbits))
			return -EFSCORRUPTED;
		m->pblk = le32_to_cpu(di->di_u.blkaddr);
		break;
	default:
		DBG_BUGON(1);
		return -EOPNOTSUPP;
	}
	m->type = type;
	return 0;
}

static unsigned int decode_compactedbits(unsigned int lobits,
					 unsigned int lomask,
					 u8 *in, unsigned int pos, u8 *type)
{
	const unsigned int v = get_unaligned_le32(in + pos / 8) >> (pos & 7);
	const unsigned int lo = v & lomask;

	*type = (v >> lobits) & 3;
	return lo;
}

static int unpack_compacted_index(struct z_erofs_maprecorder *m,
				  unsigned int amortizedshift,
				  unsigned int eofs)
{
	struct erofs_inode *const vi = EROFS_I(m->inode);
	const unsigned int lclusterbits = vi->z_logical_clusterbits;
	const unsigned int lomask = (1 << lclusterbits) - 1;
	unsigned int vcnt, base, lo, encodebits, nblk;
	int i;
	u8 *in, type;
	bool big_pcluster;

	if (1 << amortizedshift == 4)
		vcnt = 2;
	else if (1 << amortizedshift == 2 && lclusterbits == 12)
		vcnt = 16;
	else
		return -EOPNOTSUPP;

	big_pcluster = vi->z_advise & Z_EROFS_ADVISE_BIG_PCLUSTER_1;
	encodebits = ((vcnt << amortizedshift) - sizeof(__le32)) * 8 / vcnt;
	base = round_down(eofs, vcnt << amortizedshift);
	in = m->kaddr + base;

	i = (eofs - base) >> amortizedshift;

	lo = decode_compactedbits(lclusterbits, lomask,
				  in, encodebits * i, &type);
	m->type = type;
	if (type == Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD) {
		m->clusterofs = 1 << lclusterbits;
		if (lo & Z_EROFS_VLE_DI_D0_CBLKCNT) {
			if (!big_pcluster) {
				DBG_BUGON(1);
				return -EFSCORRUPTED;
			}
			m->compressedlcs = lo & ~Z_EROFS_VLE_DI_D0_CBLKCNT;
			m->delta[0] = 1;
			return 0;
		} else if (i + 1 != (int)vcnt) {
			m->delta[0] = lo;
			return 0;
		}
		/*
		 * since the last lcluster in the pack is special,
		 * of which lo saves delta[1] rather than delta[0].
		 * Hence, get delta[0] by the previous lcluster indirectly.
		 */
		lo = decode_compactedbits(lclusterbits, lomask,
					  in, encodebits * (i - 1), &type);
		if (type != Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD)
			lo = 0;
		else if (lo & Z_EROFS_VLE_DI_D0_CBLKCNT)
			lo = 1;
		m->delta[0] = lo + 1;
		return 0;
	}
	m->clusterofs = lo;
	m->delta[0] = 0;
	/* figout out blkaddr (pblk) for HEAD lclusters */
	if (!big_pcluster) {
		nblk = 1;
		while (i > 0) {
			--i;
			lo = decode_compactedbits(lclusterbits, lomask,
						  in, encodebits * i, &type);
			if (type == Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD)
				i -= lo;

			if (i >= 0)
				++nblk;
		}
	} else {
		nblk = 0;
		while (i > 0) {
			--i;
			lo = decode_compactedbits(lclusterbits, lomask,
						  in, encodebits * i, &type);
			if (type == Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD) {
				if (lo & Z_EROFS_VLE_DI_D0_CBLKCNT) {
					--i;
					nblk += lo & ~Z_EROFS_VLE_DI_D0_CBLKCNT;
					continue;
				}
				/* bigpcluster shouldn't have plain d0 == 1 */
				if (lo <= 1) {
					DBG_BUGON(1);
					return -EFSCORRUPTED;
				}
				i -= lo - 2;
				continue;
			}
			++nblk;
		}
	}
	in += (vcnt << amortizedshift) - sizeof(__le32);
	base = le32_to_cpu(*(__le32 *)in);
	if (erofs_sb_has_big_pcluster(EROFS_I_SB(m->inode)) &&
	    base > U32_MAX - nblk)
		return -EFSCORRUPTED;
	m->pblk = base + nblk;
	return 0;
}

static int compacted_load_cluster_from_disk(struct z_erofs_maprecorder *m,
					    unsigned long lcn)
{
	struct inode *const inode = m->inode;
	struct erofs_inode *const vi = EROFS_I(inode);
	const unsigned int lclusterbits = vi->z_logical_clusterbits;
	const erofs_off_t ebase = ALIGN(iloc(EROFS_I_SB(inode), vi->nid) +
					vi->inode_isize + vi->xattr_isize, 8) +
		sizeof(struct z_erofs_map_header);
	const unsigned int totalidx = DIV_ROUND_UP(inode->i_size, EROFS_BLKSIZ);
	unsigned int compacted_4b_initial, compacted_2b;
	unsigned int amortizedshift;
	erofs_off_t pos;
	int err;

	if (lclusterbits != 12)
		return -EOPNOTSUPP;

	if (lcn >= totalidx)
		return -EINVAL;

	m->lcn = lcn;
	/* used to align to 32-byte (compacted_2b) alignment */
	compacted_4b_initial = (32 - ebase % 32) / 4;
	if (compacted_4b_initial == 32 / 4)
		compacted_4b_initial = 0;

	if (vi->z_advise & Z_EROFS_ADVISE_COMPACTED_2B)
		compacted_2b = rounddown(totalidx - compacted_4b_initial, 16);
	else
		compacted_2b = 0;

	pos = ebase;
	if (lcn < compacted_4b_initial) {
		amortizedshift = 2;
		goto out;
	}
	pos += compacted_4b_initial * 4;
	lcn -= compacted_4b_initial;

	if (lcn < compacted_2b) {
		amortizedshift = 1;
		goto out;
	}
	pos += compacted_2b * 2;
	lcn -= compacted_2b;
	amortizedshift = 2;
out:
	pos += lcn * (1 << amortizedshift);
	err = z_erofs_reload_indexes(m, erofs_blknr(pos));
	if (err)
		return err;
	/* The inline payload follows the complete final packed index group. */
	m->nextpackoff = round_down(pos, amortizedshift == 2 ? 8 : 32) +
		(amortizedshift == 2 ? 8 : 32);
	return unpack_compacted_index(m, amortizedshift, erofs_blkoff(pos));
}

static int z_erofs_load_cluster_from_disk(struct z_erofs_maprecorder *m,
					  unsigned int lcn)
{
	const unsigned int datamode = EROFS_I(m->inode)->datalayout;

	if (datamode == EROFS_INODE_FLAT_COMPRESSION_LEGACY)
		return legacy_load_cluster_from_disk(m, lcn);

	if (datamode == EROFS_INODE_FLAT_COMPRESSION)
		return compacted_load_cluster_from_disk(m, lcn);

	return -EINVAL;
}

static int z_erofs_extent_lookback(struct z_erofs_maprecorder *m,
				   unsigned int lookback_distance)
{
	struct erofs_inode *const vi = EROFS_I(m->inode);
	struct erofs_map_blocks *const map = m->map;
	const unsigned int lclusterbits = vi->z_logical_clusterbits;

	while (m->lcn >= lookback_distance) {
		unsigned long lcn = m->lcn - lookback_distance;
		int err;

		/* load extent head logical cluster if needed */
		err = z_erofs_load_cluster_from_disk(m, lcn);
		if (err)
			return err;

		switch (m->type) {
		case Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD:
			if (!m->delta[0]) {
				erofs_err(m->inode->i_sb,
					  "invalid lookback distance 0 @ nid %llu",
					  vi->nid);
				DBG_BUGON(1);
				return -EFSCORRUPTED;
			}
			lookback_distance = m->delta[0];
			continue;
		case Z_EROFS_VLE_CLUSTER_TYPE_PLAIN:
			map->m_flags &= ~EROFS_MAP_ZIPPED;
			/* fallthrough */
		case Z_EROFS_VLE_CLUSTER_TYPE_HEAD:
			map->m_la = (lcn << lclusterbits) | m->clusterofs;
			return 0;
		default:
			erofs_err(m->inode->i_sb,
				  "unknown type %u @ lcn %lu of nid %llu",
				  m->type, lcn, vi->nid);
			DBG_BUGON(1);
			return -EOPNOTSUPP;
		}
	}
	erofs_err(m->inode->i_sb, "bogus lookback distance @ nid %llu",
		  vi->nid);
	DBG_BUGON(1);
	return -EFSCORRUPTED;
}

static int z_erofs_get_extent_compressedlen(struct z_erofs_maprecorder *m,
					    unsigned int initial_lcn)
{
	struct erofs_inode *const vi = EROFS_I(m->inode);
	struct erofs_map_blocks *const map = m->map;
	const unsigned int lclusterbits = vi->z_logical_clusterbits;
	unsigned long lcn;
	int err;

	DBG_BUGON(m->type != Z_EROFS_VLE_CLUSTER_TYPE_PLAIN &&
		  m->type != Z_EROFS_VLE_CLUSTER_TYPE_HEAD);
	if (!(map->m_flags & EROFS_MAP_ZIPPED) ||
	    !(vi->z_advise & Z_EROFS_ADVISE_BIG_PCLUSTER_1)) {
		map->m_plen = 1 << lclusterbits;
		return 0;
	}

	lcn = m->lcn + 1;
	if (m->compressedlcs)
		goto out;

	err = z_erofs_load_cluster_from_disk(m, lcn);
	if (err)
		return err;

	/*
	 * If the 1st NONHEAD lcluster has already been handled initially w/o
	 * valid compressedlcs, which means at least it mustn't be CBLKCNT, or
	 * an internal implemenatation error is detected.
	 *
	 * The following code can also handle it properly anyway, but let's
	 * BUG_ON in the debugging mode only for developers to notice that.
	 */
	DBG_BUGON(lcn == initial_lcn &&
		  m->type == Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD);

	switch (m->type) {
	case Z_EROFS_VLE_CLUSTER_TYPE_PLAIN:
	case Z_EROFS_VLE_CLUSTER_TYPE_HEAD:
		/*
		 * if the 1st NONHEAD lcluster is actually PLAIN or HEAD type
		 * rather than CBLKCNT, it's a 1 lcluster-sized pcluster.
		 */
		m->compressedlcs = 1;
		break;
	case Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD:
		if (m->delta[0] != 1)
			goto err_bonus_cblkcnt;
		if (m->compressedlcs)
			break;
		/* fallthrough */
	default:
		erofs_err(m->inode->i_sb,
			  "cannot found CBLKCNT @ lcn %lu of nid %llu",
			  lcn, vi->nid);
		DBG_BUGON(1);
		return -EFSCORRUPTED;
	}
out:
	#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
	if (erofs_mixed_config(m->inode->i_sb)) {
		if (!z_erofs_mixed_physical_blocks_allowed(
			erofs_mixed_config(m->inode->i_sb),
			map->m_algorithmformat, m->compressedlcs))
			return -EOPNOTSUPP;
	} else
#endif
	if (z_erofs_pure_stream_8k(EROFS_I_SB(m->inode))) {
		if (!z_erofs_pure_stream_8k_blocks(EROFS_I_SB(m->inode),
				map->m_algorithmformat, m->compressedlcs))
			return -EOPNOTSUPP;
	} else if (!m->compressedlcs || m->compressedlcs >
	    (erofs_sb_uses_single_codec(EROFS_I_SB(m->inode)) ? 1U :
	     EROFS_I_SB(m->inode)->lz4.max_pclusterblks))
		return -EOPNOTSUPP;
	map->m_plen = (u64)m->compressedlcs << lclusterbits;
	return 0;
err_bonus_cblkcnt:
	erofs_err(m->inode->i_sb,
		  "bogus CBLKCNT @ lcn %lu of nid %llu",
		  lcn, vi->nid);
	DBG_BUGON(1);
	return -EFSCORRUPTED;
}

static int z_erofs_do_map_blocks(struct inode *inode,
				struct erofs_map_blocks *map, int flags,
				bool findtail)
{
	struct erofs_inode *const vi = EROFS_I(inode);
	struct z_erofs_maprecorder m = {
		.inode = inode,
		.map = map,
	};
	int err = 0;
	unsigned int lclusterbits, endoff;
	unsigned long initial_lcn;
	unsigned long long ofs, end;
	erofs_off_t tailoff = 0;

	map->m_algorithmformat = Z_EROFS_COMPRESSION_RUNTIME_MAX;
	trace_z_erofs_map_blocks_iter_enter(inode, map, flags);

	/* when trying to read beyond EOF, leave it unmapped */
	if (map->m_la >= inode->i_size) {
		map->m_llen = map->m_la + 1 - inode->i_size;
		map->m_la = inode->i_size;
		map->m_flags = 0;
		goto out;
	}

	if (!findtail) {
		err = z_erofs_fill_inode_lazy(inode);
		if (err)
			goto out;
	}

	lclusterbits = vi->z_logical_clusterbits;
	ofs = map->m_la;
	initial_lcn = ofs >> lclusterbits;
	endoff = ofs & ((1 << lclusterbits) - 1);

	err = z_erofs_load_cluster_from_disk(&m, initial_lcn);
	if (err)
		goto unmap_out;

	if (findtail)
		tailoff = m.nextpackoff;

	map->m_flags = EROFS_MAP_ZIPPED;	/* by default, compressed */
	end = (m.lcn + 1ULL) << lclusterbits;

	switch (m.type) {
	case Z_EROFS_VLE_CLUSTER_TYPE_PLAIN:
		if (endoff >= m.clusterofs)
			map->m_flags &= ~EROFS_MAP_ZIPPED;
		/* fallthrough */
	case Z_EROFS_VLE_CLUSTER_TYPE_HEAD:
		if (endoff >= m.clusterofs) {
			map->m_la = (m.lcn << lclusterbits) | m.clusterofs;
			break;
		}
		/* m.lcn should be >= 1 if endoff < m.clusterofs */
		if (!m.lcn) {
			erofs_err(inode->i_sb,
				  "invalid logical cluster 0 at nid %llu",
				  vi->nid);
			err = -EFSCORRUPTED;
			goto unmap_out;
		}
		end = (m.lcn << lclusterbits) | m.clusterofs;
		map->m_flags |= EROFS_MAP_FULL_MAPPED;
		m.delta[0] = 1;
		/* fallthrough */
	case Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD:
		/* get the corresponding first chunk */
		err = z_erofs_extent_lookback(&m, m.delta[0]);
		if (err)
			goto unmap_out;
		break;
	default:
		erofs_err(inode->i_sb,
			  "unknown type %u @ offset %llu of nid %llu",
			  m.type, ofs, vi->nid);
		err = -EOPNOTSUPP;
		goto unmap_out;
	}

	/* The resolved extent head, including lookback, owns the codec. */
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
	if (erofs_mixed_config(inode->i_sb)) {
		struct z_erofs_mixed_inode_identity identity;

		err = z_erofs_mixed_identity_from_disk(erofs_mixed_config(inode->i_sb),
					vi->z_algorithmtype[0], &identity);
		if (!err)
			err = z_erofs_mixed_map_format(&identity, m.type, map);
		if (err)
			goto unmap_out;
	} else
#endif
		map->m_algorithmformat = z_erofs_pure_runtime_format(EROFS_I_SB(inode),
				!!(map->m_flags & EROFS_MAP_ZIPPED),
				vi->z_algorithmtype[0]);

	if (findtail) {
		u64 devicebytes = blknr_to_addr(EROFS_I_SB(inode)->blocks);

		/* A literal tail represents exactly the remaining file bytes. */
		if (map->m_la >= inode->i_size || tailoff >= devicebytes ||
		    (!(map->m_flags & EROFS_MAP_ZIPPED) &&
		     inode->i_size - map->m_la != vi->z_idata_size) ||
		    vi->z_idata_size > devicebytes - tailoff ||
		    vi->z_idata_size > EROFS_BLKSIZ - erofs_blkoff(tailoff)) {
			err = -EOPNOTSUPP;
			goto unmap_out;
		}
		vi->z_tailextent_headlcn = m.lcn;
		vi->z_idataoff = tailoff;
	}
	if (vi->z_idata_size && m.lcn == vi->z_tailextent_headlcn) {
		map->m_llen = inode->i_size - map->m_la;
		map->m_pa = vi->z_idataoff;
		map->m_plen = vi->z_idata_size;
		map->m_flags |= EROFS_MAP_MAPPED | EROFS_MAP_META |
			EROFS_MAP_FULL_MAPPED;
		goto unmap_out;
	}
	/* A physical extent must not decode over the logical end of file. */
	if (end > inode->i_size)
		end = inode->i_size;
	map->m_llen = end - map->m_la;
	map->m_pa = blknr_to_addr(m.pblk);
	map->m_flags |= EROFS_MAP_MAPPED;

	err = z_erofs_get_extent_compressedlen(&m, initial_lcn);
unmap_out:
	if (m.kaddr)
		kunmap_atomic(m.kaddr);

out:
	erofs_dbg("%s, m_la %llu m_pa %llu m_llen %llu m_plen %llu m_flags 0%o",
		  __func__, map->m_la, map->m_pa,
		  map->m_llen, map->m_plen, map->m_flags);

	trace_z_erofs_map_blocks_iter_exit(inode, map, flags, err);

	/* aggressively BUG_ON iff CONFIG_EROFS_FS_DEBUG is on */
	DBG_BUGON(err < 0 && err != -ENOMEM);
	return err;
}

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
/* Independently bound the complete index region before any index page IO. */
static u64 z_erofs_mixed_ztail_table_end(u64 haddr, u64 nidx,
				       unsigned int layout)
{
	u64 pos, lcn = nidx - 1;
	unsigned int initial, compact2, group;

	if (layout == EROFS_INODE_FLAT_COMPRESSION_LEGACY)
		return haddr + 16 + nidx * sizeof(struct z_erofs_vle_decompressed_index);

	pos = haddr + sizeof(struct z_erofs_map_header);
	initial = (32 - pos % 32) / 4;
	if (initial == 8)
		initial = 0;
	compact2 = initial < nidx ? rounddown(nidx - initial, 16) : 0;
	if (lcn < initial) {
		pos += lcn * 4;
		group = 8;
	} else {
		pos += initial * 4;
		lcn -= initial;
		if (lcn < compact2) {
			pos += lcn * 2;
			group = 32;
		} else {
			pos += compact2 * 2 + (lcn - compact2) * 4;
			group = 8;
		}
	}
	return round_down(pos, group) + group;
}

/*
 * Caller pins stable basic inode geometry and the same verified private
 * profile/read-only backing. Capture a CPU description, not z_* fields,
 * a resolved extent, an inode publication or a new mapping owner.
 */
int z_erofs_mixed_ztail_stage_header(struct inode *inode,
		const struct z_erofs_mixed_ztail_profile *profile,
		struct z_erofs_mixed_ztail_inode_stage *out)
{
	struct super_block *sb = inode->i_sb;
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	struct erofs_inode *vi = EROFS_I(inode);
	struct z_erofs_mixed_ztail_inode_stage staged = { 0 };
	struct inode *bd_inode;
	struct address_space *mapping;
	struct page *page;
	const struct z_erofs_mixed_cfgs *cfg = &profile->records;
	loff_t bdevbytes, size = i_size_read(inode);
	u64 devicebytes, bytes, nidx, ibase, haddr, end;
	void *mapped;
	int ret;

	if (PAGE_SIZE != EROFS_BLKSIZ || !out || !S_ISREG(inode->i_mode) ||
	    size <= 0 || (u64)size > ULONG_MAX ||
	    !(sb->s_flags & MS_RDONLY) ||
	    sbi->cache_strategy != EROFS_ZIP_CACHE_DISABLED ||
	    sbi->feature_compat != (EROFS_FEATURE_COMPAT_SB_CHKSUM |
				    EROFS_FEATURE_COMPAT_MTIME) ||
	    sbi->feature_incompat != (EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER |
				      EROFS_FEATURE_INCOMPAT_LZ4_0PADDING |
				      EROFS_FEATURE_INCOMPAT_ZTAILPACKING) ||
	    sbi->available_compr_algs || READ_ONCE(sbi->mixed_cfg_ready) ||
	    sbi->pure_stream_8k_runtime ||
	    cfg->disk_mask != Z_EROFS_MIXED_DISK_MASK ||
	    cfg->record_bytes != 48 || cfg->lz4_pcluster_blocks != 1 ||
	    cfg->lz4_distance != 65535 || cfg->stream_8k_mask ||
	    cfg->microlzma_dict != 32768 || cfg->deflate_windowbits != 15 ||
	    cfg->zstd_windowlog != 5 ||
	    (vi->datalayout != EROFS_INODE_FLAT_COMPRESSION &&
	     vi->datalayout != EROFS_INODE_FLAT_COMPRESSION_LEGACY) ||
	    (vi->inode_isize != sizeof(struct erofs_inode_compact) &&
	     vi->inode_isize != sizeof(struct erofs_inode_extended)) ||
	    !sb->s_bdev || !sb->s_bdev->bd_inode || !sbi->blocks)
		return -EOPNOTSUPP;
	bd_inode = sb->s_bdev->bd_inode;
	mapping = bd_inode->i_mapping;
	bdevbytes = i_size_read(bd_inode);
	devicebytes = blknr_to_addr((u64)sbi->blocks);
	if (!mapping || mapping->host != bd_inode || bdevbytes <= 0 ||
	    devicebytes > (u64)bdevbytes)
		return -EOPNOTSUPP;

	/* Establish the complete canonical packed index region before IO. */
	bytes = (u64)vi->inode_isize + vi->xattr_isize;
	nidx = ((u64)size - 1) >> LOG_BLOCK_SIZE;
	++nidx;
	if (nidx > UINT_MAX ||
	    (vi->datalayout == EROFS_INODE_FLAT_COMPRESSION &&
	     nidx > UINT_MAX / 4) ||
	    !erofs_bounded_inode_span_valid(sbi, vi->nid, bytes))
		return -EOPNOTSUPP;
	ibase = iloc(sbi, vi->nid);
	haddr = ALIGN(ibase + bytes, 8);
	end = z_erofs_mixed_ztail_table_end(haddr, nidx, vi->datalayout);
	if (haddr >= devicebytes ||
	    sizeof(staged.header) > devicebytes - haddr ||
	    sizeof(staged.header) > PAGE_SIZE - erofs_blkoff(haddr) ||
	    end < haddr + sizeof(staged.header) || end > devicebytes ||
	    !erofs_bounded_inode_span_valid(sbi, vi->nid, end - ibase))
		return -EOPNOTSUPP;

	might_sleep();
	page = erofs_get_meta_page(sb, erofs_blknr(haddr));
	if (IS_ERR(page))
		return PTR_ERR(page);
	if (page->mapping != mapping || page->index != erofs_blknr(haddr) ||
	    !PageUptodate(page) || PageError(page) || PageDirty(page) ||
	    PageWriteback(page)) {
		unlock_page(page);
		put_page(page);
		return -EOPNOTSUPP;
	}
	mapped = kmap_atomic(page);
	memcpy(&staged.header, mapped + erofs_blkoff(haddr),
	       sizeof(staged.header));
	kunmap_atomic(mapped);
	unlock_page(page);
	put_page(page);

	ret = z_erofs_mixed_decode_ztail_identity(profile, &staged.header,
						 vi->datalayout, &staged.identity);
	if (ret)
		return ret;
	if (staged.identity.idata_size > devicebytes - end ||
	    staged.identity.idata_size > PAGE_SIZE - erofs_blkoff(end) ||
	    !erofs_bounded_inode_span_valid(sbi, vi->nid,
				end - ibase + staged.identity.idata_size))
		return -EOPNOTSUPP;

	staged.nid = vi->nid;
	staged.logical_size = size;
	staged.header_offset = haddr;
	staged.index_end = end;
	staged.inode_size = vi->inode_isize;
	staged.xattr_size = vi->xattr_isize;
	staged.datalayout = vi->datalayout;
	*out = staged;
	return 0;
}

/*
 * Dormant private descriptor. The caller owns an unpublished, stable
 * inode geometry prepared from the verified header and private profile.
 * This function reads indexes, not the payload, and publishes neither
 * inode/map/SB state nor a held page or codec lease. A future checked
 * owner must independently establish CRC, trust and lifetime.
 */
int z_erofs_mixed_ztail_describe_tail(struct inode *inode,
		const struct z_erofs_mixed_ztail_profile *profile,
		const struct z_erofs_mixed_ztail_inode_identity *identity,
		struct z_erofs_mixed_ztail_map_tag *out)
{
	struct erofs_sb_info *sbi = EROFS_I_SB(inode);
	struct erofs_inode *vi = EROFS_I(inode);
	const struct z_erofs_mixed_cfgs *cfg = &profile->records;
	struct z_erofs_mixed_inode_identity codec;
	struct z_erofs_mixed_ztail_map_tag tag = { 0 };
	struct erofs_map_blocks map = { 0 };
	struct z_erofs_maprecorder m = { .inode = inode, .map = &map };
	u64 size = i_size_read(inode), nidx, ibase, haddr, expected_end, tailoff;
	u64 bytes = (u64)vi->inode_isize + vi->xattr_isize;
	u64 devicebytes = blknr_to_addr((u64)sbi->blocks), logical;
	unsigned int advise, endoff;
	int err;

	if (!S_ISREG(inode->i_mode) || !size || size > ULONG_MAX ||
	    !(inode->i_sb->s_flags & MS_RDONLY) ||
	    sbi->cache_strategy != EROFS_ZIP_CACHE_DISABLED ||
	    sbi->feature_compat != (EROFS_FEATURE_COMPAT_SB_CHKSUM |
				    EROFS_FEATURE_COMPAT_MTIME) ||
	    sbi->feature_incompat != (EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER |
				      EROFS_FEATURE_INCOMPAT_LZ4_0PADDING |
				      EROFS_FEATURE_INCOMPAT_ZTAILPACKING) ||
	    cfg->disk_mask != Z_EROFS_MIXED_DISK_MASK ||
	    cfg->lz4_pcluster_blocks != 1 || cfg->lz4_distance != 65535 ||
	    cfg->stream_8k_mask || !identity->inline_tail ||
	    !identity->idata_size || identity->idata_size >= EROFS_BLKSIZ ||
	    vi->z_idata_size != identity->idata_size ||
	    vi->z_logical_clusterbits != LOG_BLOCK_SIZE ||
	    vi->z_algorithmtype[0] != identity->codec.disk_id ||
	    vi->z_algorithmtype[1] ||
	    (vi->inode_isize != sizeof(struct erofs_inode_compact) &&
	     vi->inode_isize != sizeof(struct erofs_inode_extended)))
		return -EOPNOTSUPP;
	if (vi->datalayout == EROFS_INODE_FLAT_COMPRESSION_LEGACY)
		advise = Z_EROFS_ADVISE_BIG_PCLUSTER_1;
	else if (vi->datalayout == EROFS_INODE_FLAT_COMPRESSION)
		advise = Z_EROFS_ADVISE_COMPACTED_2B |
			 Z_EROFS_ADVISE_BIG_PCLUSTER_1 |
			 Z_EROFS_ADVISE_BIG_PCLUSTER_2;
	else
		return -EOPNOTSUPP;
	if (vi->z_advise != (advise | Z_EROFS_ADVISE_INLINE_PCLUSTER))
		return -EOPNOTSUPP;
	err = z_erofs_mixed_identity_from_disk(cfg, vi->z_algorithmtype[0],
					      &codec);
	if (err || codec.runtime_id != identity->codec.runtime_id)
		return -EOPNOTSUPP;
	nidx = ((size - 1) >> LOG_BLOCK_SIZE) + 1;
	/* The existing compact loader multiplies unsigned index counts by
	 * two or four before adding them to its 64-bit byte position.
	 * Keep these intermediate byte counts representable as well.
	 */
	if (nidx > UINT_MAX ||
	    (vi->datalayout == EROFS_INODE_FLAT_COMPRESSION &&
	     nidx > UINT_MAX / 4) ||
	    !erofs_bounded_inode_span_valid(sbi, vi->nid, bytes))
		return -EOPNOTSUPP;
	ibase = iloc(sbi, vi->nid);
	haddr = ALIGN(ibase + bytes, 8);
	expected_end = z_erofs_mixed_ztail_table_end(haddr, nidx, vi->datalayout);
	if (expected_end >= devicebytes ||
	    identity->idata_size > devicebytes - expected_end ||
	    identity->idata_size > EROFS_BLKSIZ - erofs_blkoff(expected_end) ||
	    !erofs_bounded_inode_span_valid(sbi, vi->nid,
					expected_end - ibase + identity->idata_size))
		return -EOPNOTSUPP;

	/* Save the final packed index end before lookback replaces the recorder. */
	map.m_la = size - 1;
	map.m_flags = EROFS_MAP_ZIPPED;
	endoff = (size - 1) & (EROFS_BLKSIZ - 1);
	err = z_erofs_load_cluster_from_disk(&m, nidx - 1);
	if (err)
		goto out_page;
	tailoff = m.nextpackoff;
	if (tailoff != expected_end) {
		err = -EOPNOTSUPP;
		goto out_page;
	}
	switch (m.type) {
	case Z_EROFS_VLE_CLUSTER_TYPE_PLAIN:
	case Z_EROFS_VLE_CLUSTER_TYPE_HEAD:
		if (endoff >= m.clusterofs)
			break;
		if (!m.lcn) {
			err = -EOPNOTSUPP;
			goto out_page;
		}
		m.delta[0] = 1;
		/* fallthrough */
	case Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD:
		err = z_erofs_extent_lookback(&m, m.delta[0]);
		if (err)
			goto out_page;
		break;
	default:
		err = -EOPNOTSUPP;
		goto out_page;
	}
	err = z_erofs_mixed_resolved_runtime(&codec, m.type, &tag.runtime);
	if (err)
		goto out_page;
	logical = ((u64)m.lcn << LOG_BLOCK_SIZE) | m.clusterofs;
	if (logical >= size || size - logical > (8U << 20) - erofs_blkoff(logical) ||
	    (m.type == Z_EROFS_VLE_CLUSTER_TYPE_PLAIN &&
	     size - logical != identity->idata_size)) {
		err = -EOPNOTSUPP;
		goto out_page;
	}
	tag.nid = vi->nid;
	tag.logical_start = logical;
	tag.logical_size = size - logical;
	tag.head_lcn = m.lcn;
	tag.headtype = m.type;
	tag.metadata_block = erofs_blknr(tailoff);
	tag.metadata_offset = erofs_blkoff(tailoff);
	tag.metadata_size = identity->idata_size;
	*out = tag;
	err = 0;
out_page:
	if (m.kaddr)
		kunmap_atomic(m.kaddr);
	if (map.mpage)
		put_page(map.mpage);
	return err;
}
#endif

int z_erofs_map_blocks_iter(struct inode *inode,
			    struct erofs_map_blocks *map, int flags)
{
	return z_erofs_do_map_blocks(inode, map, flags, false);
}

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
/*
 * Dormant mixed map identity. The caller must already own the resolved
 * HEAD1 or PLAIN head, before subsequent lookahead changes its type.
 * Only the immutable mixed-config mapper calls this helper.
 */
int z_erofs_mixed_map_format(const struct z_erofs_mixed_inode_identity *identity,
			    unsigned int headtype, struct erofs_map_blocks *map)
{
	u8 runtime;
	int ret = z_erofs_mixed_resolved_runtime(identity, headtype, &runtime);

	if (ret)
		return ret;
	if (!!(map->m_flags & EROFS_MAP_ZIPPED) !=
	    (headtype == Z_EROFS_VLE_CLUSTER_TYPE_HEAD))
		return -EOPNOTSUPP;
	map->m_algorithmformat = runtime;
	return 0;
}
#endif
