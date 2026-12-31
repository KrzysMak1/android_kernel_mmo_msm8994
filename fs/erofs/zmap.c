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
	    !erofs_sb_has_fragments(sbi) &&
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

/* The packed inode itself must not be a fragment, so reads never recurse. */
static bool z_erofs_fragment_allowed(struct inode *inode)
{
	struct erofs_sb_info *const sbi = EROFS_I_SB(inode);

	return erofs_sb_has_fragments(sbi) && sbi->packed_inode &&
	       EROFS_I(inode)->nid != sbi->packed_nid;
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
	bool fragment_tail = false;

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
		  !erofs_sb_has_fragments(EROFS_SB(sb)) &&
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
	if (erofs_sb_has_fragments(EROFS_SB(sb)) &&
	    h->h_clusterbits >> Z_EROFS_FRAGMENT_INODE_BIT) {
		/* the whole file is a fragment and no indexes follow */
		if (!z_erofs_fragment_allowed(inode)) {
			err = -EFSCORRUPTED;
			goto unmap_done;
		}
		vi->z_advise = Z_EROFS_ADVISE_FRAGMENT_PCLUSTER;
		vi->z_fragmentoff = le64_to_cpu(*(__le64 *)h) ^ (1ULL << 63);
		vi->z_logical_clusterbits = LOG_BLOCK_SIZE;
		vi->z_idata_size = 0;
		vi->z_tailextent_headlcn = 0;
		goto unmap_done;
	}
	vi->z_advise = le16_to_cpu(h->h_advise);
	vi->z_algorithmtype[0] = h->h_algorithmtype & 15;
	vi->z_algorithmtype[1] = h->h_algorithmtype >> 4;

	/* never ignore these two: either would return wrong data */
	if (!IS_ENABLED(CONFIG_EROFS_FS_FRAGMENTS) &&
	    vi->z_advise & (Z_EROFS_ADVISE_INTERLACED_PCLUSTER |
			    Z_EROFS_ADVISE_FRAGMENT_PCLUSTER)) {
		err = -EOPNOTSUPP;
		goto unmap_done;
	}
	if (vi->z_advise & Z_EROFS_ADVISE_FRAGMENT_PCLUSTER) {
		/* h_fragmentoff overlaps h_idata_size */
		if (!z_erofs_fragment_allowed(inode) ||
		    vi->z_advise & Z_EROFS_ADVISE_INLINE_PCLUSTER) {
			err = -EFSCORRUPTED;
			goto unmap_done;
		}
		fragment_tail = true;
		/* a full index keeps the upper half in the tail extent */
		vi->z_fragmentoff = le32_to_cpu(*(__le32 *)h);
	}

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
		const bool full =
			vi->datalayout == EROFS_INODE_FLAT_COMPRESSION_LEGACY;
		unsigned int advise = vi->z_advise;

		if (erofs_sb_has_fragments(EROFS_SB(sb))) {
			advise &= ~(Z_EROFS_ADVISE_INTERLACED_PCLUSTER |
				    Z_EROFS_ADVISE_FRAGMENT_PCLUSTER);
			/* dedupe turns compact indexes into full ones */
			if (full && advise == (Z_EROFS_ADVISE_BIG_PCLUSTER_1 |
					       Z_EROFS_ADVISE_BIG_PCLUSTER_2))
				advise = Z_EROFS_ADVISE_BIG_PCLUSTER_1;
		}
		if (h->h_algorithmtype !=
		    (erofs_sb_is_deflate(EROFS_SB(sb)) ?
		     Z_EROFS_COMPRESSION_DEFLATE_DISK :
		     erofs_sb_is_microlzma(EROFS_SB(sb)) ?
		     Z_EROFS_COMPRESSION_MICROLZMA_DISK :
		     Z_EROFS_COMPRESSION_ZSTD_DISK) ||
		    (!fragment_tail && (h->h_reserved1 || h->h_idata_size)) ||
		    h->h_clusterbits ||
		    (full ? advise != Z_EROFS_ADVISE_BIG_PCLUSTER_1 :
		     advise != (Z_EROFS_ADVISE_COMPACTED_2B |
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
		    ((!fragment_tail && h->h_reserved1) ||
		     h->h_algorithmtype || h->h_clusterbits ||
		     (vi->z_advise & ~(Z_EROFS_ADVISE_COMPACTED_2B |
			Z_EROFS_ADVISE_BIG_PCLUSTER_1 | Z_EROFS_ADVISE_BIG_PCLUSTER_2 |
			Z_EROFS_ADVISE_INTERLACED_PCLUSTER |
			Z_EROFS_ADVISE_FRAGMENT_PCLUSTER |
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
		    erofs_sb_has_ztailpacking(EROFS_SB(sb))) &&
		   !fragment_tail && h->h_idata_size) {
		err = -EOPNOTSUPP;
	}
unmap_done:
	kunmap_atomic(kaddr);
	unlock_page(page);
	put_page(page);
	if (!err && (vi->z_idata_size || fragment_tail)) {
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
	bool partialref;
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
		m->partialref = erofs_sb_has_fragments(EROFS_I_SB(inode)) &&
				(advise & Z_EROFS_VLE_DI_PARTIAL_REF);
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

	/* an extent head in the last lcluster spans a single block */
	if ((erofs_off_t)lcn << lclusterbits >= m->inode->i_size) {
		m->compressedlcs = 1;
		goto out;
	}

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

		/* a tail extent starting at lcluster 0 is the whole file */
		if (vi->z_advise & Z_EROFS_ADVISE_FRAGMENT_PCLUSTER &&
		    !vi->z_tailextent_headlcn) {
			map->m_la = 0;
			map->m_llen = inode->i_size;
			map->m_pa = 0;
			map->m_plen = 0;
			map->m_flags = EROFS_MAP_FRAGMENT;
			goto out;
		}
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

	/* the decoded data goes on past this reference */
	if (m.partialref)
		map->m_flags &= ~EROFS_MAP_FULL_MAPPED;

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

	if (findtail && vi->z_advise & Z_EROFS_ADVISE_FRAGMENT_PCLUSTER) {
		vi->z_tailextent_headlcn = m.lcn;
		if (vi->datalayout == EROFS_INODE_FLAT_COMPRESSION_LEGACY)
			vi->z_fragmentoff |= (u64)m.pblk << 32;
		goto unmap_out;
	}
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
	if (vi->z_advise & Z_EROFS_ADVISE_FRAGMENT_PCLUSTER &&
	    m.lcn == vi->z_tailextent_headlcn) {
		map->m_llen = inode->i_size - map->m_la;
		map->m_pa = 0;
		map->m_plen = 0;
		map->m_flags = EROFS_MAP_FRAGMENT;
		goto unmap_out;
	}
	if (vi->z_advise & Z_EROFS_ADVISE_INTERLACED_PCLUSTER &&
	    !(map->m_flags & EROFS_MAP_ZIPPED))
		map->m_algorithmformat = Z_EROFS_COMPRESSION_INTERLACED;
	/* A physical extent must not decode over the logical end of file. */
	if (end > inode->i_size)
		end = inode->i_size;
	map->m_llen = end - map->m_la;
	map->m_pa = blknr_to_addr(m.pblk);
	map->m_flags |= EROFS_MAP_MAPPED;

	err = z_erofs_get_extent_compressedlen(&m, initial_lcn);
	if (!err && !(map->m_flags & EROFS_MAP_ZIPPED) &&
	    map->m_llen > map->m_plen)
		err = -EFSCORRUPTED;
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
