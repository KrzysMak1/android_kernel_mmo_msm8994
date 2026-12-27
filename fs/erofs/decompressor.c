// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2019 HUAWEI, Inc.
 *             https://www.huawei.com/
 */
#include "deflate.h"
#include "microlzma.h"
#include "zstd_workspace.h"
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
#include "mixed_identity.h"
#include "zdata.h"
#endif
#include <linux/module.h>
#include <linux/lz4-bounded.h>

#ifndef LZ4_DISTANCE_MAX	/* history window size */
#define LZ4_DISTANCE_MAX 65535	/* set to maximum value by default */
#endif

#define LZ4_MAX_DISTANCE_PAGES	(DIV_ROUND_UP(LZ4_DISTANCE_MAX, PAGE_SIZE) + 1)
#ifndef LZ4_DECOMPRESS_INPLACE_MARGIN
#define LZ4_DECOMPRESS_INPLACE_MARGIN(srcsize)  (((srcsize) >> 8) + 32)
#endif

struct z_erofs_decompressor {
	/*
	 * if destpages have sparsed pages, fill them with bounce pages.
	 * it also check whether destpages indicate continuous physical memory.
	 */
	int (*prepare_destpages)(struct z_erofs_decompress_req *rq,
				 struct list_head *pagepool);
	int (*decompress)(struct z_erofs_decompress_req *rq, u8 *out);
	char *name;
};

int z_erofs_load_lz4_config(struct super_block *sb,
			    struct erofs_super_block *dsb,
			    struct z_erofs_lz4_cfgs *lz4, int size)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	u16 distance;

	if (lz4) {
		if (size != sizeof(struct z_erofs_lz4_cfgs)) {
			erofs_err(sb, "invalid lz4 cfgs, size=%u", size);
			return -EINVAL;
		}
		distance = le16_to_cpu(lz4->max_distance);

		sbi->lz4.max_pclusterblks = le16_to_cpu(lz4->max_pclusterblks);
		if (!sbi->lz4.max_pclusterblks ||
		    sbi->lz4.max_pclusterblks > EROFS_LZ4_MAX_PCLUSTER_BLOCKS) {
			erofs_err(sb, "too large lz4 pclusterblks %u",
				  sbi->lz4.max_pclusterblks);
			return -EINVAL;
		}
		/* The larger profile is qualified only without other format bits. */
		if (sbi->lz4.max_pclusterblks > EROFS_LZ4_64K_PCLUSTER_BLOCKS &&
		    sbi->feature_incompat != (EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER |
					     EROFS_FEATURE_INCOMPAT_LZ4_0PADDING))
			return -EOPNOTSUPP;
	} else {
		distance = le16_to_cpu(dsb->u1.lz4_max_distance);
		sbi->lz4.max_pclusterblks = 1;
	}

	sbi->lz4.max_distance_pages = distance ?
					DIV_ROUND_UP(distance, PAGE_SIZE) + 1 :
					LZ4_MAX_DISTANCE_PAGES;
	/* Multi-block input has separate pages and never needs the copy buffer. */
	return erofs_pcpubuf_growsize(1);
}

static int z_erofs_lz4_prepare_destpages(struct z_erofs_decompress_req *rq,
					 struct list_head *pagepool)
{
	const unsigned int nr =
		PAGE_ALIGN(rq->pageofs_out + rq->outputsize) >> PAGE_SHIFT;
	struct page *availables[LZ4_MAX_DISTANCE_PAGES] = { NULL };
	unsigned long bounced[DIV_ROUND_UP(LZ4_MAX_DISTANCE_PAGES,
					   BITS_PER_LONG)] = { 0 };
	unsigned int lz4_max_distance_pages =
				EROFS_SB(rq->sb)->lz4.max_distance_pages;
	void *kaddr = NULL;
	unsigned int i, j, top;

	top = 0;
	for (i = j = 0; i < nr; ++i, ++j) {
		struct page *const page = rq->out[i];
		struct page *victim;

		if (j >= lz4_max_distance_pages)
			j = 0;

		/* 'valid' bounced can only be tested after a complete round */
		if (test_bit(j, bounced)) {
			DBG_BUGON(i < lz4_max_distance_pages);
			DBG_BUGON(top >= lz4_max_distance_pages);
			availables[top++] = rq->out[i - lz4_max_distance_pages];
		}

		if (page) {
			__clear_bit(j, bounced);
			if (kaddr) {
				if (kaddr + PAGE_SIZE == page_address(page))
					kaddr += PAGE_SIZE;
				else
					kaddr = NULL;
			} else if (!i) {
				kaddr = page_address(page);
			}
			continue;
		}
		kaddr = NULL;
		__set_bit(j, bounced);

		if (top) {
			victim = availables[--top];
			get_page(victim);
		} else {
			victim = erofs_allocpage(pagepool,
						 GFP_KERNEL | __GFP_NOFAIL);
			if (!victim)
				return -ENOMEM;
			set_page_private(victim, Z_EROFS_SHORTLIVED_PAGE);
		}
		rq->out[i] = victim;
	}
	return kaddr ? 1 : 0;
}

static void *z_erofs_handle_inplace_io(struct z_erofs_decompress_req *rq,
			void *inpage, unsigned int *inputmargin, int *maptype,
			bool support_0padding)
{
	unsigned int nrpages_in, nrpages_out;
	unsigned int ofull, oend, inputsize, total, i, j;
	struct page **in;
	void *src, *tmp;

	inputsize = rq->inputsize;
	nrpages_in = PAGE_ALIGN(inputsize) >> PAGE_SHIFT;
	oend = rq->pageofs_out + rq->outputsize;
	ofull = PAGE_ALIGN(oend);
	nrpages_out = ofull >> PAGE_SHIFT;

	if (rq->inplace_io) {
		if (rq->partial_decoding || !support_0padding ||
		    ofull - oend < LZ4_DECOMPRESS_INPLACE_MARGIN(inputsize))
			goto docopy;

		for (i = 0; i < nrpages_in; ++i) {
			DBG_BUGON(rq->in[i] == NULL);
			for (j = 0; j < nrpages_out - nrpages_in + i; ++j)
				if (rq->out[j] == rq->in[i])
					goto docopy;
		}
	}

	if (nrpages_in <= 1) {
		*maptype = 0;
		return inpage;
	}
	kunmap_atomic(inpage);
	might_sleep();
	src = erofs_vm_map_ram(rq->in, nrpages_in);
	if (!src)
		return ERR_PTR(-ENOMEM);
	*maptype = 1;
	return src;

docopy:
	/* Or copy compressed data which can be overlapped to per-CPU buffer */
	in = rq->in;
	src = erofs_get_pcpubuf(nrpages_in);
	if (!src) {
		DBG_BUGON(1);
		kunmap_atomic(inpage);
		return ERR_PTR(-EFAULT);
	}

	tmp = src;
	total = rq->inputsize;
	while (total) {
		unsigned int page_copycnt =
			min_t(unsigned int, total, PAGE_SIZE - *inputmargin);

		if (!inpage)
			inpage = kmap_atomic(*in);
		memcpy(tmp, inpage + *inputmargin, page_copycnt);
		kunmap_atomic(inpage);
		inpage = NULL;
		tmp += page_copycnt;
		total -= page_copycnt;
		++in;
		*inputmargin = 0;
	}
	*maptype = 2;
	return src;
}

static int z_erofs_lz4_decompress(struct z_erofs_decompress_req *rq, u8 *out)
{
	unsigned int inputmargin;
	u8 *headpage, *src;
	bool support_0padding;
	int ret, maptype;

	DBG_BUGON(*rq->in == NULL);
	headpage = kmap_atomic(*rq->in);
	inputmargin = 0;
	support_0padding = false;

	if (rq->metadata_input) {
		unsigned int end = rq->pageofs_in + rq->inputsize;

		inputmargin = rq->pageofs_in;
		support_0padding = erofs_sb_has_lz4_0padding(EROFS_SB(rq->sb));
		if (support_0padding)
			while (inputmargin < end && !headpage[inputmargin])
				++inputmargin;
		if (inputmargin == end) {
			kunmap_atomic(headpage);
			return -EIO;
		}
		rq->inputsize = end - inputmargin;
		/* Metadata never aliases output or needs the physical I/O mapper. */
		src = headpage;
		maptype = 0;
		goto decode;
	}

	/* decompression inplace is only safe when 0padding is enabled */
	if (erofs_sb_has_lz4_0padding(EROFS_SB(rq->sb))) {
		support_0padding = true;

		while (!headpage[inputmargin & ~PAGE_MASK])
			if (!(++inputmargin & ~PAGE_MASK))
				break;

		/* The first physical block contains the start of the LZ4 stream. */
		if (inputmargin >= PAGE_SIZE || inputmargin >= rq->inputsize) {
			kunmap_atomic(headpage);
			return -EIO;
		}
	}

	rq->inputsize -= inputmargin;
	src = z_erofs_handle_inplace_io(rq, headpage, &inputmargin, &maptype,
					support_0padding);
	if (IS_ERR(src))
		return PTR_ERR(src);

decode:
	/* legacy format could compress extra data in a pcluster. */
	if (rq->partial_decoding || !support_0padding)
		ret = erofs_LZ4_decompress_safe_partial(src + inputmargin, out,
				rq->inputsize, rq->outputsize, rq->outputsize);
	else
		ret = erofs_LZ4_decompress_safe(src + inputmargin, out,
					  rq->inputsize, rq->outputsize);

	if (ret != rq->outputsize) {
		erofs_err(rq->sb, "failed to decompress %d in[%u, %u] out[%u]",
			  ret, rq->inputsize, inputmargin, rq->outputsize);

		print_hex_dump(KERN_DEBUG, "[ in]: ", DUMP_PREFIX_OFFSET,
			       16, 1, src + inputmargin, rq->inputsize, true);
		print_hex_dump(KERN_DEBUG, "[out]: ", DUMP_PREFIX_OFFSET,
			       16, 1, out, rq->outputsize, true);

		if (ret >= 0)
			memset(out + ret, 0, rq->outputsize - ret);
		ret = -EIO;
	} else {
		ret = 0;
	}

	if (maptype == 0) {
		kunmap_atomic(src);
	} else if (maptype == 1) {
		vm_unmap_ram(src, PAGE_ALIGN(rq->inputsize) >> PAGE_SHIFT);
	} else if (maptype == 2) {
		erofs_put_pcpubuf(src);
	} else {
		DBG_BUGON(1);
		return -EFAULT;
	}
	return ret;
}

static struct z_erofs_decompressor decompressors[] = {
	[Z_EROFS_COMPRESSION_SHIFTED] = {
		.name = "shifted"
	},
	[Z_EROFS_COMPRESSION_LZ4] = {
		.prepare_destpages = z_erofs_lz4_prepare_destpages,
		.decompress = z_erofs_lz4_decompress,
		.name = "lz4"
	},
};

static void copy_from_pcpubuf(struct page **out, const char *dst,
			      unsigned short pageofs_out,
			      unsigned int outputsize)
{
	/* Each requested page receives only its part of the decoded extent. */
	while (outputsize) {
		struct page *const page = *out++;
		const unsigned int len = min_t(unsigned int, outputsize,
						 PAGE_SIZE - pageofs_out);

		if (page) {
			char *buf = kmap_atomic(page);

			memcpy(buf + pageofs_out, dst, len);
			kunmap_atomic(buf);
		}
		dst += len;
		outputsize -= len;
		pageofs_out = 0;
	}
}

static int z_erofs_decompress_generic(struct z_erofs_decompress_req *rq,
				      struct list_head *pagepool)
{
	const unsigned int nrpages_out =
		PAGE_ALIGN(rq->pageofs_out + rq->outputsize) >> PAGE_SHIFT;
	const struct z_erofs_decompressor *alg = decompressors + rq->alg;
	unsigned int dst_maptype;
	void *dst;
	int ret;

	/* two optimized fast paths only for non bigpcluster cases yet */
	if (rq->inputsize <= PAGE_SIZE) {
		if (nrpages_out == 1 && !rq->inplace_io) {
			DBG_BUGON(!*rq->out);
			dst = kmap_atomic(*rq->out);
			dst_maptype = 0;
			goto dstmap_out;
		}

		/*
		 * For the case of small output size (especially much less
		 * than PAGE_SIZE), memcpy the decompressed data rather than
		 * compressed data is preferred.
		 */
		if (rq->outputsize <= PAGE_SIZE * 7 / 8) {
			dst = erofs_get_pcpubuf(1);
			if (!dst)
				return -ENOMEM;

			rq->inplace_io = false;
			ret = alg->decompress(rq, dst);
			if (!ret)
				copy_from_pcpubuf(rq->out, dst, rq->pageofs_out,
						  rq->outputsize);

			erofs_put_pcpubuf(dst);
			return ret;
		}
	}

	/* general decoding path which can be used for all cases */
	ret = alg->prepare_destpages(rq, pagepool);
	if (ret < 0)
		return ret;
	if (ret) {
		dst = page_address(*rq->out);
		dst_maptype = 1;
		goto dstmap_out;
	}

	dst = erofs_vm_map_ram(rq->out, nrpages_out);
	if (!dst)
		return -ENOMEM;
	dst_maptype = 2;

dstmap_out:
	ret = alg->decompress(rq, dst + rq->pageofs_out);

	if (!dst_maptype)
		kunmap_atomic(dst);
	else if (dst_maptype == 2)
		vm_unmap_ram(dst, nrpages_out);
	return ret;
}

static int z_erofs_shifted_transform(const struct z_erofs_decompress_req *rq,
				     struct list_head *pagepool)
{
	const unsigned int nrpages_out =
		PAGE_ALIGN(rq->pageofs_out + rq->outputsize) >> PAGE_SHIFT;
	const unsigned int righthalf = min_t(unsigned int, rq->outputsize,
					     PAGE_SIZE - rq->pageofs_out);
	const unsigned int lefthalf = rq->outputsize - righthalf;
	unsigned char *src, *dst;

	if (rq->outputsize > PAGE_SIZE || nrpages_out > 2) {
		DBG_BUGON(1);
		return -EIO;
	}

	if (rq->out[0] == *rq->in) {
		DBG_BUGON(nrpages_out != 1);
		return nrpages_out == 1 ? 0 : -EIO;
	}

	src = kmap_atomic(*rq->in);
	if (rq->out[0]) {
		dst = kmap_atomic(rq->out[0]);
		memcpy(dst + rq->pageofs_out, src + rq->pageofs_in, righthalf);
		kunmap_atomic(dst);
	}

	if (nrpages_out == 2 && rq->out[1]) {
		if (rq->out[1] == *rq->in) {
			memmove(src, src + righthalf, lefthalf);
		} else {
			dst = kmap_atomic(rq->out[1]);
			memcpy(dst, src + rq->pageofs_in + righthalf, lefthalf);
			kunmap_atomic(dst);
		}
	}
	kunmap_atomic(src);
	return 0;
}


#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
/*
 * Private literal-only composition. Caller retains the locked metadata
 * lease and owns preprepared, exclusively writable output pages and their
 * array. No codec lock, allocation, BIO, queue or page ownership transfer.
 */
int z_erofs_mixed_ztail_copy_literal(
		const struct z_erofs_mixed_ztail_payload_lease *lease,
		const struct z_erofs_decompress_req *rq, unsigned int nr_out)
{
	const struct z_erofs_mixed_ztail_map_tag *tag = &lease->tag;
	struct super_block *sb = lease->sb;
	struct page *page = lease->page;
	unsigned int nr, i;

	if (!lease->inode || !sb || !page || !lease->mapping ||
	    lease->inode->i_sb != sb || rq->sb != sb ||
	    !(sb->s_flags & MS_RDONLY) ||
	    EROFS_SB(sb)->cache_strategy != EROFS_ZIP_CACHE_DISABLED ||
	    !sb->s_bdev || !sb->s_bdev->bd_inode ||
	    sb->s_bdev->bd_inode->i_mapping != lease->mapping ||
	    lease->mapping->host != sb->s_bdev->bd_inode ||
	    !PageLocked(page) || page->mapping != lease->mapping ||
	    page->index != tag->metadata_block || !PageUptodate(page) ||
	    PageError(page) || PageDirty(page) || PageWriteback(page) ||
	    tag->nid != EROFS_I(lease->inode)->nid ||
	    tag->headtype != Z_EROFS_VLE_CLUSTER_TYPE_PLAIN ||
	    tag->runtime != Z_EROFS_COMPRESSION_SHIFTED ||
	    !tag->metadata_size || tag->metadata_offset >= PAGE_SIZE ||
	    tag->metadata_size > PAGE_SIZE - tag->metadata_offset ||
	    tag->logical_size != tag->metadata_size ||
	    tag->logical_start >= i_size_read(lease->inode) ||
	    tag->logical_size != i_size_read(lease->inode) - tag->logical_start ||
	    !rq->metadata_input || rq->inplace_io ||
	    rq->alg != tag->runtime || !rq->in || *rq->in != page ||
	    rq->pageofs_in != tag->metadata_offset ||
	    rq->inputsize != tag->metadata_size ||
	    rq->pageofs_out != (tag->logical_start & (PAGE_SIZE - 1)) ||
	    !rq->outputsize || rq->outputsize > tag->logical_size ||
	    (!rq->partial_decoding && rq->outputsize != tag->logical_size) ||
	    !rq->out)
		return -EOPNOTSUPP;

	nr = PAGE_ALIGN(rq->pageofs_out + rq->outputsize) >> PAGE_SHIFT;
	if (nr_out != nr)
		return -EOPNOTSUPP;
	for (i = 0; i < nr; ++i)
		if (!rq->out[i] || rq->out[i] == page ||
		    (i && rq->out[i] == rq->out[0]))
			return -EOPNOTSUPP;

	/* Only the static allocation-free copy; terminal put stays with caller. */
	return z_erofs_shifted_transform(rq, NULL);
}
#endif

#ifdef Z_EROFS_MIXED_ZTAIL_LZ4_DIRECT
/* Private fixed contiguous scratch, before locked payload get. */
int z_erofs_mixed_ztail_lz4_prepare(
		struct z_erofs_mixed_ztail_lz4_owner *owner)
{
	if (PAGE_SIZE != EROFS_BLKSIZ || owner->scratch)
		return -EINVAL;
	might_sleep();
	owner->scratch = (u8 *)__get_free_pages(GFP_KERNEL,
					Z_EROFS_MIXED_ZTAIL_LZ4_SCRATCH_ORDER);
	return owner->scratch ? 0 : -ENOMEM;
}

/* Caller completes terminal payload put before releasing scratch. */
void z_erofs_mixed_ztail_lz4_release(
		struct z_erofs_mixed_ztail_lz4_owner *owner)
{
	if (owner->scratch) {
		might_sleep();
		free_pages((unsigned long)owner->scratch,
			   Z_EROFS_MIXED_ZTAIL_LZ4_SCRATCH_ORDER);
		owner->scratch = NULL;
	}
}

/*
 * Dormant private locked metadata composition. Decode into caller-owned
 * contiguous scratch, then copy only the successful requested span.
 * No general destination preparation, per-CPU buffer, VM map or queue.
 */
int z_erofs_mixed_ztail_lz4_decode(
		const struct z_erofs_mixed_ztail_lz4_owner *owner,
		const struct z_erofs_mixed_ztail_payload_lease *lease,
		const struct z_erofs_decompress_req *rq, unsigned int nr_out)
{
	const struct z_erofs_mixed_ztail_map_tag *tag = &lease->tag;
	struct super_block *sb = lease->sb;
	struct page *page = lease->page;
	unsigned int nr, i, j, pad = 0;
	u8 *head;
	const u8 *src;
	int ret;

	if (PAGE_SIZE != EROFS_BLKSIZ || !owner->scratch ||
	    !IS_ALIGNED((unsigned long)owner->scratch, PAGE_SIZE) ||
	    !lease->inode || !sb || !page || !lease->mapping ||
	    lease->inode->i_sb != sb || rq->sb != sb ||
	    !(sb->s_flags & MS_RDONLY) ||
	    EROFS_SB(sb)->cache_strategy != EROFS_ZIP_CACHE_DISABLED ||
	    !erofs_sb_has_lz4_0padding(EROFS_SB(sb)) ||
	    !sb->s_bdev || !sb->s_bdev->bd_inode ||
	    sb->s_bdev->bd_inode->i_mapping != lease->mapping ||
	    lease->mapping->host != sb->s_bdev->bd_inode ||
	    !PageLocked(page) || page->mapping != lease->mapping ||
	    page->index != tag->metadata_block || !PageUptodate(page) ||
	    PageError(page) || PageDirty(page) || PageWriteback(page) ||
	    tag->nid != EROFS_I(lease->inode)->nid ||
	    tag->headtype != Z_EROFS_VLE_CLUSTER_TYPE_HEAD ||
	    tag->runtime != Z_EROFS_COMPRESSION_LZ4 ||
	    !tag->metadata_size || tag->metadata_size >= PAGE_SIZE ||
	    tag->metadata_offset >= PAGE_SIZE ||
	    tag->metadata_size > PAGE_SIZE - tag->metadata_offset ||
	    !tag->logical_size ||
	    tag->logical_start >= i_size_read(lease->inode) ||
	    tag->logical_size != i_size_read(lease->inode) - tag->logical_start ||
	    tag->logical_size > 3 * PAGE_SIZE -
			(tag->logical_start & (PAGE_SIZE - 1)) ||
	    !rq->metadata_input || rq->inplace_io ||
	    rq->alg != tag->runtime || !rq->in || *rq->in != page ||
	    rq->pageofs_in != tag->metadata_offset ||
	    rq->inputsize != tag->metadata_size ||
	    rq->pageofs_out != (tag->logical_start & (PAGE_SIZE - 1)) ||
	    !rq->outputsize || rq->outputsize > tag->logical_size ||
	    (!rq->partial_decoding && rq->outputsize != tag->logical_size) ||
	    !rq->out)
		return -EOPNOTSUPP;

	nr = PAGE_ALIGN(rq->pageofs_out + rq->outputsize) >> PAGE_SHIFT;
	if (nr_out != nr)
		return -EOPNOTSUPP;
	for (i = 0; i < nr; ++i) {
		if (!rq->out[i] || rq->out[i] == page)
			return -EOPNOTSUPP;
		for (j = 0; j < i; ++j)
			if (rq->out[i] == rq->out[j])
				return -EOPNOTSUPP;
	}
	for (i = 0; i < (1U << Z_EROFS_MIXED_ZTAIL_LZ4_SCRATCH_ORDER); ++i) {
		struct page *scratch_page =
			virt_to_page(owner->scratch + i * PAGE_SIZE);

		if (page == scratch_page)
			return -EOPNOTSUPP;
		for (j = 0; j < nr; ++j)
			if (rq->out[j] == scratch_page)
				return -EOPNOTSUPP;
	}

	head = kmap_atomic(page);
	src = head + tag->metadata_offset;
	while (pad < tag->metadata_size && !src[pad])
		++pad;
	if (pad == tag->metadata_size) {
		kunmap_atomic(head);
		return -EIO;
	}
	if (rq->partial_decoding)
		ret = erofs_LZ4_decompress_safe_partial((const char *)src + pad,
			(char *)owner->scratch, tag->metadata_size - pad,
			rq->outputsize, rq->outputsize);
	else
		ret = erofs_LZ4_decompress_safe((const char *)src + pad,
			(char *)owner->scratch, tag->metadata_size - pad, rq->outputsize);
	kunmap_atomic(head);
	if (ret != rq->outputsize)
		return -EIO;
	/* This existing helper only copies; it does not acquire a per-CPU buffer. */
	copy_from_pcpubuf(rq->out, (const char *)owner->scratch,
			rq->pageofs_out, rq->outputsize);
	return 0;
}

#endif

#ifdef Z_EROFS_MIXED_ZTAIL_TRANSACTION_DIRECT
/*
 * Caller holds stable borrowed inode/SB/RO backing and immutable private
 * profile, identity and expected tag; output pages/vector are exclusively
 * prepared before entry and must not be exposed if the operation fails.
 * This is a synchronous, one-operation owner, not a collection or admission.
 */
int z_erofs_mixed_ztail_decode_once(struct inode *inode,
		const struct z_erofs_mixed_ztail_profile *profile,
		const struct z_erofs_mixed_ztail_inode_identity *identity,
		const struct z_erofs_mixed_ztail_map_tag *expected,
		struct page **out, unsigned int nr_out, unsigned int length)
{
	union {
		struct z_erofs_mixed_ztail_lz4_owner lz4;
		struct z_erofs_mixed_ztail_deflate_owner deflate;
		struct z_erofs_mixed_ztail_microlzma_owner microlzma;
		struct z_erofs_mixed_ztail_zstd_owner zstd;
	} owner = { 0 };
	struct z_erofs_mixed_ztail_payload_lease lease = { 0 };
	struct z_erofs_decompress_req rq = { 0 };
	struct page *input, *outputs[12];
	const struct z_erofs_mixed_ztail_map_tag *tag = &lease.tag;
	loff_t size = i_size_read(inode);
	unsigned int cap, offset, nr, i, j;
	int err = 0;

	if (PAGE_SIZE != EROFS_BLKSIZ || size <= 0 ||
	    !(inode->i_sb->s_flags & MS_RDONLY) ||
	    EROFS_SB(inode->i_sb)->cache_strategy != EROFS_ZIP_CACHE_DISABLED ||
	    expected->nid != EROFS_I(inode)->nid ||
	    expected->logical_start >= (u64)size ||
	    expected->logical_size != (u64)size - expected->logical_start ||
	    !expected->metadata_size || expected->metadata_size >= PAGE_SIZE ||
	    expected->metadata_offset >= PAGE_SIZE ||
	    expected->metadata_size > PAGE_SIZE - expected->metadata_offset ||
	    !length || length > expected->logical_size || !out)
		return -EOPNOTSUPP;

	if (expected->runtime == Z_EROFS_COMPRESSION_SHIFTED) {
		if (expected->headtype != Z_EROFS_VLE_CLUSTER_TYPE_PLAIN ||
		    expected->logical_size != expected->metadata_size)
			return -EOPNOTSUPP;
		cap = 2;
	} else {
		if (expected->headtype != Z_EROFS_VLE_CLUSTER_TYPE_HEAD)
			return -EOPNOTSUPP;
		switch (expected->runtime) {
		case Z_EROFS_COMPRESSION_LZ4:
			cap = 3;
			break;
		case Z_EROFS_COMPRESSION_DEFLATE_RUNTIME:
			cap = 12;
			break;
		case Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME:
		case Z_EROFS_COMPRESSION_ZSTD_RUNTIME:
			cap = 2;
			break;
		default:
			return -EOPNOTSUPP;
		}
	}
	offset = expected->logical_start & (PAGE_SIZE - 1);
	if (expected->logical_size > cap * PAGE_SIZE - offset)
		return -EOPNOTSUPP;
	nr = PAGE_ALIGN(offset + length) >> PAGE_SHIFT;
	if (nr_out != nr)
		return -EOPNOTSUPP;
	for (i = 0; i < nr; ++i) {
		if (!out[i])
			return -EOPNOTSUPP;
		for (j = 0; j < i; ++j)
			if (out[i] == outputs[j])
				return -EOPNOTSUPP;
		outputs[i] = out[i];
	}

	/* Only the selected codec allocates, before taking the payload lease. */
	might_sleep();
	switch (expected->runtime) {
	case Z_EROFS_COMPRESSION_LZ4:
		err = z_erofs_mixed_ztail_lz4_prepare(&owner.lz4);
		break;
	case Z_EROFS_COMPRESSION_DEFLATE_RUNTIME:
		err = z_erofs_mixed_ztail_deflate_prepare(&owner.deflate);
		break;
	case Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME:
		err = z_erofs_mixed_ztail_microlzma_prepare(&owner.microlzma);
		break;
	case Z_EROFS_COMPRESSION_ZSTD_RUNTIME:
		err = z_erofs_mixed_ztail_zstd_prepare(&owner.zstd);
		break;
	}
	if (err)
		return err;

	/* Recompute the exact expected tag at the actual bdev/lease boundary. */
	err = z_erofs_mixed_ztail_payload_get(inode, profile, identity,
					     expected, &lease);
	if (err)
		goto release;
	input = lease.page;
	rq.sb = lease.sb;
	rq.in = &input;
	rq.out = outputs;
	rq.pageofs_out = tag->logical_start & (PAGE_SIZE - 1);
	rq.pageofs_in = tag->metadata_offset;
	rq.metadata_input = true;
	rq.inputsize = tag->metadata_size;
	rq.outputsize = length;
	rq.alg = tag->runtime;
	rq.partial_decoding = length < tag->logical_size;

	switch (tag->runtime) {
	case Z_EROFS_COMPRESSION_SHIFTED:
		err = z_erofs_mixed_ztail_copy_literal(&lease, &rq, nr);
		break;
	case Z_EROFS_COMPRESSION_LZ4:
		err = z_erofs_mixed_ztail_lz4_decode(&owner.lz4, &lease, &rq, nr);
		break;
	case Z_EROFS_COMPRESSION_DEFLATE_RUNTIME:
		err = z_erofs_mixed_ztail_deflate_decode(&owner.deflate,
						       &lease, &rq, nr);
		break;
	case Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME:
		err = z_erofs_mixed_ztail_microlzma_decode(&owner.microlzma,
							 &lease, &rq, nr);
		break;
	case Z_EROFS_COMPRESSION_ZSTD_RUNTIME:
		err = z_erofs_mixed_ztail_zstd_decode(&owner.zstd, &lease, &rq, nr);
		break;
	default:
		err = -EOPNOTSUPP;
		break;
	}
	z_erofs_mixed_ztail_payload_put(&lease);
release:
	switch (expected->runtime) {
	case Z_EROFS_COMPRESSION_LZ4:
		z_erofs_mixed_ztail_lz4_release(&owner.lz4);
		break;
	case Z_EROFS_COMPRESSION_DEFLATE_RUNTIME:
		z_erofs_mixed_ztail_deflate_release(&owner.deflate);
		break;
	case Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME:
		z_erofs_mixed_ztail_microlzma_release(&owner.microlzma);
		break;
	case Z_EROFS_COMPRESSION_ZSTD_RUNTIME:
		z_erofs_mixed_ztail_zstd_release(&owner.zstd);
		break;
	}
	return err;
}
#endif

int z_erofs_decompress(struct z_erofs_decompress_req *rq,
		       struct list_head *pagepool,
		       struct z_erofs_deflate_ctx *ctx,
		       struct xz_dec_microlzma *microlzma,
		       struct z_erofs_zstd_ctx *zstd)
{
	if (rq->metadata_input) {
		unsigned int i, nr;

		/* The caller owns a single metadata page, not a physical pcluster. */
		if (rq->inplace_io || rq->pageofs_in >= PAGE_SIZE ||
		    !rq->inputsize || rq->inputsize > PAGE_SIZE - rq->pageofs_in ||
		    rq->pageofs_out >= PAGE_SIZE ||
		    rq->outputsize > UINT_MAX - rq->pageofs_out - (PAGE_SIZE - 1) ||
		    !rq->outputsize || !*rq->in ||
		    (rq->alg != Z_EROFS_COMPRESSION_LZ4 &&
		     rq->alg != Z_EROFS_COMPRESSION_SHIFTED) ||
		    (rq->alg == Z_EROFS_COMPRESSION_SHIFTED &&
		     rq->outputsize > rq->inputsize))
			return -EOPNOTSUPP;
		nr = PAGE_ALIGN(rq->pageofs_out + rq->outputsize) >> PAGE_SHIFT;
		for (i = 0; i < nr; ++i)
			if (rq->out[i] == *rq->in)
				return -EOPNOTSUPP;
	} else if (rq->pageofs_in) {
		return -EOPNOTSUPP;
	}
	/* Private pure stream owner; current mounts never supply this policy. */
	if (z_erofs_pure_stream_8k(EROFS_SB(rq->sb))) {
		unsigned int i, j, nr;

		if (rq->metadata_input || rq->inplace_io || !PAGE_ALIGNED(rq->inputsize) ||
		    !z_erofs_pure_stream_8k_blocks(EROFS_SB(rq->sb), rq->alg,
						rq->inputsize >> PAGE_SHIFT) ||
		    !rq->in || !rq->out || !rq->outputsize || rq->pageofs_out >= PAGE_SIZE ||
		    rq->outputsize > (8U << 20) - rq->pageofs_out ||
		    (rq->alg == Z_EROFS_COMPRESSION_SHIFTED && rq->outputsize > PAGE_SIZE))
			return -EOPNOTSUPP;
		nr = PAGE_ALIGN(rq->pageofs_out + rq->outputsize) >> PAGE_SHIFT;
		for (i = 0; i < rq->inputsize >> PAGE_SHIFT; ++i) {
			if (!rq->in[i])
				return -EOPNOTSUPP;
			for (j = 0; j < nr; ++j)
				if (rq->out[j] == rq->in[i])
					return -EOPNOTSUPP;
		}
		if (rq->inputsize == 2 * PAGE_SIZE) {
#ifdef CONFIG_EROFS_FS_ZIP_DEFLATE_WORKSPACE
			if (rq->alg == Z_EROFS_COMPRESSION_DEFLATE_RUNTIME)
				return ctx ? z_erofs_deflate_decompress_8k(rq, ctx->workspace,
								ctx->scratch) : -EOPNOTSUPP;
#endif
#ifdef CONFIG_EROFS_FS_ZIP_MICROLZMA_WORKSPACE
			if (rq->alg == Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME)
				return microlzma ? z_erofs_microlzma_decompress_8k(rq, microlzma) : -EOPNOTSUPP;
#endif
#ifdef CONFIG_EROFS_FS_ZIP_ZSTD_WORKSPACE
			if (rq->alg == Z_EROFS_COMPRESSION_ZSTD_RUNTIME)
				return zstd ? z_erofs_zstd_decompress_8k(rq, zstd) : -EOPNOTSUPP;
#endif
			return -EOPNOTSUPP;
		}
	}
	/* Multi-block compressed input has separate reserved pages. */
	if (rq->inputsize > PAGE_SIZE &&
	    (rq->alg != Z_EROFS_COMPRESSION_LZ4 || rq->inplace_io ||
	     !erofs_lz4_multiblock_supported(EROFS_SB(rq->sb), rq->inputsize)))
		return -EOPNOTSUPP;
	if (rq->alg == Z_EROFS_COMPRESSION_SHIFTED)
		return z_erofs_shifted_transform(rq, pagepool);
#ifdef CONFIG_EROFS_FS_ZIP_DEFLATE_WORKSPACE
	if (rq->alg == Z_EROFS_COMPRESSION_DEFLATE_RUNTIME)
		return ctx ? z_erofs_deflate_decompress(rq, ctx->workspace,
						       ctx->scratch) : -EOPNOTSUPP;
#endif
#ifdef CONFIG_EROFS_FS_ZIP_MICROLZMA_WORKSPACE
	if (rq->alg == Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME)
		return microlzma ? z_erofs_microlzma_decompress(rq, microlzma) :
				   -EOPNOTSUPP;
#endif
#ifdef CONFIG_EROFS_FS_ZIP_ZSTD_WORKSPACE
	if (rq->alg == Z_EROFS_COMPRESSION_ZSTD_RUNTIME)
		return zstd ? z_erofs_zstd_decompress(rq, zstd) :
				   -EOPNOTSUPP;
#endif
	if (rq->alg != Z_EROFS_COMPRESSION_LZ4)
		return -EOPNOTSUPP;
	return z_erofs_decompress_generic(rq, pagepool);
}

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
/*
 * Dormant mixed worker contract. The caller must own the complete valid
 * request and output array. No workspace/dispatch caller uses this gate.
 */
int z_erofs_mixed_request_check(const struct z_erofs_mixed_cfgs *cfg,
				const struct z_erofs_decompress_req *rq)
{
	unsigned int i, j, nr, input_pages;

	if (rq->metadata_input || rq->inplace_io || rq->pageofs_in ||
	    !PAGE_ALIGNED(rq->inputsize) || rq->pageofs_out >= PAGE_SIZE ||
	    !z_erofs_mixed_physical_blocks_allowed(cfg, rq->alg,
						rq->inputsize >> PAGE_SHIFT) ||
	    !rq->outputsize || !rq->in || !*rq->in || !rq->out ||
	    rq->outputsize > (u64)Z_EROFS_VMAP_GLOBAL_PAGES * PAGE_SIZE -
			     rq->pageofs_out ||
	    (rq->alg == Z_EROFS_COMPRESSION_SHIFTED &&
	     rq->outputsize > PAGE_SIZE))
		return -EOPNOTSUPP;
	input_pages = rq->inputsize >> PAGE_SHIFT;
	nr = PAGE_ALIGN(rq->pageofs_out + rq->outputsize) >> PAGE_SHIFT;
	for (i = 0; i < input_pages; ++i) {
		if (!rq->in[i])
			return -EOPNOTSUPP;
		for (j = 0; j < nr; ++j)
			if (rq->out[j] == rq->in[i])
				return -EOPNOTSUPP;
	}
	return 0;
}
#endif
