// SPDX-License-Identifier: GPL-2.0-only
/* Whole-file fragments with a checked private packed inode. */
#include "bounded_geometry.h"
#include <asm/unaligned.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>

int erofs_fragment_super(struct super_block *sb,
			 const struct erofs_super_block *dsb)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	const unsigned int off = EROFS_PACKED_NID_RESERVED;
	u64 end = blknr_to_addr((u64)sbi->blocks);
	erofs_nid_t nid;

	BUILD_BUG_ON(EROFS_PACKED_NID_RESERVED + sizeof(__le64) >
		     sizeof(dsb->reserved2));
	/* The selected narrow fragment profiles use either the existing
	 * legacy LZ4 record or the separately checked two-block LZ4 record.
	 * The shared DEDUPE bit does not admit arbitrary compressed extents;
	 * the existing inode and compact fragment-header owners apply.
	 */
	if (sbi->feature_compat != (EROFS_FEATURE_COMPAT_SB_CHKSUM |
				    EROFS_FEATURE_COMPAT_MTIME) ||
	    dsb->sb_extslots || !sbi->blocks ||
	    sbi->meta_blkaddr >= sbi->blocks ||
	    sbi->xattr_blkaddr >= sbi->blocks ||
	    end > i_size_read(sb->s_bdev->bd_inode) ||
	    memchr_inv(dsb->reserved2, 0, off) ||
	    memchr_inv(dsb->reserved2 + off + sizeof(__le64), 0,
		       sizeof(dsb->reserved2) - off - sizeof(__le64)))
		return -EOPNOTSUPP;

	nid = get_unaligned_le64(dsb->reserved2 + off);
	if (!nid || nid == sbi->root_nid ||
	    !erofs_bounded_inode_span_valid(sbi, nid,
					 sizeof(struct erofs_inode_compact)) ||
	    !erofs_bounded_inode_span_valid(sbi, sbi->root_nid,
					 sizeof(struct erofs_inode_compact)))
		return -EOPNOTSUPP;

	sbi->packed_nid = nid;
	return 0;
}

/* Called before the mounted root is returned, after the existing root and
 * managed-cache owners are installed. Only a checked nonrecursive flat
 * or separately selected compressed packed inode can own this page cache.
 */
int erofs_fragment_get_packed(struct super_block *sb)
{
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	struct inode *inode;
	struct erofs_inode *vi;

	if (IS_ENABLED(CONFIG_EROFS_FS_PARTIAL_FRAGMENTS) &&
	    sbi->cache_strategy != EROFS_ZIP_CACHE_DISABLED)
		return -EOPNOTSUPP;
	inode = erofs_iget(sb, sbi->packed_nid, false);

	if (IS_ERR(inode))
		return PTR_ERR(inode);

	vi = EROFS_I(inode);
	if (inode->i_mode != (S_IFREG | 0600) ||
	    i_uid_read(inode) || i_gid_read(inode) ||
	    inode->i_nlink != 1 || vi->xattr_isize ||
	    !i_size_read(inode)) {
		iput(inode);
		return -EOPNOTSUPP;
	}
#ifdef CONFIG_EROFS_FS_COMPRESSED_PACKED
	if (z_erofs_compressed_packed(inode)) {
		int err;

		if (sbi->cache_strategy != EROFS_ZIP_CACHE_DISABLED ||
		    !vi->raw_blkaddr || vi->raw_blkaddr > sbi->blocks) {
			iput(inode);
			return -EOPNOTSUPP;
		}
		err = z_erofs_validate_packed_inode(inode);
		if (err) {
			iput(inode);
			return err;
		}
	} else
#endif
	if ((vi->datalayout != EROFS_INODE_FLAT_INLINE &&
	     vi->datalayout != EROFS_INODE_FLAT_PLAIN) ||
	    inode->i_mapping->a_ops != &erofs_raw_access_aops ||
	    erofs_bounded_flat_geometry(inode)) {
		iput(inode);
		return -EOPNOTSUPP;
	}

	sbi->packed_inode = inode;
	return 0;
}

/* Copy a bounded logical packed-inode range into a caller-owned locked
 * destination page. No completion or page state is changed here.
 */
int erofs_fragment_copy(struct inode *inode, struct page *page,
			unsigned int dstofs, unsigned int len, u64 packedpos)
{
	struct inode *packed = EROFS_I_SB(inode)->packed_inode;
	unsigned int done = 0;

	if (!packed || dstofs > PAGE_SIZE || len > PAGE_SIZE - dstofs ||
	    packedpos > i_size_read(packed) ||
	    len > i_size_read(packed) - packedpos)
		return -EIO;

	while (done < len) {
		u64 srcpos = packedpos + done;
		unsigned int ofs = erofs_blkoff(srcpos);
		unsigned int n = min_t(unsigned int, len - done,
					  PAGE_SIZE - ofs);
		struct page *src;
		void *from, *to;

		src = read_cache_page_gfp(packed->i_mapping,
					  srcpos >> PAGE_SHIFT,
					  mapping_gfp_mask(packed->i_mapping) &
					  ~__GFP_FS);
		if (IS_ERR(src))
			return PTR_ERR(src);
		if (!PageUptodate(src) || PageError(src)) {
			put_page(src);
			return -EIO;
		}

		from = kmap_atomic(src);
		to = kmap_atomic(page);
		memcpy(to + dstofs + done, from + ofs, n);
		kunmap_atomic(to);
		kunmap_atomic(from);
		put_page(src);
		done += n;
	}
	return 0;
}

static int erofs_fragment_readpage(struct file *file, struct page *page)
{
	struct inode *inode = page->mapping->host;
	struct inode *packed = EROFS_I_SB(inode)->packed_inode;
	u64 pos = page_offset(page), size = i_size_read(inode);
	u64 base = EROFS_I(inode)->fragment_offset;
	unsigned int count = 0;
	int err = 0;

	if (!packed || base > i_size_read(packed) ||
	    size > i_size_read(packed) - base) {
		err = -EIO;
		goto out;
	}
	if (pos < size) {
		count = min_t(u64, PAGE_SIZE, size - pos);
		err = erofs_fragment_copy(inode, page, 0, count, base + pos);
	}

out:
	/* No stale bytes beyond EOF, or from an incomplete page. */
	if (err || count < PAGE_SIZE) {
		void *to = kmap_atomic(page);
		unsigned int start = err ? 0 : count;

		memset(to + start, 0, PAGE_SIZE - start);
		kunmap_atomic(to);
	}
	flush_dcache_page(page);
	if (err)
		SetPageError(page);
	else
		SetPageUptodate(page);
	unlock_page(page);
	return err;
}

static const struct address_space_operations erofs_fragment_aops = {
	.readpage = erofs_fragment_readpage,
};

/* No compressed cluster mapper or workgroup accepts a fragment inode.
 * Publish its immutable logical offset only after the actual packed
 * inode's size and the complete aligned on-disk header are checked.
 */
int erofs_fragment_fill_inode(struct inode *inode)
{
	struct erofs_sb_info *sbi = EROFS_I_SB(inode);
	struct erofs_inode *vi = EROFS_I(inode);
	struct page *page;
	u64 meta = ALIGN((u64)vi->inode_isize + vi->xattr_isize, 8);
	u64 pos, header, offset;
	void *kaddr;

	if (!sbi->packed_inode || vi->nid == sbi->packed_nid ||
	    !S_ISREG(inode->i_mode) || !inode->i_nlink ||
	    !i_size_read(inode) || vi->raw_blkaddr ||
	    vi->datalayout != EROFS_INODE_FLAT_COMPRESSION_LEGACY ||
	    !erofs_bounded_inode_span_valid(sbi, vi->nid,
					  meta + sizeof(__le64)))
		return -EOPNOTSUPP;

	pos = iloc(sbi, vi->nid) + meta;
	if (erofs_blkoff(pos) > PAGE_SIZE - sizeof(__le64))
		return -EOPNOTSUPP;
	page = erofs_get_meta_page(inode->i_sb, erofs_blknr(pos));
	if (IS_ERR(page))
		return PTR_ERR(page);

	kaddr = kmap_atomic(page);
	header = get_unaligned_le64(kaddr + erofs_blkoff(pos));
	kunmap_atomic(kaddr);
	unlock_page(page);
	put_page(page);

	if (!(header & Z_EROFS_WHOLE_FRAGMENT_BIT))
		return -EOPNOTSUPP;

	offset = header & ~Z_EROFS_WHOLE_FRAGMENT_BIT;
	if (offset > i_size_read(sbi->packed_inode) ||
	    i_size_read(inode) > i_size_read(sbi->packed_inode) - offset)
		return -EOPNOTSUPP;

	vi->fragment_offset = offset;
	inode->i_mapping->a_ops = &erofs_fragment_aops;
	return 0;
}
