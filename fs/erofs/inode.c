// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2017-2018 HUAWEI, Inc.
 *             https://www.huawei.com/
 */
#include "xattr.h"
#include "bounded_geometry.h"
#include <linux/namei.h>

#include <trace/events/erofs.h>

#ifdef EROFS_BOUNDED_GEOMETRY
bool erofs_bounded_inode_span_valid(struct erofs_sb_info *sbi,
				  erofs_nid_t nid, u64 bytes)
{
	u64 base = blknr_to_addr((u64)sbi->meta_blkaddr);
	u64 end = blknr_to_addr((u64)sbi->blocks);
	u64 pos;

	if (!bytes || sbi->islotbits != 5 || base >= end ||
	    nid > ((end - base - 1) >> sbi->islotbits))
		return false;
	pos = iloc(sbi, nid);
	return bytes <= end - pos;
}

/* Validate the full raw block run and optional inline data tail. */
int erofs_bounded_flat_geometry(struct inode *inode)
{
	struct erofs_sb_info *sbi = EROFS_I_SB(inode);
	struct erofs_inode *vi = EROFS_I(inode);
	u64 size = i_size_read(inode), rawbytes, pos;
	u64 meta = (u64)vi->inode_isize + vi->xattr_isize;
	u64 end = blknr_to_addr((u64)sbi->blocks);

	if ((!S_ISREG(inode->i_mode) && !S_ISDIR(inode->i_mode) &&
	     !S_ISLNK(inode->i_mode)) ||
	    (vi->datalayout != EROFS_INODE_FLAT_PLAIN &&
	     vi->datalayout != EROFS_INODE_FLAT_INLINE) ||
	    !erofs_bounded_inode_span_valid(sbi, vi->nid, meta))
		return -EOPNOTSUPP;
	if (!size)
		return S_ISREG(inode->i_mode) &&
		       vi->datalayout == EROFS_INODE_FLAT_PLAIN ? 0 : -EOPNOTSUPP;
	rawbytes = round_up(size, (u64)EROFS_BLKSIZ);
	if (vi->datalayout == EROFS_INODE_FLAT_INLINE) {
		rawbytes -= EROFS_BLKSIZ;
		pos = iloc(sbi, vi->nid) + meta;
		if (!erofs_bounded_inode_span_valid(sbi, vi->nid, meta + size - rawbytes) ||
		    size - rawbytes > EROFS_BLKSIZ - erofs_blkoff(pos))
			return -EOPNOTSUPP;
	}
	pos = blknr_to_addr((u64)vi->raw_blkaddr);
	if (rawbytes && (pos >= end || rawbytes > end - pos))
		return -EOPNOTSUPP;
	return 0;
}
/* The qualified producer keeps root as an ordinary raw directory. */
int erofs_bounded_root_geometry(struct inode *inode)
{
	if (!S_ISDIR(inode->i_mode))
		return -EOPNOTSUPP;
	return erofs_bounded_flat_geometry(inode);
}

#endif

/*
 * if inode is successfully read, return its inode page (or sometimes
 * the inode payload page if it's an extended inode) in order to fill
 * inline data if possible.
 */
static struct page *erofs_read_inode(struct inode *inode,
				     unsigned int *ofs)
{
	struct super_block *sb = inode->i_sb;
	struct erofs_sb_info *sbi = EROFS_SB(sb);
	struct erofs_inode *vi = EROFS_I(inode);
	erofs_off_t inode_loc;

	erofs_blk_t blkaddr, nblks = 0;
	struct page *page;
	struct erofs_inode_compact *dic;
	struct erofs_inode_extended *die, *copied = NULL;
	unsigned int ifmt;
	int err;

#ifdef EROFS_BOUNDED_GEOMETRY
	if (erofs_bounded_geometry_enabled(sb) &&
	    !erofs_bounded_inode_span_valid(sbi, vi->nid,
					 sizeof(struct erofs_inode_compact)))
		return ERR_PTR(-EFSCORRUPTED);
#endif
#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
	if (erofs_sb_has_chunked_file(sbi) &&
	    !erofs_chunk_inode_slot_valid(sbi, vi->nid))
		return ERR_PTR(-EFSCORRUPTED);
#endif
	inode_loc = iloc(sbi, vi->nid);
	blkaddr = erofs_blknr(inode_loc);
	*ofs = erofs_blkoff(inode_loc);

	erofs_dbg("%s, reading inode nid %llu at %u of blkaddr %u",
		  __func__, vi->nid, *ofs, blkaddr);

	page = erofs_get_meta_page(sb, blkaddr);
	if (IS_ERR(page)) {
		erofs_err(sb, "failed to get inode (nid: %llu) page, err %ld",
			  vi->nid, PTR_ERR(page));
		return page;
	}

	dic = page_address(page) + *ofs;
	ifmt = le16_to_cpu(dic->i_format);

	if (ifmt & ~EROFS_I_ALL) {
		erofs_err(inode->i_sb, "unsupported i_format %u of nid %llu",
			  ifmt, vi->nid);
		err = -EOPNOTSUPP;
		goto err_out;
	}

	vi->datalayout = erofs_inode_datalayout(ifmt);
	if (vi->datalayout >= EROFS_INODE_DATALAYOUT_MAX ||
	    (vi->datalayout == EROFS_INODE_CHUNK_BASED &&
	     (!IS_ENABLED(CONFIG_EROFS_FS_CHUNKED_FILE) ||
	      !erofs_sb_has_chunked_file(sbi)))) {
		erofs_err(inode->i_sb, "unsupported datalayout %u of nid %llu",
			  vi->datalayout, vi->nid);
		err = -EOPNOTSUPP;
		goto err_out;
	}

	switch (erofs_inode_version(ifmt)) {
	case EROFS_INODE_LAYOUT_EXTENDED:
		vi->inode_isize = sizeof(struct erofs_inode_extended);
#ifdef EROFS_BOUNDED_GEOMETRY
		if (erofs_bounded_geometry_enabled(sb) &&
		    !erofs_bounded_inode_span_valid(sbi, vi->nid, vi->inode_isize)) {
			err = -EFSCORRUPTED;
			goto err_out;
		}
#endif
		/* check if the inode acrosses page boundary */
		if (*ofs + vi->inode_isize <= PAGE_SIZE) {
			*ofs += vi->inode_isize;
			die = (struct erofs_inode_extended *)dic;
		} else {
			const unsigned int gotten = PAGE_SIZE - *ofs;

#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
			if (erofs_sb_has_chunked_file(sbi) &&
			    blkaddr + 1 >= sbi->blocks) {
				err = -EFSCORRUPTED;
				goto err_chunk;
			}
#endif
			copied = kmalloc(vi->inode_isize, GFP_NOFS);
			if (!copied) {
				err = -ENOMEM;
				goto err_out;
			}
			memcpy(copied, dic, gotten);
			unlock_page(page);
			put_page(page);

			page = erofs_get_meta_page(sb, blkaddr + 1);
			if (IS_ERR(page)) {
				erofs_err(sb, "failed to get inode payload page (nid: %llu), err %ld",
					  vi->nid, PTR_ERR(page));
				kfree(copied);
				return page;
			}
			*ofs = vi->inode_isize - gotten;
			memcpy((u8 *)copied + gotten, page_address(page), *ofs);
			die = copied;
		}
		vi->xattr_isize = erofs_xattr_ibody_size(die->i_xattr_icount);

		inode->i_mode = le16_to_cpu(die->i_mode);
		switch (inode->i_mode & S_IFMT) {
		case S_IFREG:
		case S_IFDIR:
		case S_IFLNK:
			vi->raw_blkaddr = le32_to_cpu(die->i_u.raw_blkaddr);
			break;
		case S_IFCHR:
		case S_IFBLK:
			inode->i_rdev =
				new_decode_dev(le32_to_cpu(die->i_u.rdev));
			break;
		case S_IFIFO:
		case S_IFSOCK:
			inode->i_rdev = 0;
			break;
		default:
			goto bogusimode;
		}
		i_uid_write(inode, le32_to_cpu(die->i_uid));
		i_gid_write(inode, le32_to_cpu(die->i_gid));
		set_nlink(inode, le32_to_cpu(die->i_nlink));

		/* extended inode has its own timestamp */
		inode->i_ctime.tv_sec = le64_to_cpu(die->i_ctime);
		inode->i_ctime.tv_nsec = le32_to_cpu(die->i_ctime_nsec);

		if (le64_to_cpu(die->i_size) > (u64)sb->s_maxbytes)
			goto bogus_size;
		inode->i_size = le64_to_cpu(die->i_size);

		/* total blocks for compressed files */
		if (erofs_inode_is_data_compressed(vi->datalayout))
			nblks = le32_to_cpu(die->i_u.compressed_blocks);

		kfree(copied);
		copied = NULL;
		break;
	case EROFS_INODE_LAYOUT_COMPACT:
		vi->inode_isize = sizeof(struct erofs_inode_compact);
		*ofs += vi->inode_isize;
		vi->xattr_isize = erofs_xattr_ibody_size(dic->i_xattr_icount);

		inode->i_mode = le16_to_cpu(dic->i_mode);
		switch (inode->i_mode & S_IFMT) {
		case S_IFREG:
		case S_IFDIR:
		case S_IFLNK:
			vi->raw_blkaddr = le32_to_cpu(dic->i_u.raw_blkaddr);
			break;
		case S_IFCHR:
		case S_IFBLK:
			inode->i_rdev =
				new_decode_dev(le32_to_cpu(dic->i_u.rdev));
			break;
		case S_IFIFO:
		case S_IFSOCK:
			inode->i_rdev = 0;
			break;
		default:
			goto bogusimode;
		}
		i_uid_write(inode, le16_to_cpu(dic->i_uid));
		i_gid_write(inode, le16_to_cpu(dic->i_gid));
		set_nlink(inode, le16_to_cpu(dic->i_nlink));

		/* use build time for compact inodes */
		inode->i_ctime.tv_sec = sbi->build_time;
		inode->i_ctime.tv_nsec = sbi->build_time_nsec;

		if (le32_to_cpu(dic->i_size) > (u64)sb->s_maxbytes)
			goto bogus_size;
		inode->i_size = le32_to_cpu(dic->i_size);
		if (erofs_inode_is_data_compressed(vi->datalayout))
			nblks = le32_to_cpu(dic->i_u.compressed_blocks);
		break;
	default:
		erofs_err(inode->i_sb,
			  "unsupported on-disk inode version %u of nid %llu",
			  erofs_inode_version(ifmt), vi->nid);
		err = -EOPNOTSUPP;
		goto err_out;
	}

#ifdef EROFS_BOUNDED_GEOMETRY
	if (erofs_bounded_geometry_enabled(sb)) {
		u64 meta = (u64)vi->inode_isize + vi->xattr_isize;

		if (erofs_inode_is_data_compressed(vi->datalayout)) {
			if (!S_ISREG(inode->i_mode)) {
				err = -EOPNOTSUPP;
				goto err_out;
			}
			meta = ALIGN(meta, 8) + sizeof(struct z_erofs_map_header);
		}
		if (!erofs_bounded_inode_span_valid(sbi, vi->nid, meta)) {
			err = -EFSCORRUPTED;
			goto err_out;
		}
		err = 0;
		if (vi->nid == sbi->root_nid)
			err = erofs_bounded_root_geometry(inode);
		else if (!erofs_inode_is_data_compressed(vi->datalayout) &&
			 (S_ISREG(inode->i_mode) || S_ISDIR(inode->i_mode) ||
			  S_ISLNK(inode->i_mode)))
			err = erofs_bounded_flat_geometry(inode);
		if (err)
			goto err_out;
	}
#endif
#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
	if (vi->datalayout == EROFS_INODE_CHUNK_BASED) {
		u32 summary;
		erofs_off_t start;
		unsigned int unit;

		if (!S_ISREG(inode->i_mode)) {
			err = -EOPNOTSUPP;
			goto err_chunk;
		}
		summary = vi->raw_blkaddr;
		if (summary & ~EROFS_CHUNK_FORMAT_ALL) {
			err = -EOPNOTSUPP;
			goto err_chunk;
		}
		vi->chunkformat = summary;
		vi->chunkbits = LOG_BLOCK_SIZE +
			(vi->chunkformat & EROFS_CHUNK_FORMAT_BLKBITS_MASK);
		err = erofs_chunk_table(inode, &start, &unit);
		if (err)
			goto err_chunk;
	}
#endif
	inode->i_mtime.tv_sec = inode->i_ctime.tv_sec;
	inode->i_atime.tv_sec = inode->i_ctime.tv_sec;
	inode->i_mtime.tv_nsec = inode->i_ctime.tv_nsec;
	inode->i_atime.tv_nsec = inode->i_ctime.tv_nsec;

	if (!nblks && !(erofs_extent_dedupe(sbi) &&
			erofs_inode_is_data_compressed(vi->datalayout)))
		/* measure inode.i_blocks as generic filesystems */
		inode->i_blocks = roundup(inode->i_size, EROFS_BLKSIZ) >> 9;
	else
		inode->i_blocks = (u64)nblks << LOG_SECTORS_PER_BLOCK;
	return page;

bogus_size:
	erofs_err(inode->i_sb, "invalid inode size @ nid %llu", vi->nid);
	err = -EFSCORRUPTED;
	goto err_out;

bogusimode:
	erofs_err(inode->i_sb, "bogus i_mode (%o) @ nid %llu",
		  inode->i_mode, vi->nid);
	err = -EFSCORRUPTED;
err_out:
	DBG_BUGON(1);
#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
err_chunk:
#endif
	kfree(copied);
	unlock_page(page);
	put_page(page);
	return ERR_PTR(err);
}

static int erofs_fill_symlink(struct inode *inode, void *data,
			      unsigned int m_pofs)
{
	struct erofs_inode *vi = EROFS_I(inode);
	char *lnk;

	/* if it cannot be handled with fast symlink scheme */
	if (vi->datalayout != EROFS_INODE_FLAT_INLINE ||
	    inode->i_size >= PAGE_SIZE) {
		inode->i_op = &erofs_symlink_iops;
		return 0;
	}

	lnk = kmalloc(inode->i_size + 1, GFP_KERNEL);
	if (!lnk)
		return -ENOMEM;

	m_pofs += vi->xattr_isize;
	/* inline symlink data shouldn't cross page boundary as well */
	if (m_pofs + inode->i_size > PAGE_SIZE) {
		kfree(lnk);
		erofs_err(inode->i_sb,
			  "inline data cross block boundary @ nid %llu",
			  vi->nid);
		DBG_BUGON(1);
		return -EFSCORRUPTED;
	}

	memcpy(lnk, data + m_pofs, inode->i_size);
	lnk[inode->i_size] = '\0';

	vi->inline_symlink = lnk;
	inode->i_op = &erofs_fast_symlink_iops;
	return 0;
}

#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
static const struct inode_operations erofs_chunk_iops = {
	.getattr = erofs_getattr,
	.getxattr = erofs_vfs_getxattr,
	.listxattr = erofs_listxattr,
	.get_acl = erofs_get_acl,
	.fiemap = erofs_chunk_fiemap,
};
#endif

static int erofs_fill_inode(struct inode *inode, int isdir)
{
	struct erofs_inode *vi = EROFS_I(inode);
	struct page *page;
	unsigned int ofs;
	int err = 0;

	trace_erofs_fill_inode(inode, isdir);

	/* read inode base data from disk */
	page = erofs_read_inode(inode, &ofs);
	if (IS_ERR(page))
		return PTR_ERR(page);

	/* setup the new inode */
	switch (inode->i_mode & S_IFMT) {
	case S_IFREG:
		inode->i_op = &erofs_generic_iops;
#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
		if (vi->datalayout == EROFS_INODE_CHUNK_BASED)
			inode->i_op = &erofs_chunk_iops;
#endif
		inode->i_fop = &generic_ro_fops;
#ifdef CONFIG_EROFS_FS_CHUNKED_FILE
		if (vi->datalayout == EROFS_INODE_CHUNK_BASED)
			inode->i_fop = &erofs_chunk_ro_fops;
#endif
		break;
	case S_IFDIR:
		inode->i_op = &erofs_dir_iops;
		inode->i_fop = &erofs_dir_fops;
		break;
	case S_IFLNK:
		err = erofs_fill_symlink(inode, page_address(page), ofs);
		if (err)
			goto out_unlock;
		mapping_set_gfp_mask(inode->i_mapping,
			mapping_gfp_mask(inode->i_mapping) & ~__GFP_HIGHMEM);
		break;
	case S_IFCHR:
	case S_IFBLK:
	case S_IFIFO:
	case S_IFSOCK:
		inode->i_op = &erofs_generic_iops;
		init_special_inode(inode, inode->i_mode, inode->i_rdev);
		goto out_unlock;
	default:
		err = -EFSCORRUPTED;
		goto out_unlock;
	}

	if (erofs_inode_is_data_compressed(vi->datalayout)) {
#ifdef CONFIG_EROFS_FS_EXTENT_DEDUPE
		if (erofs_extent_dedupe(EROFS_I_SB(inode))) {
			unlock_page(page);
			put_page(page);
			return z_erofs_fill_dedupe_inode(inode);
		}
#endif
#ifdef CONFIG_EROFS_FS_WHOLE_FRAGMENTS
		if (erofs_whole_fragments(EROFS_I_SB(inode)) &&
		    !z_erofs_compressed_packed(inode)) {
			/* The aligned header can be in this same locked page. */
			unlock_page(page);
			put_page(page);
#ifdef CONFIG_EROFS_FS_PARTIAL_FRAGMENTS
			if (z_erofs_partial_fragment(inode))
				return z_erofs_fill_partial_inode(inode);
#endif
			return erofs_fragment_fill_inode(inode);
		}
#endif
		err = z_erofs_fill_inode(inode);
		goto out_unlock;
	}
	inode->i_mapping->a_ops = &erofs_raw_access_aops;
#ifdef CONFIG_EROFS_FS_DIO
	if (erofs_dio_supported(inode))
		inode->i_mapping->a_ops = &erofs_direct_access_aops;
#endif

out_unlock:
	unlock_page(page);
	put_page(page);
	return err;
}

/*
 * erofs nid is 64bits, but i_ino is 'unsigned long', therefore
 * we should do more for 32-bit platform to find the right inode.
 */
static int erofs_ilookup_test_actor(struct inode *inode, void *opaque)
{
	const erofs_nid_t nid = *(erofs_nid_t *)opaque;

	return EROFS_I(inode)->nid == nid;
}

static int erofs_iget_set_actor(struct inode *inode, void *opaque)
{
	const erofs_nid_t nid = *(erofs_nid_t *)opaque;

	inode->i_ino = erofs_inode_hash(nid);
	EROFS_I(inode)->nid = nid;
	return 0;
}

static inline struct inode *erofs_iget_locked(struct super_block *sb,
					      erofs_nid_t nid)
{
	const unsigned long hashval = erofs_inode_hash(nid);

	return iget5_locked(sb, hashval, erofs_ilookup_test_actor,
		erofs_iget_set_actor, &nid);
}

struct inode *erofs_iget(struct super_block *sb,
			 erofs_nid_t nid,
			 bool isdir)
{
	struct inode *inode = erofs_iget_locked(sb, nid);

	if (!inode)
		return ERR_PTR(-ENOMEM);

	if (inode->i_state & I_NEW) {
		int err;

		err = erofs_fill_inode(inode, isdir);
		if (!err)
			unlock_new_inode(inode);
		else {
			iget_failed(inode);
			inode = ERR_PTR(err);
		}
	}
	return inode;
}

/*
 * Linux 3.10 has the legacy kstat ABI, with no statx attributes.
 * Preserve all ordinary inode metadata; read-only enforcement is in super.c.
 */
int erofs_getattr(struct vfsmount *mnt, struct dentry *dentry, struct kstat *stat)
{
	struct inode *const inode = dentry->d_inode;

	generic_fillattr(inode, stat);
	return 0;
}

static void *erofs_follow_inline_link(struct dentry *dentry, struct nameidata *nd)
{
	nd_set_link(nd, EROFS_I(dentry->d_inode)->inline_symlink);
	return NULL;
}

const struct inode_operations erofs_generic_iops = {
	.getattr = erofs_getattr,
	.getxattr = erofs_vfs_getxattr,
	.listxattr = erofs_listxattr,
	.get_acl = erofs_get_acl,
};

const struct inode_operations erofs_symlink_iops = {
	.readlink = generic_readlink,
	.follow_link = page_follow_link_light,
	.put_link = page_put_link,
	.getattr = erofs_getattr,
	.getxattr = erofs_vfs_getxattr,
	.listxattr = erofs_listxattr,
	.get_acl = erofs_get_acl,
};

const struct inode_operations erofs_fast_symlink_iops = {
	.readlink = generic_readlink,
	.follow_link = erofs_follow_inline_link,
	.getattr = erofs_getattr,
	.getxattr = erofs_vfs_getxattr,
	.listxattr = erofs_listxattr,
	.get_acl = erofs_get_acl,
};
