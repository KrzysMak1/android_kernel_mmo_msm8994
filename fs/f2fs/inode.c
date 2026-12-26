/*
 * fs/f2fs/inode.c
 *
 * Copyright (c) 2012 Samsung Electronics Co., Ltd.
 *             http://www.samsung.com/
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 */
#include <linux/fs.h>
#include <linux/f2fs_fs.h>
#include <linux/buffer_head.h>
#include <linux/backing-dev.h>
#include <linux/writeback.h>

#include "f2fs.h"
#ifdef CONFIG_FS_VERITY
#include <linux/fsverity.h>
#endif
#include "node.h"
#include "segment.h"

#include <trace/events/f2fs.h>

void f2fs_mark_inode_dirty_sync(struct inode *inode, bool sync)
{
	if (f2fs_inode_dirtied(inode, sync))
		return;

	mark_inode_dirty_sync(inode);
}

void f2fs_set_inode_flags(struct inode *inode)
{
	unsigned int flags = F2FS_I(inode)->i_flags;
	unsigned int new_fl = 0;

	if (flags & FS_SYNC_FL)
		new_fl |= S_SYNC;
	if (flags & FS_APPEND_FL)
		new_fl |= S_APPEND;
	if (flags & FS_IMMUTABLE_FL)
		new_fl |= S_IMMUTABLE;
	if (flags & FS_NOATIME_FL)
		new_fl |= S_NOATIME;
	if (flags & FS_DIRSYNC_FL)
		new_fl |= S_DIRSYNC;
	#ifdef CONFIG_FS_VERITY
	if (F2FS_HAS_FEATURE(inode->i_sb, F2FS_FEATURE_VERITY) &&
			file_is_verity(inode))
		new_fl |= S_VERITY;
	set_mask_bits(&inode->i_flags,
		S_SYNC|S_APPEND|S_IMMUTABLE|S_NOATIME|S_DIRSYNC|S_VERITY, new_fl);
#else
	set_mask_bits(&inode->i_flags,
		S_SYNC|S_APPEND|S_IMMUTABLE|S_NOATIME|S_DIRSYNC, new_fl);
#endif
}

static void __get_inode_rdev(struct inode *inode, struct f2fs_inode *ri)
{
	int extra_size = get_extra_isize(inode);

	if (S_ISCHR(inode->i_mode) || S_ISBLK(inode->i_mode) ||
			S_ISFIFO(inode->i_mode) || S_ISSOCK(inode->i_mode)) {
		if (ri->i_addr[extra_size])
			inode->i_rdev = old_decode_dev(
				le32_to_cpu(ri->i_addr[extra_size]));
		else
			inode->i_rdev = new_decode_dev(
				le32_to_cpu(ri->i_addr[extra_size + 1]));
	}
}

static bool __written_first_block(struct inode *inode, struct f2fs_inode *ri)
{
	block_t addr = le32_to_cpu(ri->i_addr[get_extra_isize(inode)]);

	if (addr != NEW_ADDR && addr != NULL_ADDR)
		return true;
	return false;
}

static void __set_inode_rdev(struct inode *inode, struct f2fs_inode *ri)
{
	int extra_size = get_extra_isize(inode);

	if (S_ISCHR(inode->i_mode) || S_ISBLK(inode->i_mode)) {
		if (old_valid_dev(inode->i_rdev)) {
			ri->i_addr[extra_size] =
				cpu_to_le32(old_encode_dev(inode->i_rdev));
			ri->i_addr[extra_size + 1] = 0;
		} else {
			ri->i_addr[extra_size] = 0;
			ri->i_addr[extra_size + 1] =
				cpu_to_le32(new_encode_dev(inode->i_rdev));
			ri->i_addr[extra_size + 2] = 0;
		}
	}
}

static void __recover_inline_status(struct inode *inode, struct page *ipage,
					 bool mutate)
{
	void *inline_data = inline_data_addr(inode, ipage);
	__le32 *start = inline_data;
	__le32 *end = start + MAX_INLINE_DATA(inode) / sizeof(__le32);

	while (start < end) {
		if (*start++) {
			/* In-memory data-present interpretation is still required
			 * for reads, but never dirty the raw inline flag on RO. */
			if (!mutate) {
				set_bit(FI_DATA_EXIST, &F2FS_I(inode)->flags);
				return;
			}
			f2fs_wait_on_page_writeback(ipage, NODE, true);

			set_inode_flag(inode, FI_DATA_EXIST);
			set_raw_inline(inode, F2FS_INODE(ipage));
			set_page_dirty(ipage);
			return;
		}
	}
	return;
}

#ifdef CONFIG_QUOTA
/* A raw quota array is typed by its exact expected owner mask. */
static int f2fs_validate_quota_ino_array(const struct f2fs_super_block *raw,
					nid_t max_nid, nid_t *nids,
					unsigned int mask)
{
	nid_t root = le32_to_cpu(raw->root_ino);
	nid_t node = le32_to_cpu(raw->node_ino);
	nid_t meta = le32_to_cpu(raw->meta_ino);
	int i, j;

	/* In legacy filesystems these bytes are reserved, not quota IDs. */
	if (!(le32_to_cpu(raw->feature) & F2FS_FEATURE_QUOTA_INO) ||
	    (mask != F2FS_HIDDEN_QUOTA_MASK && mask != F2FS_HIDDEN_PROJECT_QUOTA_MASK) ||
	    (mask & ~((1U << MAXQUOTAS) - 1)) ||
	    !!(le32_to_cpu(raw->feature) & F2FS_FEATURE_PRJQUOTA) !=
	    !!(mask & (1U << PRJQUOTA)))
		return -EOPNOTSUPP;
	for (i = 0; i < F2FS_MAX_QUOTAS; i++) {
		nid_t nid = le32_to_cpu(raw->qf_ino[i]);

		if (!(mask & (1U << i))) {
			if (nid)
				return -EOPNOTSUPP;
			continue;
		}
		if (nid <= root || nid == node || nid == meta || nid >= max_nid)
			return -EINVAL;
		for (j = 0; j < i; j++)
			if (nids[j] == nid)
				return -EINVAL;
		nids[i] = nid;
	}
	return 0;
}

static bool f2fs_valid_hidden_quota_node(struct f2fs_sb_info *sbi,
					 nid_t nid, const struct f2fs_node *node)
{
	const struct f2fs_inode *ri = &node->i;
	int expected = f2fs_extra_attr_profile_size(sbi,
				le32_to_cpu(sbi->raw_super->feature));
	int extra = f2fs_raw_extra_isize(sbi, ri, expected);

	if (extra < 0 ||
	    (extra == F2FS_EXTRA_ATTR_PROJECT_8B_SIZE &&
	     (le32_to_cpu(ri->i_projid) != F2FS_DEF_PROJID ||
	      (le32_to_cpu(ri->i_flags) & F2FS_PROJINHERIT_FL) ||
	      (ri->i_advise & FADVISE_VERITY_BIT))))
		return false;

	return RAW_IS_INODE(node) && le32_to_cpu(node->footer.nid) == nid &&
		!(le32_to_cpu(node->footer.flag) >> OFFSET_BIT_SHIFT) &&
		S_ISREG(le16_to_cpu(ri->i_mode)) && le32_to_cpu(ri->i_links) == 1 &&
		(le32_to_cpu(ri->i_flags) & FS_IMMUTABLE_FL) &&
		!(ri->i_advise & FADVISE_ENCRYPT_BIT) &&
		(!(le32_to_cpu(sbi->raw_super->feature) & F2FS_FEATURE_VERITY) ||
		 !(ri->i_advise & FADVISE_VERITY_BIT)) &&
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
		(!is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) ||
		 !(ri->i_advise & FADVISE_VERITY_BIT)) &&
#endif
		ri->i_inline == (extra ? F2FS_EXTRA_ATTR : 0) &&
		le64_to_cpu(ri->i_size) && le64_to_cpu(ri->i_blocks) > 1;
}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
/* Use the identical raw system-file admission predicate for fresh media
 * identity readback; existing initial load remains the policy owner. */
bool f2fs_valid_quiet_hidden_quota_node(struct f2fs_sb_info *sbi,
					nid_t nid, const struct f2fs_node *node)
{
	return f2fs_valid_hidden_quota_node(sbi, nid, node);
}
#endif

/*
 * Future mount caller must have accepted the full filesystem feature set,
 * hold s_umount for write, and call after node/meta manager construction but
 * before root/orphan recovery and before any quota activation. IDs remain
 * immutable for this mount, including later suspend/resume and inode eviction.
 * This function does not enable any filesystem feature or quota accounting.
 */
static int f2fs_validate_hidden_quota_identity(struct f2fs_sb_info *sbi,
		unsigned int mask, struct f2fs_hidden_quota_identity *identity)
{
	struct f2fs_hidden_quota_identity candidate = { .mask = mask };
	int i, err;

	if (!identity || !sbi->raw_super || !sbi->ckpt || !NM_I(sbi) || !SM_I(sbi) ||
	    IS_ERR_OR_NULL(sbi->node_inode) || IS_ERR_OR_NULL(sbi->meta_inode) ||
	    sbi->sb->s_root || !is_sbi_flag_set(sbi, SBI_POR_DOING))
		return -EINVAL;
	if (sbi->hidden_quota_identity_mask)
		return -EBUSY;
	for (i = 0; i < MAXQUOTAS; i++)
		if (sbi->hidden_quota_nid[i])
			return -EBUSY;
	if (mask == F2FS_HIDDEN_PROJECT_QUOTA_MASK &&
	    f2fs_extra_attr_profile_size(sbi,
			le32_to_cpu(sbi->raw_super->feature)) !=
		F2FS_EXTRA_ATTR_PROJECT_8B_SIZE)
		return -EOPNOTSUPP;

	err = f2fs_validate_quota_ino_array(sbi->raw_super, NM_I(sbi)->max_nid,
					    candidate.nids, mask);
	if (err)
		return err;
	for (i = 0; i < MAXQUOTAS; i++) {
		struct node_info ni;
		struct page *page;
		bool valid;

		if (!(mask & (1U << i)))
			continue;
		/* Validate the actual allocated NAT owner before reading the node. */
		get_node_info(sbi, candidate.nids[i], &ni);
		if (ni.ino != candidate.nids[i] ||
		    !is_valid_blkaddr(sbi, ni.blk_addr, META_POR))
			return -EINVAL;
		page = get_node_page(sbi, candidate.nids[i]);
		if (IS_ERR(page))
			return PTR_ERR(page);
		valid = f2fs_valid_hidden_quota_node(sbi, candidate.nids[i], F2FS_NODE(page));
		f2fs_put_page(page, 1);
		if (!valid)
			return -EINVAL;
	}

	/* The caller receives a complete candidate, never a partial owner. */
	*identity = candidate;
	return 0;
}

int f2fs_prepare_hidden_quota_identity(struct f2fs_sb_info *sbi)
{
	struct f2fs_hidden_quota_identity identity;
	int err;

	err = f2fs_validate_hidden_quota_identity(sbi, F2FS_HIDDEN_QUOTA_MASK,
						 &identity);
	if (err)
		return err;
	/* Only the existing U/G owner may install its immutable identity. */
	memcpy(sbi->hidden_quota_nid, identity.nids, sizeof(identity.nids));
	sbi->hidden_quota_identity_mask = identity.mask;
	f2fs_restore_hidden_quota_repair(sbi);
	return 0;
}

/* This only validates the project candidate; no project identity installer. */
int f2fs_validate_hidden_project_quota_identity(struct f2fs_sb_info *sbi,
					struct f2fs_hidden_quota_identity *identity)
{
	return f2fs_validate_hidden_quota_identity(sbi, F2FS_HIDDEN_PROJECT_QUOTA_MASK,
						    identity);
}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_PROJECT_CLEAN
/* Only the separately selected, unpublished exact Android project owner
 * may install the complete validated identity before generic quota load. */
int f2fs_prepare_hidden_project_quota_identity(struct f2fs_sb_info *sbi)
{
	struct super_block *sb = sbi->sb;
	struct f2fs_hidden_quota_identity identity;
	int err;

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	if (!sbi->raw_super || sb->s_root || (sb->s_flags & (MS_BORN | MS_ACTIVE)) ||
	    !is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) ||
	    !is_sbi_flag_set(sbi, SBI_EXTRA_ATTR_PROJECT_8B_SELECTED) ||
	    !is_sbi_flag_set(sbi, SBI_POR_DOING) ||
	    le32_to_cpu(sbi->raw_super->feature) != F2FS_ANDROID12L_PROJECT_FEATURES ||
	    f2fs_extra_attr_profile_size(sbi,
		le32_to_cpu(sbi->raw_super->feature)) !=
		F2FS_EXTRA_ATTR_PROJECT_8B_SIZE)
		return -EINVAL;

	err = f2fs_validate_hidden_project_quota_identity(sbi, &identity);
	if (err)
		return err;
	/* All three NAT-linked raw candidates succeeded; publish once. */
	memcpy(sbi->hidden_quota_nid, identity.nids, sizeof(identity.nids));
	sbi->hidden_quota_identity_mask = identity.mask;
	f2fs_restore_hidden_quota_repair(sbi);
	return 0;
}
#endif

bool f2fs_is_hidden_quota_inode(struct f2fs_sb_info *sbi, unsigned long ino)
{
	int i;

	if (!ino)
		return false;
	for (i = 0; i < MAXQUOTAS; i++)
		if (f2fs_hidden_quota_identity_type(sbi, i) &&
		    sbi->hidden_quota_nid[i] == ino)
			return true;
	return false;
}

/* The caller receives the ordinary iget reference; quota load is separate. */
struct inode *f2fs_get_hidden_quota_inode(struct f2fs_sb_info *sbi, int type)
{
	if (!f2fs_hidden_quota_identity_type(sbi, type))
		return ERR_PTR(-EINVAL);
	return f2fs_iget(sbi->sb, sbi->hidden_quota_nid[type]);
}
#endif

static int do_read_inode(struct inode *inode)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);
	struct f2fs_inode_info *fi = F2FS_I(inode);
	struct page *node_page;
	struct f2fs_inode *ri;
	kprojid_t projid;
	int extra;

	/* Check if ino is within scope */
	if (check_nid_range(sbi, inode->i_ino)) {
		f2fs_msg(inode->i_sb, KERN_ERR, "bad inode number: %lu",
			 (unsigned long) inode->i_ino);
		WARN_ON(1);
		return -EINVAL;
	}

	node_page = get_node_page(sbi, inode->i_ino);
	if (IS_ERR(node_page))
		return PTR_ERR(node_page);

	ri = F2FS_INODE(node_page);
	extra = f2fs_raw_extra_isize(sbi, ri, f2fs_extra_attr_profile_size(sbi,
					le32_to_cpu(sbi->raw_super->feature)));
	if (extra < 0 || f2fs_project_id_from_raw(ri, extra, &projid)) {
		f2fs_put_page(node_page, 1);
		return extra < 0 ? extra : -EINVAL;
	}
#ifdef CONFIG_QUOTA
	if (f2fs_is_hidden_quota_inode(sbi, inode->i_ino) &&
	    !f2fs_valid_hidden_quota_node(sbi, inode->i_ino, F2FS_NODE(node_page))) {
		f2fs_put_page(node_page, 1);
		return -EINVAL;
	}
#endif
	/* Immutable geometry before any extent or inline/rdev interpretation. */
	fi->i_extra_isize = extra;
	fi->i_projid = projid;

	inode->i_mode = le16_to_cpu(ri->i_mode);
	i_uid_write(inode, le32_to_cpu(ri->i_uid));
	i_gid_write(inode, le32_to_cpu(ri->i_gid));
	set_nlink(inode, le32_to_cpu(ri->i_links));
	inode->i_size = le64_to_cpu(ri->i_size);
	inode->i_blocks = SECTOR_FROM_BLOCK(le64_to_cpu(ri->i_blocks) - 1);

	inode->i_atime.tv_sec = le64_to_cpu(ri->i_atime);
	inode->i_ctime.tv_sec = le64_to_cpu(ri->i_ctime);
	inode->i_mtime.tv_sec = le64_to_cpu(ri->i_mtime);
	inode->i_atime.tv_nsec = le32_to_cpu(ri->i_atime_nsec);
	inode->i_ctime.tv_nsec = le32_to_cpu(ri->i_ctime_nsec);
	inode->i_mtime.tv_nsec = le32_to_cpu(ri->i_mtime_nsec);
	inode->i_generation = le32_to_cpu(ri->i_generation);

	fi->i_current_depth = le32_to_cpu(ri->i_current_depth);
	fi->i_xattr_nid = le32_to_cpu(ri->i_xattr_nid);
	fi->i_flags = le32_to_cpu(ri->i_flags);
	if (extra == F2FS_EXTRA_ATTR_PROJECT_8B_SIZE && !S_ISDIR(inode->i_mode))
		fi->i_flags &= ~F2FS_PROJINHERIT_FL;
	fi->flags = 0;
	fi->i_advise = ri->i_advise;
	fi->i_pino = le32_to_cpu(ri->i_pino);
	fi->i_dir_level = ri->i_dir_level;

	{
		bool mutate = f2fs_hidden_lookup_write_begin(sbi);

		if (!mutate) {
			struct f2fs_extent extent;

			/* Interpret a local copy without a raw node mutation. */
			memcpy(&extent, &ri->i_ext, sizeof(extent));
			f2fs_init_extent_tree(inode, &extent);
		} else if (f2fs_init_extent_tree(inode, &ri->i_ext)) {
			set_page_dirty(node_page);
		}

		get_inline_info(inode, ri);
		if (f2fs_has_inline_data(inode) && !f2fs_exist_data(inode))
			__recover_inline_status(inode, node_page, mutate);
		if (mutate)
			f2fs_hidden_lookup_write_end(sbi);
	}

	/* get rdev by using inline_info */
	__get_inode_rdev(inode, ri);

	if (__written_first_block(inode, ri))
		set_inode_flag(inode, FI_FIRST_BLOCK_WRITTEN);

	if (!need_inode_block_update(sbi, inode->i_ino))
		fi->last_disk_size = inode->i_size;

	f2fs_put_page(node_page, 1);

	stat_inc_inline_xattr(inode);
	stat_inc_inline_inode(inode);
	stat_inc_inline_dir(inode);

	return 0;
}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
/* Real VFS inode contract for the explicitly selected system-file owner.
 * The raw node was already validated before its fields were imported. */
static bool f2fs_clean_hidden_iget_valid(struct inode *inode)
{
	return S_ISREG(inode->i_mode) && inode->i_nlink == 1 &&
		IS_IMMUTABLE(inode) && IS_NOQUOTA(inode) &&
		!is_bad_inode(inode) && !file_is_encrypt(inode) &&
		!file_is_verity(inode) &&
		!(mapping_gfp_mask(inode->i_mapping) & __GFP_FS);
}
#endif

struct inode *f2fs_iget(struct super_block *sb, unsigned long ino)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	struct inode *inode;
	int ret = 0;

	inode = iget_locked(sb, ino);
	if (!inode)
		return ERR_PTR(-ENOMEM);
#ifdef CONFIG_QUOTA
	/* Validated system inode identity exists before any quota references. */
	if (f2fs_is_hidden_quota_inode(sbi, ino)) {
		if (inode->i_state & I_NEW) {
			inode->i_flags |= S_NOQUOTA;
			mapping_set_gfp_mask(inode->i_mapping,
				mapping_gfp_mask(inode->i_mapping) & ~__GFP_FS);
		} else if (!IS_NOQUOTA(inode) ||
			   (mapping_gfp_mask(inode->i_mapping) & __GFP_FS)
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
			   || (is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) &&
			       !f2fs_clean_hidden_iget_valid(inode))
#endif
			   ) {
			iput(inode);
			return ERR_PTR(-EINVAL);
		}
	}
#endif

	if (!(inode->i_state & I_NEW)) {
		trace_f2fs_iget(inode);
		return inode;
	}
	if (ino == F2FS_NODE_INO(sbi) || ino == F2FS_META_INO(sbi))
		goto make_now;

	ret = do_read_inode(inode);
	if (ret)
		goto bad_inode;
make_now:
	if (ino == F2FS_NODE_INO(sbi)) {
		inode->i_mapping->a_ops = &f2fs_node_aops;
		mapping_set_gfp_mask(inode->i_mapping, GFP_F2FS_ZERO);
	} else if (ino == F2FS_META_INO(sbi)) {
		inode->i_mapping->a_ops = &f2fs_meta_aops;
		mapping_set_gfp_mask(inode->i_mapping, GFP_F2FS_ZERO);
	} else if (S_ISREG(inode->i_mode)) {
		inode->i_op = &f2fs_file_inode_operations;
		inode->i_fop = &f2fs_file_operations;
		inode->i_mapping->a_ops = &f2fs_dblock_aops;
	} else if (S_ISDIR(inode->i_mode)) {
		inode->i_op = &f2fs_dir_inode_operations;
		inode->i_fop = &f2fs_dir_operations;
		inode->i_mapping->a_ops = &f2fs_dblock_aops;
		mapping_set_gfp_mask(inode->i_mapping, GFP_F2FS_HIGH_ZERO);
	} else if (S_ISLNK(inode->i_mode)) {
		if (f2fs_encrypted_inode(inode))
			inode->i_op = &f2fs_encrypted_symlink_inode_operations;
		else
			inode->i_op = &f2fs_symlink_inode_operations;
		inode_nohighmem(inode);
		inode->i_mapping->a_ops = &f2fs_dblock_aops;
	} else if (S_ISCHR(inode->i_mode) || S_ISBLK(inode->i_mode) ||
			S_ISFIFO(inode->i_mode) || S_ISSOCK(inode->i_mode)) {
		inode->i_op = &f2fs_special_inode_operations;
		init_special_inode(inode, inode->i_mode, inode->i_rdev);
	} else {
		ret = -EIO;
		goto bad_inode;
	}
	f2fs_set_inode_flags(inode);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) &&
	    f2fs_is_hidden_quota_inode(sbi, ino) &&
	    !f2fs_clean_hidden_iget_valid(inode)) {
		ret = -EINVAL;
		goto bad_inode;
	}
#endif
	unlock_new_inode(inode);
	trace_f2fs_iget(inode);
	return inode;

bad_inode:
	iget_failed(inode);
	trace_f2fs_iget_exit(inode, ret);
	return ERR_PTR(ret);
}

struct inode *f2fs_iget_retry(struct super_block *sb, unsigned long ino)
{
	struct inode *inode;
retry:
	inode = f2fs_iget(sb, ino);
	if (IS_ERR(inode)) {
		if (PTR_ERR(inode) == -ENOMEM) {
			congestion_wait(BLK_RW_ASYNC, HZ/50);
			goto retry;
		}
	}
	return inode;
}

int update_inode(struct inode *inode, struct page *node_page)
{
	struct f2fs_inode *ri;
	struct extent_tree *et = F2FS_I(inode)->extent_tree;
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);

	/* Some internal callers bypass write_inode: do not clear actual
	 * dirty bookkeeping or mutate the raw node after RO admission. */
	if (unlikely(f2fs_hidden_selected_no_write(sbi)))
		return f2fs_hidden_terminal_no_write(sbi) ? -EIO : -EROFS;

	if (F2FS_I(inode)->i_extra_isize == F2FS_EXTRA_ATTR_PROJECT_8B_SIZE &&
	    !f2fs_valid_project_id(F2FS_I(inode)->i_projid))
		return -EINVAL;
	f2fs_inode_synced(inode);

	f2fs_wait_on_page_writeback(node_page, NODE, true);

	ri = F2FS_INODE(node_page);

	ri->i_mode = cpu_to_le16(inode->i_mode);
	ri->i_advise = F2FS_I(inode)->i_advise;
	ri->i_uid = cpu_to_le32(i_uid_read(inode));
	ri->i_gid = cpu_to_le32(i_gid_read(inode));
	ri->i_links = cpu_to_le32(inode->i_nlink);
	ri->i_size = cpu_to_le64(i_size_read(inode));
	ri->i_blocks = cpu_to_le64(SECTOR_TO_BLOCK(inode->i_blocks) + 1);

	if (et) {
		read_lock(&et->lock);
		set_raw_extent(&et->largest, &ri->i_ext);
		read_unlock(&et->lock);
	} else {
		memset(&ri->i_ext, 0, sizeof(ri->i_ext));
	}
	set_raw_inline(inode, ri);
	f2fs_project_id_to_raw(inode, ri);

	ri->i_atime = cpu_to_le64(inode->i_atime.tv_sec);
	ri->i_ctime = cpu_to_le64(inode->i_ctime.tv_sec);
	ri->i_mtime = cpu_to_le64(inode->i_mtime.tv_sec);
	ri->i_atime_nsec = cpu_to_le32(inode->i_atime.tv_nsec);
	ri->i_ctime_nsec = cpu_to_le32(inode->i_ctime.tv_nsec);
	ri->i_mtime_nsec = cpu_to_le32(inode->i_mtime.tv_nsec);
	ri->i_current_depth = cpu_to_le32(F2FS_I(inode)->i_current_depth);
	ri->i_xattr_nid = cpu_to_le32(F2FS_I(inode)->i_xattr_nid);
	ri->i_flags = cpu_to_le32(F2FS_I(inode)->i_flags);
	ri->i_pino = cpu_to_le32(F2FS_I(inode)->i_pino);
	ri->i_generation = cpu_to_le32(inode->i_generation);
	ri->i_dir_level = F2FS_I(inode)->i_dir_level;

	__set_inode_rdev(inode, ri);
	set_cold_node(inode, node_page);

	/* deleted inode */
	if (inode->i_nlink == 0)
		clear_inline_node(node_page);

	return set_page_dirty(node_page);
}

int update_inode_page(struct inode *inode)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);
	struct page *node_page;
	int ret = 0;
retry:
	if (unlikely(f2fs_hidden_selected_no_write(sbi)))
		return f2fs_hidden_terminal_no_write(sbi) ? -EIO : -EROFS;
	node_page = get_node_page(sbi, inode->i_ino);
	if (IS_ERR(node_page)) {
		int err = PTR_ERR(node_page);
		if (err == -ENOMEM) {
			cond_resched();
			goto retry;
		} else if (err != -ENOENT) {
			f2fs_stop_checkpoint(sbi, false);
		}
		return 0;
	}
	ret = update_inode(inode, node_page);
	f2fs_put_page(node_page, 1);
	return ret;
}

int f2fs_write_inode(struct inode *inode, struct writeback_control *wbc)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);

	if (inode->i_ino == F2FS_NODE_INO(sbi) ||
			inode->i_ino == F2FS_META_INO(sbi))
		return 0;

	if (!is_inode_flag_set(inode, FI_DIRTY_INODE))
		return 0;
	if (unlikely(f2fs_hidden_selected_no_write(sbi)))
		return f2fs_hidden_terminal_no_write(sbi) ? -EIO : -EROFS;

	/*
	 * We need to balance fs here to prevent from producing dirty node pages
	 * during the urgent cleaning time when runing out of free sections.
	 */
	update_inode_page(inode);
	if (wbc && wbc->nr_to_write
#ifdef CONFIG_QUOTA
			&& !f2fs_is_hidden_quota_file(inode)
#endif
			)
		f2fs_balance_fs(sbi, true);
	return 0;
}

#ifdef CONFIG_QUOTA
/*
 * Ordinary setattr acquires prepared quota references outside the operation
 * lock. Keep the inode owner and already transferred quota references
 * coherent before later fallible metadata changes.
 */
int f2fs_transfer_hidden_quota(struct inode *inode, struct iattr *attr)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);
	struct dquot *prepared[MAXQUOTAS] = {};
	unsigned int mask = 0;
	int err, type;

	err = dquot_prepare_owner_transfer(inode, attr, prepared, &mask);
	if (err)
		goto out_repair;
	f2fs_lock_op(sbi);
	err = dquot_transfer_owner_prepared(inode, attr, prepared, mask);
	if (!err) {
		if (attr->ia_valid & ATTR_UID)
			inode->i_uid = attr->ia_uid;
		if (attr->ia_valid & ATTR_GID)
			inode->i_gid = attr->ia_gid;
		f2fs_mark_inode_dirty_sync(inode, true);
	}
	f2fs_unlock_op(sbi);
	for (type = 0; type < MAXQUOTAS; type++)
		if (prepared[type])
			dqput(prepared[type]);
out_repair:
	if (err && err != -EDQUOT)
		f2fs_hidden_quota_mark_repair(sbi);
	return err;
}

int f2fs_transfer_hidden_quota_por(struct inode *inode, struct iattr *attr)
{
	int err = dquot_transfer_checked(inode, attr);

	if (err) {
		/* A limit refusal does not change counters or imply repair. */
		if (err != -EDQUOT)
			f2fs_hidden_quota_mark_repair(F2FS_I_SB(inode));
		return err;
	}
	if (attr->ia_valid & ATTR_UID)
		inode->i_uid = attr->ia_uid;
	if (attr->ia_valid & ATTR_GID)
		inode->i_gid = attr->ia_gid;
	f2fs_mark_inode_dirty_sync(inode, true);
	return 0;
}
#endif

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
/* An inode being destroyed cannot retain a gdirty_list entry.
 * Like the donor CP-error eviction cleanup, release only actual in-memory
 * dirty-inode bookkeeping; this is not successful inode writeback. */
static void f2fs_consume_dying_hidden_inode_metadata(struct inode *inode)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);

	if (!is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) ||
	    !is_inode_flag_set(inode, FI_DIRTY_INODE))
		return;
	/* Eviction really owns the dying inode, including while an original
	 * RW mount is now read-only but has not reached final unmount. */
	if (!f2fs_cp_error(sbi) && !f2fs_hidden_selected_no_write(sbi))
		return;

	set_sbi_flag(sbi, SBI_NEED_FSCK);
	f2fs_hidden_quota_mark_repair(sbi);
	f2fs_inode_synced(inode);
}
#endif

/*
 * Called at the last iput() if i_nlink is zero
 */
void f2fs_evict_inode(struct inode *inode)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);
	nid_t xnid = F2FS_I(inode)->i_xattr_nid;
	int err = 0;

	/* some remained atomic pages should discarded */
	if (f2fs_is_atomic_file(inode))
		drop_inmem_pages(inode);

	trace_f2fs_evict_inode(inode);
	truncate_inode_pages(&inode->i_data, 0);

	if (inode->i_ino == F2FS_NODE_INO(sbi) ||
			inode->i_ino == F2FS_META_INO(sbi))
		goto out_clear;

	f2fs_bug_on(sbi, get_dirty_pages(inode));
	remove_dirty_inode(inode);

	f2fs_destroy_extent_tree(inode);

	if (inode->i_nlink || is_bad_inode(inode))
		goto no_delete;

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (f2fs_hidden_selected_no_write(sbi)) {
		/* The real VFS cache is being evicted, not its stored inode.
		 * Keep the existing orphan, node and quota charge; release
		 * only the dying inode's in-memory references below. */
		if (f2fs_hidden_mount_rw_owner(sbi)) {
			set_sbi_flag(sbi, SBI_NEED_FSCK);
			f2fs_hidden_quota_mark_repair(sbi);
		}
		goto no_delete;
	}
#endif

	/* Eviction cannot return an error. Checked initialization marks the
	 * hidden quota metadata for repair; complete the existing cleanup.
	 */
	(void)f2fs_initialize_dquot(inode);

	remove_ino_entry(sbi, inode->i_ino, APPEND_INO);
	remove_ino_entry(sbi, inode->i_ino, UPDATE_INO);

	sb_start_intwrite(inode->i_sb);
	set_inode_flag(inode, FI_NO_ALLOC);
	i_size_write(inode, 0);
retry:
	if (F2FS_HAS_BLOCKS(inode))
		err = f2fs_truncate(inode);

#ifdef CONFIG_F2FS_FAULT_INJECTION
	if (time_to_inject(sbi, FAULT_EVICT_INODE)) {
		f2fs_show_injection_info(FAULT_EVICT_INODE);
		err = -EIO;
	}
#endif
	if (!err) {
		f2fs_lock_op(sbi);
		err = remove_inode_page(inode);
		f2fs_unlock_op(sbi);
		if (err == -ENOENT)
			err = 0;
	}

	/* give more chances, if ENOMEM case */
	if (err == -ENOMEM) {
		err = 0;
		goto retry;
	}

	if (err)
		update_inode_page(inode);
	/* A hidden quota inode charge is released with the inode node, not
	 * merely because this VFS inode is being evicted.
	 */
	if (!f2fs_use_hidden_quota_accounting(inode))
		dquot_free_inode(inode);
#ifdef CONFIG_QUOTA
	else if (err)
		f2fs_hidden_quota_mark_repair(sbi);
#endif
	sb_end_intwrite(inode->i_sb);
no_delete:
	dquot_drop(inode);

	stat_dec_inline_xattr(inode);
	stat_dec_inline_dir(inode);
	stat_dec_inline_inode(inode);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	f2fs_consume_dying_hidden_inode_metadata(inode);
#endif

	/* ino == 0, if f2fs_new_inode() was failed t*/
	if (inode->i_ino)
		invalidate_mapping_pages(NODE_MAPPING(sbi), inode->i_ino,
							inode->i_ino);
	if (xnid)
		invalidate_mapping_pages(NODE_MAPPING(sbi), xnid, xnid);
	if (inode->i_nlink) {
		if (is_inode_flag_set(inode, FI_APPEND_WRITE))
			add_ino_entry(sbi, inode->i_ino, APPEND_INO);
		if (is_inode_flag_set(inode, FI_UPDATE_WRITE))
			add_ino_entry(sbi, inode->i_ino, UPDATE_INO);
	}
	if (is_inode_flag_set(inode, FI_FREE_NID)) {
		alloc_nid_failed(sbi, inode->i_ino);
		clear_inode_flag(inode, FI_FREE_NID);
	} else {
		f2fs_bug_on(sbi, err &&
			!exist_written_data(sbi, inode->i_ino, ORPHAN_INO));
	}
out_clear:
#ifdef CONFIG_FS_VERITY
	fsverity_cleanup_inode(inode);
#endif
	fscrypt_put_encryption_info(inode, NULL);
	clear_inode(inode);
}

/* caller should call f2fs_lock_op() */
void handle_failed_inode(struct inode *inode)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);
	struct node_info ni;

	/*
	 * clear nlink of inode in order to release resource of inode
	 * immediately.
	 */
	clear_nlink(inode);

	/*
	 * we must call this to avoid inode being remained as dirty, resulting
	 * in a panic when flushing dirty inodes in gdirty_list.
	 */
	update_inode_page(inode);
	f2fs_inode_synced(inode);

	/* don't make bad inode, since it becomes a regular file. */
	unlock_new_inode(inode);

	/*
	 * Note: we should add inode to orphan list before f2fs_unlock_op()
	 * so we can prevent losing this orphan when encoutering checkpoint
	 * and following suddenly power-off.
	 */
	get_node_info(sbi, inode->i_ino, &ni);

	if (ni.blk_addr != NULL_ADDR) {
		int err = acquire_orphan_inode(sbi);
		if (err) {
			set_sbi_flag(sbi, SBI_NEED_FSCK);
			f2fs_msg(sbi->sb, KERN_WARNING,
				"Too many orphan inodes, run fsck to fix.");
		} else {
			add_orphan_inode(inode);
		}
		alloc_nid_done(sbi, inode->i_ino);
	} else {
		set_inode_flag(inode, FI_FREE_NID);
	}

	f2fs_unlock_op(sbi);

	/* iput will drop the inode object */
	iput(inode);
}

#ifdef CONFIG_UNICODE
/*
 * Read the canonical directory flag from stable caller-owned raw metadata.
 * This only classifies storage, not a validated inode, active encoding,
 * or permission to look up names using casefold.
 */
bool f2fs_raw_casefold_dir(const struct f2fs_super_block *raw,
			   const struct f2fs_inode *ri)
{
	return (le32_to_cpu(raw->feature) & F2FS_FEATURE_CASEFOLD) &&
		S_ISDIR(le16_to_cpu(ri->i_mode)) &&
		(le32_to_cpu(ri->i_flags) & F2FS_CASEFOLD_FL);
}

/*
 * The casefold bit alone is inherited by directories, not regular or
 * special files.  Caller must establish the parent directory and feature
 * ownership.  Do not replace the existing inheritance or permission mask.
 */
u32 f2fs_casefold_inherited_flag(umode_t child_mode, u32 parent_flags)
{
	return S_ISDIR(child_mode) ? parent_flags & F2FS_CASEFOLD_FL : 0;
}
#endif
