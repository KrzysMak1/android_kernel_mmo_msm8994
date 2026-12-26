/*
 * fs/f2fs/recovery.c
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
#include "f2fs.h"
#include "node.h"
#include "segment.h"

/*
 * Roll forward recovery scenarios.
 *
 * [Term] F: fsync_mark, D: dentry_mark
 *
 * 1. inode(x) | CP | inode(x) | dnode(F)
 * -> Update the latest inode(x).
 *
 * 2. inode(x) | CP | inode(F) | dnode(F)
 * -> No problem.
 *
 * 3. inode(x) | CP | dnode(F) | inode(x)
 * -> Recover to the latest dnode(F), and drop the last inode(x)
 *
 * 4. inode(x) | CP | dnode(F) | inode(F)
 * -> No problem.
 *
 * 5. CP | inode(x) | dnode(F)
 * -> The inode(DF) was missing. Should drop this dnode(F).
 *
 * 6. CP | inode(DF) | dnode(F)
 * -> No problem.
 *
 * 7. CP | dnode(F) | inode(DF)
 * -> If f2fs_iget fails, then goto next to find inode(DF).
 *
 * 8. CP | dnode(F) | inode(x)
 * -> If f2fs_iget fails, then goto next to find inode(DF).
 *    But it will fail due to no inode(DF).
 */

static struct kmem_cache *fsync_entry_slab;

/* One filesystem lifetime cache, as for the other F2FS inode entry
 * caches. Each recovery still owns its own entries and references. */
int __init create_fsync_entry_cache(void)
{
	fsync_entry_slab = f2fs_kmem_cache_create("f2fs_fsync_inode_entry",
			sizeof(struct fsync_inode_entry));
	return fsync_entry_slab ? 0 : -ENOMEM;
}

void destroy_fsync_entry_cache(void)
{
	kmem_cache_destroy(fsync_entry_slab);
}

bool space_for_roll_forward(struct f2fs_sb_info *sbi)
{
	s64 nalloc = percpu_counter_sum_positive(&sbi->alloc_valid_block_count);

	if (sbi->last_valid_block_count + nalloc > sbi->user_block_count)
		return false;
	return true;
}

static struct fsync_inode_entry *get_fsync_inode(struct list_head *head,
								nid_t ino)
{
	struct fsync_inode_entry *entry;

	list_for_each_entry(entry, head, list)
		if (entry->inode->i_ino == ino)
			return entry;

	return NULL;
}

static struct fsync_inode_entry *add_fsync_inode(struct f2fs_sb_info *sbi,
					struct list_head *head, nid_t ino,
					bool replay, bool quota_inode)
{
	struct inode *inode;
	struct fsync_inode_entry *entry;

	inode = f2fs_iget_retry(sbi->sb, ino);
	if (IS_ERR(inode))
		return ERR_CAST(inode);

#ifdef CONFIG_QUOTA
	/* Check-only scans must not acquire persistent quota structures.
	 * POR owns both active quota types before actual recovery.
	 */
	if (replay && f2fs_use_hidden_quota_accounting(inode)) {
		int err = f2fs_initialize_dquot(inode);

		if (!err && quota_inode)
			err = dquot_alloc_inode(inode);
		if (err) {
			f2fs_hidden_quota_mark_repair(sbi);
			iput(inode);
			return ERR_PTR(err);
		}
	}
#endif

	entry = f2fs_kmem_cache_alloc(fsync_entry_slab, GFP_F2FS_ZERO);
	entry->inode = inode;
	list_add_tail(&entry->list, head);

	return entry;
}

static void del_fsync_inode(struct fsync_inode_entry *entry)
{
	iput(entry->inode);
	list_del(&entry->list);
	kmem_cache_free(fsync_entry_slab, entry);
}

static int recover_dentry(struct inode *inode, struct page *ipage,
						struct list_head *dir_list)
{
	struct f2fs_inode *raw_inode = F2FS_INODE(ipage);
	nid_t pino = le32_to_cpu(raw_inode->i_pino);
	struct f2fs_dir_entry *de;
	struct fscrypt_name fname;
	struct page *page;
	struct inode *dir, *einode;
	struct fsync_inode_entry *entry;
	int err = 0;
	char *name;

	entry = get_fsync_inode(dir_list, pino);
	if (!entry) {
		entry = add_fsync_inode(F2FS_I_SB(inode), dir_list, pino, true, false);
		if (IS_ERR(entry)) {
			dir = ERR_CAST(entry);
			err = PTR_ERR(entry);
			goto out;
		}
	}

	dir = entry->inode;

	memset(&fname, 0, sizeof(struct fscrypt_name));
	fname.disk_name.len = le32_to_cpu(raw_inode->i_namelen);
	fname.disk_name.name = raw_inode->i_name;

	if (unlikely(fname.disk_name.len > F2FS_NAME_LEN)) {
		WARN_ON(1);
		err = -ENAMETOOLONG;
		goto out;
	}
retry:
	de = __f2fs_find_entry(dir, &fname, &page);
	if (de && inode->i_ino == le32_to_cpu(de->ino))
		goto out_unmap_put;

	if (de) {
		einode = f2fs_iget_retry(inode->i_sb, le32_to_cpu(de->ino));
		if (IS_ERR(einode)) {
			WARN_ON(1);
			err = PTR_ERR(einode);
			if (err == -ENOENT)
				err = -EEXIST;
			goto out_unmap_put;
		}
		if (f2fs_use_hidden_quota_accounting(einode)) {
			err = f2fs_initialize_dquot(einode);
			if (err) {
				iput(einode);
				goto out_unmap_put;
			}
		}
		err = acquire_orphan_inode(F2FS_I_SB(inode));
		if (err) {
			iput(einode);
			goto out_unmap_put;
		}
		f2fs_delete_entry(de, page, dir, einode);
		iput(einode);
		goto retry;
	} else if (IS_ERR(page)) {
		err = PTR_ERR(page);
	} else {
		err = __f2fs_do_add_link(dir, &fname, inode,
					inode->i_ino, inode->i_mode);
	}
	if (err == -ENOMEM)
		goto retry;
	goto out;

out_unmap_put:
	f2fs_dentry_kunmap(dir, page);
	f2fs_put_page(page, 0);
out:
	if (file_enc_name(inode))
		name = "<encrypted>";
	else
		name = raw_inode->i_name;
	f2fs_msg(inode->i_sb, KERN_NOTICE,
			"%s: ino = %x, name = %s, dir = %lx, err = %d",
			__func__, ino_of_node(ipage), name,
			IS_ERR(dir) ? 0 : dir->i_ino, err);
	return err;
}

#ifdef CONFIG_QUOTA
/* Same represented flags as the project's ordinary FSSETXATTR operation. */
#define F2FS_PROJECT_REPLAY_IFLAGS (FS_SYNC_FL | FS_IMMUTABLE_FL | \
		FS_APPEND_FL | FS_NODUMP_FL | FS_NOATIME_FL | \
		F2FS_PROJINHERIT_FL)

/* Exclusive mount POR and cp_mutex already own all replay transactions.
 * Prepare every changed owner reference before the checked transfer; no
 * additional cp_rwsem or namespace lock, and no separate partial moves.
 */
static int f2fs_recover_project_owner(struct inode *inode,
				      const struct f2fs_inode *raw)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);
	struct f2fs_inode_info *fi = F2FS_I(inode);
	struct dquot *prepared[MAXQUOTAS] = {};
	struct iattr attr = {};
	kprojid_t projid;
	u32 flags;
	unsigned int mask = 0;
	int err, type;

	lockdep_assert_held(&sbi->cp_mutex);
	if (!f2fs_project_ops_selected(sbi) ||
	    !f2fs_use_hidden_quota_accounting(inode) ||
	    !is_sbi_flag_set(sbi, SBI_POR_DOING) || IS_NOQUOTA(inode) ||
	    f2fs_hidden_quota_active_mask(inode->i_sb) !=
		((1U << USRQUOTA) | (1U << GRPQUOTA) | (1U << PRJQUOTA)) ||
	    !(sb_dqopt(inode->i_sb)->flags & DQUOT_QUOTA_SYS_FILE) ||
	    is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) || f2fs_cp_error(sbi))
		return -EIO;
	attr.ia_uid = make_kuid(&init_user_ns, le32_to_cpu(raw->i_uid));
	attr.ia_gid = make_kgid(&init_user_ns, le32_to_cpu(raw->i_gid));
	if (!uid_valid(attr.ia_uid) || !gid_valid(attr.ia_gid) ||
	    !f2fs_valid_project_id(fi->i_projid) ||
	    f2fs_project_id_from_raw(raw, fi->i_extra_isize, &projid)) {
		err = -EINVAL;
		goto out_repair;
	}
	if (!uid_eq(attr.ia_uid, inode->i_uid))
		attr.ia_valid |= ATTR_UID;
	if (!gid_eq(attr.ia_gid, inode->i_gid))
		attr.ia_valid |= ATTR_GID;
	flags = le32_to_cpu(raw->i_flags) & F2FS_PROJECT_REPLAY_IFLAGS;
	if (!S_ISDIR(inode->i_mode))
		flags &= ~F2FS_PROJINHERIT_FL;
	flags |= fi->i_flags & ~F2FS_PROJECT_REPLAY_IFLAGS;

	if (attr.ia_valid || !projid_eq(fi->i_projid, projid)) {
		err = dquot_initialize_checked(inode);
		if (err)
			goto out_repair;
		err = dquot_prepare_owner_transfer(inode, &attr, prepared, &mask);
		if (err)
			goto out_repair;
		if (!projid_eq(fi->i_projid, projid)) {
			prepared[PRJQUOTA] = dquot_prepare_project_transfer(inode, projid);
			if (IS_ERR(prepared[PRJQUOTA])) {
				err = PTR_ERR(prepared[PRJQUOTA]);
				prepared[PRJQUOTA] = NULL;
				goto out_put;
			}
			mask |= 1U << PRJQUOTA;
		}
		err = dquot_transfer_owner_project_prepared(inode, &attr,
					fi->i_projid, projid, prepared, mask);
		if (err)
			goto out_put;
	}
	/* Publish the complete represented owner only after accounting. */
	if (attr.ia_valid & ATTR_UID)
		inode->i_uid = attr.ia_uid;
	if (attr.ia_valid & ATTR_GID)
		inode->i_gid = attr.ia_gid;
	if (mask || fi->i_flags != flags) {
		fi->i_projid = projid;
		fi->i_flags = flags;
		f2fs_set_inode_flags(inode);
		f2fs_mark_inode_dirty_sync(inode, true);
	}
	err = 0;
out_put:
	for (type = 0; type < MAXQUOTAS; type++)
		if (prepared[type])
			dqput(prepared[type]);
out_repair:
	if (err && err != -EDQUOT)
		f2fs_hidden_quota_mark_repair(sbi);
	return err;
}
#endif

static int recover_inode(struct inode *inode, struct page *page)
{
	struct f2fs_inode *raw = F2FS_INODE(page);
	char *name;
	int extra_err;

#ifdef CONFIG_QUOTA
	if (F2FS_I(inode)->i_extra_isize == F2FS_EXTRA_ATTR_PROJECT_8B_SIZE) {
		extra_err = f2fs_recover_extra_layout(inode, raw);
		if (extra_err)
			return extra_err;
		extra_err = f2fs_recover_project_owner(inode, raw);
		if (extra_err)
			return extra_err;
	}
#endif
	extra_err = f2fs_recover_extra_geometry(inode, raw);
	if (extra_err)
		return extra_err;
#ifdef CONFIG_QUOTA
	if (F2FS_I(inode)->i_extra_isize != F2FS_EXTRA_ATTR_PROJECT_8B_SIZE &&
	    f2fs_use_hidden_quota_accounting(inode)) {
		struct iattr attr;
		int err;

		memset(&attr, 0, sizeof(attr));
		/* This 3.10 tree uses init_user_ns in its on-disk UID/GID
		 * helpers; no project ID or extra-attribute layout is implied.
		 */
		attr.ia_uid = make_kuid(&init_user_ns, le32_to_cpu(raw->i_uid));
		attr.ia_gid = make_kgid(&init_user_ns, le32_to_cpu(raw->i_gid));
		if (!uid_valid(attr.ia_uid) || !gid_valid(attr.ia_gid)) {
			f2fs_hidden_quota_mark_repair(F2FS_I_SB(inode));
			return -EINVAL;
		}
		if (!uid_eq(attr.ia_uid, inode->i_uid))
			attr.ia_valid |= ATTR_UID;
		if (!gid_eq(attr.ia_gid, inode->i_gid))
			attr.ia_valid |= ATTR_GID;
		if (attr.ia_valid) {
			err = f2fs_transfer_hidden_quota_por(inode, &attr);
			if (err) {
				f2fs_hidden_quota_mark_repair(F2FS_I_SB(inode));
				return err;
			}
		}
	}
#endif
	inode->i_mode = le16_to_cpu(raw->i_mode);
	f2fs_i_size_write(inode, le64_to_cpu(raw->i_size));
	inode->i_atime.tv_sec = le64_to_cpu(raw->i_atime);
	inode->i_ctime.tv_sec = le64_to_cpu(raw->i_ctime);
	inode->i_mtime.tv_sec = le64_to_cpu(raw->i_mtime);
	inode->i_atime.tv_nsec = le32_to_cpu(raw->i_atime_nsec);
	inode->i_ctime.tv_nsec = le32_to_cpu(raw->i_ctime_nsec);
	inode->i_mtime.tv_nsec = le32_to_cpu(raw->i_mtime_nsec);

	F2FS_I(inode)->i_advise = raw->i_advise;

	if (file_enc_name(inode))
		name = "<encrypted>";
	else
		name = F2FS_INODE(page)->i_name;

	f2fs_msg(inode->i_sb, KERN_NOTICE, "recover_inode: ino = %x, name = %s",
			ino_of_node(page), name);
	return 0;
}

static struct page *get_recovery_node_page(struct f2fs_sb_info *sbi,
						block_t blkaddr);

#ifdef CONFIG_QUOTA
/* Android12L tools' NOCRC checkpoint matches the low 32 bits of node
 * versions. This broader match is only for the selected read-only clean
 * scan: a possible fsync marker must require recovery, never authorize it.
 * Ordinary replay retains its existing recoverable-node predicate. */
static bool f2fs_hidden_por_recoverable(struct f2fs_sb_info *sbi,
					struct page *page)
{
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) &&
	    is_set_ckpt_flags(sbi, CP_NOCRC_RECOVERY_FLAG))
		return (u32)cur_cp_version(F2FS_CKPT(sbi)) ==
				(u32)cpver_of_node(page);
#endif
	return is_recoverable_dnode(page);
}

/* Same recoverable-node and fsync markers as real replay, but never iget,
 * build a replay list, clear POR or interpret an invalid next as clean.
 * Caller owns the unpublished clean, quiescent mount and cp_mutex.
 */
static int f2fs_hidden_por_scan_chain(struct f2fs_sb_info *sbi,
		block_t blkaddr, u64 first, u64 end)
{
	u64 remaining = end - first;

	while (remaining--) {
		struct page *page;
		block_t next;

		if (blkaddr < first || blkaddr >= end ||
				!is_valid_blkaddr(sbi, blkaddr, META_POR))
			return -EAGAIN;
		page = get_recovery_node_page(sbi, blkaddr);
		if (IS_ERR(page))
			return PTR_ERR(page);
		if (PageDirty(page) || PageWriteback(page)) {
			f2fs_put_page(page, 1);
			return -EBUSY;
		}
		if (!f2fs_hidden_por_recoverable(sbi, page)) {
			f2fs_put_page(page, 1);
			return 0;
		}
		if (is_fsync_dnode(page)) {
			f2fs_put_page(page, 1);
			return F2FS_HIDDEN_POR_REPLAY_REQUIRED;
		}
		next = next_blkaddr_of_node(page);
		f2fs_put_page(page, 1);
		if (next == blkaddr)
			return -EAGAIN;
		blkaddr = next;
		cond_resched();
	}
	return -EAGAIN;
}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
/* Existing allocation evidence only, from the unchanged checkpoint SIT. */
static bool f2fs_por_checkpoint_block(struct f2fs_sb_info *sbi,
				block_t addr, bool node, bool allocated)
{
	struct seg_entry *se;
	unsigned int off;
	bool valid;

	if (!is_valid_blkaddr(sbi, addr, META_POR))
		return false;
	off = GET_BLKOFF_FROM_SEG0(sbi, addr);
	mutex_lock(&SIT_I(sbi)->sentry_lock);
	se = get_seg_entry(sbi, GET_SEGNO(sbi, addr));
	valid = se->type < NR_CURSEG_TYPE &&
		(!!IS_NODESEG(se->type) == node) &&
		(!!f2fs_test_bit(off, se->cur_valid_map) == allocated) &&
		(!!f2fs_test_bit(off, se->ckpt_valid_map) == allocated);
	mutex_unlock(&SIT_I(sbi)->sentry_lock);
	return valid;
}

/*
 * Evidence for a future owner retaining a single original LFS warm
 * segment. This observes current allocator ownership and the committed
 * and current SIT bits under their existing locks. No reservation,
 * relocation, mutation or permission to replay is provided here.
 */
static bool f2fs_por_warm_pair(struct f2fs_sb_info *sbi,
				block_t blkaddr, block_t next)
{
	struct curseg_info *curseg = CURSEG_I(sbi, CURSEG_WARM_NODE);
	struct free_segmap_info *free_i = FREE_I(sbi);
	struct seg_entry *se;
	unsigned int off;
	bool valid;

	lockdep_assert_held(&sbi->cp_mutex);
	if (!sbi->segs_per_sec ||
	    curseg->alloc_type != LFS ||
	    curseg->segno >= MAIN_SEGS(sbi) ||
	    (u64)curseg->next_blkoff + 1 >= sbi->blocks_per_seg ||
	    blkaddr != NEXT_FREE_BLKADDR(sbi, curseg) ||
	    (u64)next != (u64)blkaddr + 1 ||
	    !is_valid_blkaddr(sbi, blkaddr, META_POR) ||
	    !is_valid_blkaddr(sbi, next, META_POR) ||
	    GET_SEGNO(sbi, next) != curseg->segno)
		return false;

	/* The unpublished owner has no concurrent allocator workers. */
	spin_lock(&free_i->segmap_lock);
	valid = test_bit(curseg->segno, free_i->free_segmap) &&
		test_bit(GET_SEC_FROM_SEG(sbi, curseg->segno),
				free_i->free_secmap);
	spin_unlock(&free_i->segmap_lock);
	if (!valid)
		return false;

	off = GET_BLKOFF_FROM_SEG0(sbi, blkaddr);
	mutex_lock(&SIT_I(sbi)->sentry_lock);
	se = get_seg_entry(sbi, curseg->segno);
	valid = se->type == CURSEG_WARM_NODE &&
		!f2fs_test_bit(off, se->cur_valid_map) &&
		!f2fs_test_bit(off + 1, se->cur_valid_map) &&
		!f2fs_test_bit(off, se->ckpt_valid_map) &&
		!f2fs_test_bit(off + 1, se->ckpt_valid_map);
	mutex_unlock(&SIT_I(sbi)->sentry_lock);
	return valid;
}

/* Read an existing data owner from the actual current summary or SSA.
 * The ordinary previous-index replay helper may change another owner;
 * this read-only classifier instead requires its existing exact index.
 */
static int f2fs_por_existing_data_owner(struct f2fs_sb_info *sbi,
				block_t addr, const struct node_info *ni,
				unsigned int ofs)
{
	unsigned int segno, off;
	block_t summary_addr;
	struct f2fs_summary_block *sum;
	struct f2fs_summary entry;
	struct page *page;
	int i;

	if (!f2fs_por_checkpoint_block(sbi, addr, false, true))
		return 0;
	segno = GET_SEGNO(sbi, addr);
	off = GET_BLKOFF_FROM_SEG0(sbi, addr);
	for (i = CURSEG_HOT_DATA; i <= CURSEG_COLD_DATA; i++) {
		struct curseg_info *curseg = CURSEG_I(sbi, i);

		mutex_lock(&curseg->curseg_mutex);
		if (curseg->segno != segno) {
			mutex_unlock(&curseg->curseg_mutex);
			continue;
		}
		sum = curseg->sum_blk;
		if (!sum || GET_SUM_TYPE((&sum->footer)) != SUM_TYPE_DATA) {
			mutex_unlock(&curseg->curseg_mutex);
			return 0;
		}
		entry = sum->entries[off];
		mutex_unlock(&curseg->curseg_mutex);
		goto compare;
	}
	summary_addr = GET_SUM_BLOCK(sbi, segno);
	if (!is_valid_blkaddr(sbi, summary_addr, META_SSA))
		return 0;
	page = f2fs_get_summary_page(sbi, summary_addr, true);
	if (IS_ERR(page))
		return PTR_ERR(page);
	if (PageDirty(page) || PageWriteback(page)) {
		f2fs_put_page(page, 1);
		return -EBUSY;
	}
	sum = page_address(page);
	if (GET_SUM_TYPE((&sum->footer)) != SUM_TYPE_DATA) {
		f2fs_put_page(page, 1);
		return 0;
	}
	entry = sum->entries[off];
	f2fs_put_page(page, 1);
compare:
	return le32_to_cpu(entry.nid) == ni->nid &&
	       entry.version == ni->version &&
	       le16_to_cpu(entry.ofs_in_node) == ofs;
}

/* A deliberately narrow existing ordinary inode shape. An empty
 * reserved inline-xattr area is permitted, not any actual attribute.
 */
static bool f2fs_por_plain_direct_inode(struct f2fs_sb_info *sbi,
					const struct f2fs_inode *ri)
{
	unsigned int direct = DEF_ADDRS_PER_INODE;

	if (!S_ISREG(le16_to_cpu(ri->i_mode)) || ri->i_advise ||
	    (ri->i_inline & ~F2FS_INLINE_XATTR) || ri->i_xattr_nid ||
	    le32_to_cpu(ri->i_links) != 1 || ri->i_flags ||
	    f2fs_raw_extra_isize(sbi, ri, 0) ||
	    memchr_inv(ri->i_nid, 0, sizeof(ri->i_nid)) ||
	    le32_to_cpu(ri->i_namelen) >= F2FS_NAME_LEN ||
	    ri->i_name[le32_to_cpu(ri->i_namelen)] != '\0')
		return false;
	if (ri->i_inline & F2FS_INLINE_XATTR) {
		direct -= F2FS_INLINE_XATTR_ADDRS;
		if (memchr_inv(&ri->i_addr[direct], 0,
				F2FS_INLINE_XATTR_ADDRS * sizeof(__le32)))
			return false;
	}
	return le64_to_cpu(ri->i_size) &&
	       le64_to_cpu(ri->i_size) <= (u64)direct * F2FS_BLKSIZE &&
	       le64_to_cpu(ri->i_blocks) > 1 &&
	       le64_to_cpu(ri->i_atime) <= S64_MAX &&
	       le64_to_cpu(ri->i_mtime) <= S64_MAX &&
	       le64_to_cpu(ri->i_ctime) <= S64_MAX &&
	       le32_to_cpu(ri->i_atime_nsec) < NSEC_PER_SEC &&
	       le32_to_cpu(ri->i_mtime_nsec) < NSEC_PER_SEC &&
	       le32_to_cpu(ri->i_ctime_nsec) < NSEC_PER_SEC;
}

/* Read-only evidence for one checkpointed ordinary inode whose
 * existing mapping, owner and metadata except timestamps are unchanged.
 * No generic replay list, writes, instantiation, quota activation or
 * publication. The actual mount caller still refuses this disposition.
 */
static int f2fs_hidden_por_existing_inode(struct f2fs_sb_info *sbi,
					block_t blkaddr, u64 first, u64 end)
{
	struct page *logged, *old, *tail;
	const struct f2fs_inode *ri, *prior;
	struct node_info ni;
	block_t next;
	nid_t nid;
	unsigned int i, direct, blocks = 1;
	int ret = 0;
	const size_t before_times = offsetof(struct f2fs_inode, i_atime);
	const size_t after_times = offsetof(struct f2fs_inode, i_generation);

	if (f2fs_readonly(sbi->sb) || test_opt(sbi, DISABLE_ROLL_FORWARD) ||
	    f2fs_hidden_quota_required(sbi) != F2FS_HIDDEN_QUOTA_MASK ||
	    f2fs_extra_attr_profile_size(sbi,
					le32_to_cpu(sbi->raw_super->feature)) ||
	    !is_set_ckpt_flags(sbi, CP_CRC_RECOVERY_FLAG) ||
	    is_set_ckpt_flags(sbi, CP_NOCRC_RECOVERY_FLAG) ||
	    is_set_ckpt_flags(sbi, CP_UMOUNT_FLAG))
		return 0;
	if (blkaddr < first || blkaddr >= end)
		return 0;
	logged = get_recovery_node_page(sbi, blkaddr);
	if (IS_ERR(logged))
		return PTR_ERR(logged);
	if (PageDirty(logged) || PageWriteback(logged)) {
		ret = -EBUSY;
		goto out_logged;
	}
	nid = nid_of_node(logged);
	if (!is_recoverable_dnode(logged) || !IS_INODE(logged) ||
	    ofs_of_node(logged) || !is_cold_node(logged) ||
	    !is_fsync_dnode(logged) || is_dent_dnode(logged) ||
	    nid != ino_of_node(logged) || nid <= F2FS_ROOT_INO(sbi) ||
	    nid == F2FS_NODE_INO(sbi) || nid == F2FS_META_INO(sbi) ||
	    check_nid_range(sbi, nid) ||
	    f2fs_is_hidden_quota_inode(sbi, nid) ||
	    !f2fs_por_checkpoint_block(sbi, blkaddr, true, false))
		goto out_logged;
	ri = F2FS_INODE(logged);
	if (!f2fs_por_plain_direct_inode(sbi, ri))
		goto out_logged;

	/* The complete bounded continuation must end at the next record.
	 * Every longer replay chain remains under the existing refusal.
	 */
	next = next_blkaddr_of_node(logged);
	if (next == blkaddr || next < first || next >= end ||
	    !f2fs_por_warm_pair(sbi, blkaddr, next))
		goto out_logged;
	tail = get_recovery_node_page(sbi, next);
	if (IS_ERR(tail)) {
		ret = PTR_ERR(tail);
		goto out_logged;
	}
	if (PageDirty(tail) || PageWriteback(tail))
		ret = -EBUSY;
	else if (is_recoverable_dnode(tail))
		ret = 1;
	f2fs_put_page(tail, 1);
	if (ret) {
		if (ret > 0)
			ret = 0;
		goto out_logged;
	}

	ret = f2fs_get_por_checkpoint_node_info(sbi, nid, &ni);
	if (ret)
		goto out_logged;
	if (ni.ino != nid || ni.blk_addr == blkaddr || ni.blk_addr == next ||
	    !f2fs_por_checkpoint_block(sbi, ni.blk_addr, true, true))
		goto out_logged;
	old = get_recovery_node_page(sbi, ni.blk_addr);
	if (IS_ERR(old)) {
		ret = PTR_ERR(old);
		goto out_logged;
	}
	if (PageDirty(old) || PageWriteback(old)) {
		ret = -EBUSY;
		goto out_old;
	}
	prior = F2FS_INODE(old);
	if (!IS_INODE(old) || ofs_of_node(old) ||
	    nid_of_node(old) != nid || ino_of_node(old) != nid ||
	    is_recoverable_dnode(old) ||
	    !f2fs_por_plain_direct_inode(sbi, prior) ||
	    memcmp(prior, ri, before_times) ||
	    memcmp((const char *)prior + after_times,
		   (const char *)ri + after_times, sizeof(*ri) - after_times))
		goto out_old;

	direct = DEF_ADDRS_PER_INODE;
	if (ri->i_inline & F2FS_INLINE_XATTR)
		direct -= F2FS_INLINE_XATTR_ADDRS;
	for (i = 0; i < direct; i++) {
		block_t addr = le32_to_cpu(ri->i_addr[i]);

		if (addr == NULL_ADDR)
			continue;
		if (!is_valid_blkaddr(sbi, addr, META_POR))
			goto out_old;
		ret = f2fs_por_existing_data_owner(sbi, addr, &ni, i);
		if (ret != 1)
			goto out_old;
		ret = 0;
		blocks++;
	}
	if (blocks == le64_to_cpu(ri->i_blocks))
		ret = F2FS_HIDDEN_POR_EXISTING_INODE_METADATA;
out_old:
	f2fs_put_page(old, 1);
out_logged:
	f2fs_put_page(logged, 1);
	return ret;
}

/* Observe an ordinary checkpoint inode without taking a VFS inode reference.
 * Release the physical META page before reading its NAT owner. Neither
 * observation instantiates an inode or creates a live NAT cache entry.
 */
static int f2fs_hidden_por_warm_node_owner(struct f2fs_sb_info *sbi,
						block_t addr, nid_t *owner)
{
	struct node_info ni;
	struct page *page;
	nid_t nid;
	int ret = -EIO;

	if (!f2fs_por_checkpoint_block(sbi, addr, true, true))
		return -EINVAL;
	page = f2fs_read_quiet_checkpoint_page(sbi, addr, false);
	if (IS_ERR(page)) {
		f2fs_wait_bio_lifetime(sbi);
		return PTR_ERR(page);
	}
	nid = nid_of_node(page);
	if (IS_INODE(page) && !ofs_of_node(page) &&
	    nid == ino_of_node(page) && nid > F2FS_ROOT_INO(sbi) &&
	    nid != F2FS_NODE_INO(sbi) && nid != F2FS_META_INO(sbi) &&
	    !check_nid_range(sbi, nid) && !f2fs_is_hidden_quota_inode(sbi, nid) &&
	    !is_recoverable_dnode(page) &&
	    f2fs_por_plain_direct_inode(sbi, F2FS_INODE(page)))
		ret = 0;
	f2fs_put_page(page, 1);
	f2fs_wait_bio_lifetime(sbi);
	if (ret)
		return ret;
	/* No clean physical MAIN alias is handed to the future writer. */
	ret = invalidate_inode_pages2_range(META_MAPPING(sbi), addr, addr);
	if (ret)
		return ret;
	page = find_get_page(META_MAPPING(sbi), addr);
	if (page) {
		put_page(page);
		return -EBUSY;
	}
	ret = f2fs_get_por_checkpoint_node_info(sbi, nid, &ni);
	f2fs_wait_bio_lifetime(sbi);
	if (ret)
		return ret;
	if (ni.nid != nid || ni.ino != nid || ni.blk_addr != addr ||
	    f2fs_cp_error(sbi))
		return -EIO;
	*owner = nid;
	return 0;
}

/* Additional identity evidence for the current geometrical witness.
 * This does not prove that future checkpoint producers retain either
 * inode, nor grant custody of a page, inode or allocator reservation.
 */
int f2fs_hidden_por_check_warm_node_owners_locked(struct f2fs_sb_info *sbi,
			      const struct f2fs_hidden_por_warm_ssa_snapshot *snapshot)
{
	struct curseg_info *curseg;
	nid_t old_owner, retained_owner, summary_owner;
	unsigned int off;
	int ret;

	ret = f2fs_hidden_por_check_warm_switch_locked(sbi, snapshot);
	if (ret)
		return ret;
	ret = f2fs_hidden_por_warm_node_owner(sbi, snapshot->old_node, &old_owner);
	if (ret)
		return ret;
	ret = f2fs_hidden_por_warm_node_owner(sbi, snapshot->retained, &retained_owner);
	if (ret)
		return ret;
	if (old_owner == retained_owner)
		return -EIO;

	/* The warm summary was reconstructed from real current node pages.
	 * Compare only its NID, not version/offset (node reconstruction does
	 * not establish those fields). Revalidate the exact reservation and
	 * SSA after dropping this native current-summary lock.
	 */
	curseg = CURSEG_I(sbi, CURSEG_WARM_NODE);
	off = GET_BLKOFF_FROM_SEG0(sbi, snapshot->retained);
	mutex_lock(&curseg->curseg_mutex);
	if (!curseg->sum_blk || curseg->segno != snapshot->source_segno ||
	    curseg->next_blkoff != snapshot->source_blkoff ||
	    off >= curseg->next_blkoff || off >= ENTRIES_IN_SUM ||
	    GET_SUM_TYPE(&curseg->sum_blk->footer) != SUM_TYPE_NODE) {
		mutex_unlock(&curseg->curseg_mutex);
		return -EIO;
	}
	summary_owner = le32_to_cpu(curseg->sum_blk->entries[off].nid);
	mutex_unlock(&curseg->curseg_mutex);
	if (summary_owner != retained_owner)
		return -EIO;
	f2fs_wait_bio_lifetime(sbi);
	return f2fs_hidden_por_check_warm_switch_locked(sbi, snapshot);
}

#endif

bool f2fs_hidden_por_cache_clean(struct f2fs_sb_info *sbi)
{
	int i;

	for (i = 0; i < NR_COUNT_TYPE; i++)
		if (get_pages(sbi, i))
			return false;
	if (atomic_read(&sbi->hidden_quota_dirty_pages))
		return false;
	return !mapping_tagged(META_MAPPING(sbi), PAGECACHE_TAG_DIRTY) &&
		!mapping_tagged(META_MAPPING(sbi), PAGECACHE_TAG_WRITEBACK) &&
		!mapping_tagged(NODE_MAPPING(sbi), PAGECACHE_TAG_DIRTY) &&
		!mapping_tagged(NODE_MAPPING(sbi), PAGECACHE_TAG_WRITEBACK);
}

/* The deferred controller is allocated before the scan, but has no task.
 * Inspect genuine queues under their lock; never issue or drop a command.
 */
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
bool f2fs_hidden_por_discard_idle(struct f2fs_sb_info *sbi)
#else
static bool f2fs_hidden_por_discard_idle(struct f2fs_sb_info *sbi)
#endif
{
	struct discard_cmd_control *dcc = SM_I(sbi)->dcc_info;
	bool idle;
	int i;

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
	lockdep_assert_held(&sbi->cp_mutex);
#endif
	if (!dcc || dcc->f2fs_issue_discard ||
			!ACCESS_ONCE(dcc->transition_paused) ||
			!mutex_trylock(&dcc->cmd_lock))
		return false;
	idle = list_empty(&dcc->entry_list) && !dcc->nr_discards &&
		list_empty(&dcc->wait_list) && RB_EMPTY_ROOT(&dcc->root) &&
		!dcc->undiscard_blks && !atomic_read(&dcc->discard_cmd_cnt) &&
		!atomic_read(&dcc->issing_discard);
	for (i = 0; i < MAX_PLIST_NUM && idle; i++)
		idle = list_empty(&dcc->pend_list[i]);
	mutex_unlock(&dcc->cmd_lock);
	return idle;
}

/* Distinguish an ordinary CRC checkpoint needing a real owner commit
 * from a previous clean unmount. CRC here is the existing validated
 * checkpoint's recovery version format, not a second disk verifier.
 * Only the selected U/G profile is an initial unclean scan candidate. */
static int f2fs_hidden_por_checkpoint_class(struct f2fs_sb_info *sbi)
{
	if (is_set_ckpt_flags(sbi, CP_UMOUNT_FLAG))
		return F2FS_HIDDEN_POR_CLEAN;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) &&
	    f2fs_hidden_quota_required(sbi) == F2FS_HIDDEN_QUOTA_MASK &&
	    is_set_ckpt_flags(sbi, CP_CRC_RECOVERY_FLAG) &&
	    !is_set_ckpt_flags(sbi, CP_NOCRC_RECOVERY_FLAG) &&
	    !is_set_ckpt_flags(sbi, CP_FASTBOOT_FLAG) &&
	    !is_set_ckpt_flags(sbi, CP_FSCK_FLAG))
		return F2FS_HIDDEN_POR_CRC_NO_REPLAY;
#endif
	return -EINVAL;
}

/* This is not recover_fsync_data(check_only): no replay inode refs,
 * POR flag change, checkpoint or permission to write. A completed
 * quiet warm-node scan classifies the existing checkpoint; a real
 * fsync marker always requires replay, not an ordinary owner commit. */
int f2fs_check_hidden_clean_por_locked(struct f2fs_sb_info *sbi)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	struct flush_cmd_control *fcc;
	struct curseg_info *curseg;
	u64 first, end;
	int i, result, ret = -EBUSY;

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	if (!f2fs_hidden_quota_required(sbi) || !sbi->ckpt ||
			!SM_I(sbi) || !NM_I(sbi) ||
			!SM_I(sbi)->curseg_array || !FREE_I(sbi) ||
			IS_ERR_OR_NULL(sbi->node_inode) ||
			IS_ERR_OR_NULL(sbi->meta_inode) || sb->s_root ||
			(sb->s_flags & (MS_BORN | MS_ACTIVE)) ||
			!is_sbi_flag_set(sbi, SBI_POR_DOING) ||
			is_set_ckpt_flags(sbi, CP_ORPHAN_PRESENT_FLAG) ||
			is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG) ||
			sbi->im[ORPHAN_INO].ino_num || f2fs_cp_error(sbi) ||
			is_sbi_flag_set(sbi, SBI_NEED_FSCK) ||
			is_sbi_flag_set(sbi, SBI_IS_DIRTY) ||
			is_sbi_flag_set(sbi, SBI_NEED_CP) ||
			is_sbi_flag_set(sbi, SBI_IS_CLOSE) ||
			is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) ||
			is_sbi_flag_set(sbi, SBI_QUOTA_NEED_FLUSH) ||
			is_sbi_flag_set(sbi, SBI_QUOTA_SKIP_FLUSH) ||
			sbi->gc_thread)
		return -EINVAL;
	result = f2fs_hidden_por_checkpoint_class(sbi);
	if (result < 0)
		return result;
	fcc = SM_I(sbi)->fcc_info;
	if (!fcc || fcc->f2fs_issue_flush || fcc->dispatch_list ||
			!llist_empty(&fcc->issue_list) ||
			atomic_read(&fcc->issing_flush))
		return -EBUSY;
	mutex_lock(&dqopt->dqonoff_mutex);
	if (sb->dq_op == &f2fs_hidden_quota_operations ||
			sb->dq_op == &f2fs_hidden_project_quota_operations ||
			(dqopt->flags & DQUOT_QUOTA_SYS_FILE))
		goto unlock_quota;
	for (i = 0; i < MAXQUOTAS; i++)
		if (sb_has_quota_loaded(sb, i) || sb_has_quota_suspended(sb, i) ||
				dqopt->files[i] || dqopt->ops[i])
			goto unlock_quota;
	mutex_unlock(&dqopt->dqonoff_mutex);

	first = MAIN_BLKADDR(sbi);
	end = first + ((u64)MAIN_SEGS(sbi) << sbi->log_blocks_per_seg);
	if (end <= first || end > U32_MAX || end != MAX_BLKADDR(sbi))
		return -EINVAL;
	curseg = CURSEG_I(sbi, CURSEG_WARM_NODE);
	if (curseg->segno >= MAIN_SEGS(sbi) ||
			curseg->next_blkoff >= sbi->blocks_per_seg)
		return -EINVAL;
	if (!mutex_trylock(&sbi->cp_mutex))
		return -EAGAIN;
	if (!f2fs_hidden_por_cache_clean(sbi) || !f2fs_hidden_por_discard_idle(sbi))
		goto unlock_cp;
	ret = f2fs_hidden_por_scan_chain(sbi,
			NEXT_FREE_BLKADDR(sbi, curseg),
			first, end);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
	if (ret == F2FS_HIDDEN_POR_REPLAY_REQUIRED &&
	    result == F2FS_HIDDEN_POR_CRC_NO_REPLAY) {
		int evidence = f2fs_hidden_por_existing_inode(sbi,
				NEXT_FREE_BLKADDR(sbi, curseg), first, end);

		if (evidence)
			ret = evidence;
	}
#endif
	/* Existing recovery removes MAIN physical read cache after its scan.
	 * This owner has no writable MAIN cache or workers; recheck before
	 * removing it, and never invalidate unexpected dirty work.
	 */
	if (f2fs_hidden_por_cache_clean(sbi))
		truncate_inode_pages_range(META_MAPPING(sbi),
			(loff_t)first << PAGE_SHIFT, -1);
	else if (ret >= 0)
		ret = -EBUSY;
	/* A real marker or any read/ownership error takes precedence. */
	if (!ret)
		ret = result;
unlock_cp:
	mutex_unlock(&sbi->cp_mutex);
	return ret;
unlock_quota:
	mutex_unlock(&dqopt->dqonoff_mutex);
	return ret;
}
#endif

/* get_tmp_page retains a locked page even when its actual device
 * read stopped checkpointing. Do not interpret that page as a node.
 * The helper returns the exact referenced page only on ordinary success. */
static struct page *get_recovery_node_page(struct f2fs_sb_info *sbi,
						block_t blkaddr)
{
	struct page *page = get_tmp_page(sbi, blkaddr);

	if (page->mapping != META_MAPPING(sbi) || page->index != blkaddr ||
	    !PageUptodate(page) || PageError(page) || f2fs_cp_error(sbi)) {
		f2fs_put_page(page, 1);
		return ERR_PTR(-EIO);
	}
	return page;
}

static int find_fsync_dnodes(struct f2fs_sb_info *sbi, struct list_head *head,
				bool check_only)
{
	struct curseg_info *curseg;
	struct page *page = NULL;
	block_t blkaddr;
	int err = 0;

	/* get node pages in the current segment */
	curseg = CURSEG_I(sbi, CURSEG_WARM_NODE);
	blkaddr = NEXT_FREE_BLKADDR(sbi, curseg);

	while (1) {
		struct fsync_inode_entry *entry;

		if (!is_valid_blkaddr(sbi, blkaddr, META_POR))
			return 0;

		page = get_recovery_node_page(sbi, blkaddr);
		if (IS_ERR(page))
			return PTR_ERR(page);

		if (!is_recoverable_dnode(page))
			break;

		if (!is_fsync_dnode(page))
			goto next;

		if (IS_INODE(page)) {
			err = f2fs_raw_extra_isize(sbi, F2FS_INODE(page),
				f2fs_extra_attr_profile_size(sbi,
					le32_to_cpu(sbi->raw_super->feature)));
			if (err < 0)
				break;
			err = 0;
		}
		entry = get_fsync_inode(head, ino_of_node(page));
		if (!entry) {
			bool quota_inode = false;

			if (!check_only &&
					IS_INODE(page) && is_dent_dnode(page)) {
				err = recover_inode_page(sbi, page);
				if (err)
					break;
				quota_inode = true;
			}

			/*
			 * CP | dnode(F) | inode(DF)
			 * For this case, we should not give up now.
			 */
			entry = add_fsync_inode(sbi, head, ino_of_node(page),
							!check_only, quota_inode);
			if (IS_ERR(entry)) {
				err = PTR_ERR(entry);
				if (err == -ENOENT) {
#ifdef CONFIG_QUOTA
					if (quota_inode && f2fs_hidden_quota_cp_enabled(sbi)) {
						f2fs_hidden_quota_mark_repair(sbi);
						break;
					}
#endif
					err = 0;
					goto next;
				}
				break;
			}
		}
		entry->blkaddr = blkaddr;

		if (IS_INODE(page) && is_dent_dnode(page))
			entry->last_dentry = blkaddr;
next:
		/* check next segment */
		blkaddr = next_blkaddr_of_node(page);
		f2fs_put_page(page, 1);

		ra_meta_pages_cond(sbi, blkaddr);
	}
	f2fs_put_page(page, 1);
	return err;
}

static void destroy_fsync_dnodes(struct list_head *head)
{
	struct fsync_inode_entry *entry, *tmp;

	list_for_each_entry_safe(entry, tmp, head, list)
		del_fsync_inode(entry);
}

static int check_index_in_prev_nodes(struct f2fs_sb_info *sbi,
			block_t blkaddr, struct dnode_of_data *dn)
{
	struct seg_entry *sentry;
	unsigned int segno = GET_SEGNO(sbi, blkaddr);
	unsigned short blkoff = GET_BLKOFF_FROM_SEG0(sbi, blkaddr);
	struct f2fs_summary_block *sum_node;
	struct f2fs_summary sum;
	struct page *sum_page, *node_page;
	struct dnode_of_data tdn = *dn;
	nid_t ino, nid;
	struct inode *inode;
	unsigned int offset;
	block_t bidx;
	int i, err;

	sentry = get_seg_entry(sbi, segno);
	if (!f2fs_test_bit(blkoff, sentry->cur_valid_map))
		return 0;

	/* Get the previous summary */
	for (i = CURSEG_WARM_DATA; i <= CURSEG_COLD_DATA; i++) {
		struct curseg_info *curseg = CURSEG_I(sbi, i);
		if (curseg->segno == segno) {
			sum = curseg->sum_blk->entries[blkoff];
			goto got_it;
		}
	}

	sum_page = f2fs_get_summary_page(sbi, GET_SUM_BLOCK(sbi, segno), true);
	if (IS_ERR(sum_page))
		return PTR_ERR(sum_page);
	sum_node = (struct f2fs_summary_block *)page_address(sum_page);
	sum = sum_node->entries[blkoff];
	f2fs_put_page(sum_page, 1);
got_it:
	/* Use the locked dnode page and inode */
	nid = le32_to_cpu(sum.nid);
	if (dn->inode->i_ino == nid) {
		tdn.nid = nid;
		if (!dn->inode_page_locked)
			lock_page(dn->inode_page);
		tdn.node_page = dn->inode_page;
		tdn.ofs_in_node = le16_to_cpu(sum.ofs_in_node);
		goto truncate_out;
	} else if (dn->nid == nid) {
		tdn.ofs_in_node = le16_to_cpu(sum.ofs_in_node);
		goto truncate_out;
	}

	/* Get the node page */
	node_page = get_node_page(sbi, nid);
	if (IS_ERR(node_page))
		return PTR_ERR(node_page);

	offset = ofs_of_node(node_page);
	ino = ino_of_node(node_page);
	f2fs_put_page(node_page, 1);

	if (ino != dn->inode->i_ino) {
		/* Deallocate previous index in the node page */
		inode = f2fs_iget_retry(sbi->sb, ino);
		if (IS_ERR(inode))
			return PTR_ERR(inode);
		if (f2fs_use_hidden_quota_accounting(inode)) {
			int err = f2fs_initialize_dquot(inode);

			if (err) {
				iput(inode);
				return err;
			}
		}
	} else {
		inode = dn->inode;
	}

	bidx = start_bidx_of_node(offset, inode) + le16_to_cpu(sum.ofs_in_node);

	/*
	 * if inode page is locked, unlock temporarily, but its reference
	 * count keeps alive.
	 */
	if (ino == dn->inode->i_ino && dn->inode_page_locked)
		unlock_page(dn->inode_page);

	set_new_dnode(&tdn, inode, NULL, NULL, 0);
	err = get_dnode_of_data(&tdn, bidx, LOOKUP_NODE);
	if (err)
		goto out;

	if (tdn.data_blkaddr == blkaddr)
		truncate_data_blocks_range(&tdn, 1);

	f2fs_put_dnode(&tdn);
out:
	if (ino != dn->inode->i_ino)
		iput(inode);
	else if (dn->inode_page_locked)
		lock_page(dn->inode_page);
	/* A sparse previous index need not have an existing dnode. */
	return err == -ENOENT ? 0 : err;

truncate_out:
	if (datablock_addr(tdn.inode, tdn.node_page, tdn.ofs_in_node) == blkaddr)
		truncate_data_blocks_range(&tdn, 1);
	if (dn->inode->i_ino == nid && !dn->inode_page_locked)
		unlock_page(dn->inode_page);
	return 0;
}

static int do_recover_data(struct f2fs_sb_info *sbi, struct inode *inode,
					struct page *page, block_t blkaddr)
{
	struct dnode_of_data dn;
	struct node_info ni;
	unsigned int start, end;
	int err = 0, recovered = 0;

	/* step 1: recover xattr */
	if (IS_INODE(page)) {
		err = f2fs_recover_extra_geometry(inode, F2FS_INODE(page));
		if (err)
			goto out;
		recover_inline_xattr(inode, page);
	} else if (f2fs_has_xattr_block(ofs_of_node(page))) {
		err = recover_xattr_data(inode, page, blkaddr);
		if (!err)
			recovered++;
		goto out;
	}

	/* step 2: recover inline data */
	if (recover_inline_data(inode, page))
		goto out;

	/* step 3: recover data indices */
	start = start_bidx_of_node(ofs_of_node(page), inode);
	end = start + ADDRS_PER_PAGE(page, inode);

	set_new_dnode(&dn, inode, NULL, NULL, 0);
retry_dn:
	err = get_dnode_of_data(&dn, start, ALLOC_NODE);
	if (err) {
		if (err == -ENOMEM) {
			congestion_wait(BLK_RW_ASYNC, HZ/50);
			goto retry_dn;
		}
		goto out;
	}

	f2fs_wait_on_page_writeback(dn.node_page, NODE, true);

	get_node_info(sbi, dn.nid, &ni);
	f2fs_bug_on(sbi, ni.ino != ino_of_node(page));
	f2fs_bug_on(sbi, ofs_of_node(dn.node_page) != ofs_of_node(page));

	for (; start < end; start++, dn.ofs_in_node++) {
		block_t src, dest;

		src = datablock_addr(dn.inode, dn.node_page, dn.ofs_in_node);
		dest = datablock_addr(dn.inode, page, dn.ofs_in_node);

		/* skip recovering if dest is the same as src */
		if (src == dest)
			continue;

		/* dest is invalid, just invalidate src block */
		if (dest == NULL_ADDR) {
			truncate_data_blocks_range(&dn, 1);
			continue;
		}

		if (!file_keep_isize(inode) &&
			(i_size_read(inode) <= ((loff_t)start << PAGE_SHIFT)))
			f2fs_i_size_write(inode,
				(loff_t)(start + 1) << PAGE_SHIFT);

		/*
		 * dest is reserved block, invalidate src block
		 * and then reserve one new block in dnode page.
		 */
		if (dest == NEW_ADDR) {
			truncate_data_blocks_range(&dn, 1);
			if (f2fs_use_hidden_quota_accounting(inode)) {
				err = reserve_new_block(&dn);
				if (err)
					goto err;
			} else {
				reserve_new_block(&dn);
			}
			continue;
		}

		/* dest is valid block, try to recover from src to dest */
		if (is_valid_blkaddr(sbi, dest, META_POR)) {

			if (src == NULL_ADDR) {
				err = reserve_new_block(&dn);
#ifdef CONFIG_F2FS_FAULT_INJECTION
				if (!f2fs_use_hidden_quota_accounting(inode))
					while (err)
						err = reserve_new_block(&dn);
#endif
				/* Hidden quota reservation can report a real error. */
				if (!f2fs_use_hidden_quota_accounting(inode))
					f2fs_bug_on(sbi, err);
				if (err)
					goto err;
			}
retry_prev:
			/* Check the previous node page having this index */
			err = check_index_in_prev_nodes(sbi, dest, &dn);
			if (err) {
				if (err == -ENOMEM) {
					congestion_wait(BLK_RW_ASYNC, HZ/50);
					goto retry_prev;
				}
				goto err;
			}

			/* write dummy data page */
			f2fs_replace_block(sbi, &dn, src, dest,
						ni.version, false, false);
			recovered++;
		}
	}

	copy_node_footer(dn.node_page, page);
	fill_node_footer(dn.node_page, dn.nid, ni.ino,
					ofs_of_node(page), false);
	set_page_dirty(dn.node_page);
err:
	f2fs_put_dnode(&dn);
out:
	f2fs_msg(sbi->sb, KERN_NOTICE,
		"recover_data: ino = %lx (i_size: %s) recovered = %d, err = %d",
		inode->i_ino,
		file_keep_isize(inode) ? "keep" : "recover",
		recovered, err);
	return err;
}

static int recover_data(struct f2fs_sb_info *sbi, struct list_head *inode_list,
						struct list_head *dir_list)
{
	struct curseg_info *curseg;
	struct page *page = NULL;
	int err = 0;
	block_t blkaddr;

	/* get node pages in the current segment */
	curseg = CURSEG_I(sbi, CURSEG_WARM_NODE);
	blkaddr = NEXT_FREE_BLKADDR(sbi, curseg);

	while (1) {
		struct fsync_inode_entry *entry;

		if (!is_valid_blkaddr(sbi, blkaddr, META_POR))
			break;

		ra_meta_pages_cond(sbi, blkaddr);

		page = get_recovery_node_page(sbi, blkaddr);
		if (IS_ERR(page)) {
			err = PTR_ERR(page);
			break;
		}

		if (!is_recoverable_dnode(page)) {
			f2fs_put_page(page, 1);
			break;
		}

		entry = get_fsync_inode(inode_list, ino_of_node(page));
		if (!entry)
			goto next;
		/*
		 * inode(x) | CP | inode(x) | dnode(F)
		 * In this case, we can lose the latest inode(x).
		 * So, call recover_inode for the inode update.
		 */
		if (IS_INODE(page)) {
			err = recover_inode(entry->inode, page);
			if (err) {
				f2fs_put_page(page, 1);
				break;
			}
		}
		if (entry->last_dentry == blkaddr) {
			err = recover_dentry(entry->inode, page, dir_list);
			if (err) {
				f2fs_put_page(page, 1);
				break;
			}
		}
		err = do_recover_data(sbi, entry->inode, page, blkaddr);
		if (err) {
			f2fs_put_page(page, 1);
			break;
		}

		if (entry->blkaddr == blkaddr)
			del_fsync_inode(entry);
next:
		/* check next segment */
		blkaddr = next_blkaddr_of_node(page);
		f2fs_put_page(page, 1);
	}
	if (!err)
		allocate_new_segments(sbi);
	return err;
}

/* Actual list discovery and replay under the checkpoint lock. The
 * caller owns list lifetime, POR state, metadata cleanup and checkpoint
 * publication. found describes successful discovery, not replay success. */
static int recover_fsync_nodes_locked(struct f2fs_sb_info *sbi,
			struct list_head *inode_list, struct list_head *dir_list,
			bool check_only, bool *found, bool *need_writecp)
{
	int err;

	lockdep_assert_held(&sbi->cp_mutex);
	*found = false;
	*need_writecp = false;

	err = find_fsync_dnodes(sbi, inode_list, check_only);
	if (err || list_empty(inode_list))
		return err;
	*found = true;
	if (check_only)
		return 0;

	*need_writecp = true;
	err = recover_data(sbi, inode_list, dir_list);
	if (!err)
		f2fs_bug_on(sbi, !list_empty(inode_list));
	return err;
}

int recover_fsync_data(struct f2fs_sb_info *sbi, bool check_only)
{
	struct list_head inode_list;
	struct list_head dir_list;
	int err;
	int ret = 0;
	bool found, need_writecp;

	INIT_LIST_HEAD(&inode_list);
	INIT_LIST_HEAD(&dir_list);

	/* prevent checkpoint */
	mutex_lock(&sbi->cp_mutex);

	err = recover_fsync_nodes_locked(sbi, &inode_list, &dir_list,
					check_only, &found, &need_writecp);
	if (check_only && found)
		ret = 1;
	destroy_fsync_dnodes(&inode_list);

	/* truncate meta pages to be used by the recovery */
	truncate_inode_pages_range(META_MAPPING(sbi),
			(loff_t)MAIN_BLKADDR(sbi) << PAGE_SHIFT, -1);

	if (err) {
		truncate_inode_pages(NODE_MAPPING(sbi), 0);
		truncate_inode_pages(META_MAPPING(sbi), 0);
	}

	clear_sbi_flag(sbi, SBI_POR_DOING);
	if (err)
		set_ckpt_flags(sbi, CP_ERROR_FLAG);
	mutex_unlock(&sbi->cp_mutex);

	/* let's drop all the directory inodes for clean checkpoint */
	destroy_fsync_dnodes(&dir_list);

	if (!err && need_writecp) {
		struct cp_control cpc = {
			.reason = CP_RECOVERY,
		};
		err = write_checkpoint_locked(sbi, &cpc);
	}

	return ret ? ret: err;
}
