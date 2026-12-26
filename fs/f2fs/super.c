/*
 * fs/f2fs/super.c
 *
 * Copyright (c) 2012 Samsung Electronics Co., Ltd.
 *             http://www.samsung.com/
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 */
#include <linux/module.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/statfs.h>
#include <linux/buffer_head.h>
#include <linux/backing-dev.h>
#include <linux/kthread.h>
#include <linux/parser.h>
#include <linux/mount.h>
#include <linux/seq_file.h>
#include <linux/proc_fs.h>
#include <linux/random.h>
#include <linux/exportfs.h>
#include <linux/blkdev.h>
#include <linux/quotaops.h>
#include <linux/f2fs_fs.h>
#include <linux/fsverity.h>
#include <linux/sysfs.h>
#ifdef CONFIG_UNICODE
#include <linux/unicode.h>
#endif

#include "f2fs.h"
#include "node.h"
#include "segment.h"
#include "xattr.h"
#include "gc.h"
#include "trace.h"

#define CREATE_TRACE_POINTS
#include <trace/events/f2fs.h>

static struct kmem_cache *f2fs_inode_cachep;

#ifdef CONFIG_UNICODE
/*
 * Decode one caller-owned stable raw superblock and acquire a private map.
 * This is not a feature admission check.  No mount, sbi or dentry policy
 * owns the map yet.  Flags describe the disk only, not active policy.
 */
int f2fs_casefold_encoding_load(const struct f2fs_super_block *raw,
				struct f2fs_casefold_encoding *encoding)
{
	struct unicode_map *map;
	u16 flags;

	if (!raw || !encoding || encoding->map)
		return -EINVAL;
	if (!(le32_to_cpu(raw->feature) & F2FS_FEATURE_CASEFOLD))
		return -EOPNOTSUPP;
	if (le16_to_cpu(raw->s_encoding) != F2FS_ENC_UTF8_12_1)
		return -EOPNOTSUPP;
	flags = le16_to_cpu(raw->s_encoding_flags);
	if (flags & ~F2FS_ENC_STRICT_MODE_FL)
		return -EOPNOTSUPP;

	map = utf8_load(UNICODE_AGE(12, 1, 0));
	if (IS_ERR(map))
		return PTR_ERR(map);

	encoding->flags = flags;
	encoding->map = map;
	return 0;
}

/* Caller must have stopped using the private map before release. */
void f2fs_casefold_encoding_release(struct f2fs_casefold_encoding *encoding)
{
	utf8_unload(encoding->map);
	encoding->map = NULL;
	encoding->flags = 0;
}
#endif


#ifdef CONFIG_F2FS_FAULT_INJECTION

char *fault_name[FAULT_MAX] = {
	[FAULT_KMALLOC]		= "kmalloc",
	[FAULT_PAGE_ALLOC]	= "page alloc",
	[FAULT_ALLOC_NID]	= "alloc nid",
	[FAULT_ORPHAN]		= "orphan",
	[FAULT_BLOCK]		= "no more block",
	[FAULT_DIR_DEPTH]	= "too big dir depth",
	[FAULT_EVICT_INODE]	= "evict_inode fail",
	[FAULT_TRUNCATE]	= "truncate fail",
	[FAULT_IO]		= "IO error",
	[FAULT_CHECKPOINT]	= "checkpoint error",
};

static void f2fs_build_fault_attr(struct f2fs_sb_info *sbi,
						unsigned int rate)
{
	struct f2fs_fault_info *ffi = &sbi->fault_info;

	if (rate) {
		atomic_set(&ffi->inject_ops, 0);
		ffi->inject_rate = rate;
		ffi->inject_type = (1 << FAULT_MAX) - 1;
	} else {
		memset(ffi, 0, sizeof(struct f2fs_fault_info));
	}
}
#endif

/* f2fs-wide shrinker description */
static struct shrinker f2fs_shrinker_info = {
	.shrink = f2fs_shrink_scan,
	.seeks = DEFAULT_SEEKS,
};

enum {
	Opt_gc_background,
	Opt_disable_roll_forward,
	Opt_norecovery,
	Opt_discard,
	Opt_nodiscard,
	Opt_noheap,
	Opt_heap,
	Opt_user_xattr,
	Opt_nouser_xattr,
	Opt_acl,
	Opt_noacl,
	Opt_active_logs,
	Opt_disable_ext_identify,
	Opt_inline_xattr,
	Opt_noinline_xattr,
	Opt_inline_data,
	Opt_inline_dentry,
	Opt_noinline_dentry,
	Opt_flush_merge,
	Opt_noflush_merge,
	Opt_nobarrier,
	Opt_fastboot,
	Opt_extent_cache,
	Opt_noextent_cache,
	Opt_noinline_data,
	Opt_data_flush,
	Opt_mode,
	Opt_io_size_bits,
	Opt_fault_injection,
	Opt_usrquota,
	Opt_grpquota,
	Opt_prjquota,
	Opt_err,
};

static match_table_t f2fs_tokens = {
	{Opt_gc_background, "background_gc=%s"},
	{Opt_disable_roll_forward, "disable_roll_forward"},
	{Opt_norecovery, "norecovery"},
	{Opt_discard, "discard"},
	{Opt_nodiscard, "nodiscard"},
	{Opt_noheap, "no_heap"},
	{Opt_heap, "heap"},
	{Opt_user_xattr, "user_xattr"},
	{Opt_nouser_xattr, "nouser_xattr"},
	{Opt_acl, "acl"},
	{Opt_noacl, "noacl"},
	{Opt_active_logs, "active_logs=%u"},
	{Opt_disable_ext_identify, "disable_ext_identify"},
	{Opt_inline_xattr, "inline_xattr"},
	{Opt_noinline_xattr, "noinline_xattr"},
	{Opt_inline_data, "inline_data"},
	{Opt_inline_dentry, "inline_dentry"},
	{Opt_noinline_dentry, "noinline_dentry"},
	{Opt_flush_merge, "flush_merge"},
	{Opt_noflush_merge, "noflush_merge"},
	{Opt_nobarrier, "nobarrier"},
	{Opt_fastboot, "fastboot"},
	{Opt_extent_cache, "extent_cache"},
	{Opt_noextent_cache, "noextent_cache"},
	{Opt_noinline_data, "noinline_data"},
	{Opt_data_flush, "data_flush"},
	{Opt_mode, "mode=%s"},
	{Opt_io_size_bits, "io_bits=%u"},
	{Opt_fault_injection, "fault_injection=%u"},
	{Opt_usrquota, "usrquota"},
	{Opt_grpquota, "grpquota"},
	{Opt_prjquota, "prjquota"},
	{Opt_err, NULL},
};

void f2fs_msg(struct super_block *sb, const char *level, const char *fmt, ...)
{
	struct va_format vaf;
	va_list args;

	va_start(args, fmt);
	vaf.fmt = fmt;
	vaf.va = &args;
	printk("%sF2FS-fs (%s): %pV\n", level, sb->s_id, &vaf);
	va_end(args);
}

static void init_once(void *foo)
{
	struct f2fs_inode_info *fi = (struct f2fs_inode_info *) foo;

	inode_init_once(&fi->vfs_inode);
}

static int parse_options(struct super_block *sb, char *options)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	struct request_queue *q;
	substring_t args[MAX_OPT_ARGS];
	char *p, *name;
	int arg = 0;

	if (!options)
		return 0;

	while ((p = strsep(&options, ",")) != NULL) {
		int token;
		if (!*p)
			continue;
		/*
		 * Initialize args struct so we know whether arg was
		 * found; some options take optional arguments.
		 */
		args[0].to = args[0].from = NULL;
		token = match_token(p, f2fs_tokens, args);

		switch (token) {
		case Opt_gc_background:
			name = match_strdup(&args[0]);

			if (!name)
				return -ENOMEM;
			if (strlen(name) == 2 && !strncmp(name, "on", 2)) {
				set_opt(sbi, BG_GC);
				clear_opt(sbi, FORCE_FG_GC);
			} else if (strlen(name) == 3 && !strncmp(name, "off", 3)) {
				clear_opt(sbi, BG_GC);
				clear_opt(sbi, FORCE_FG_GC);
			} else if (strlen(name) == 4 && !strncmp(name, "sync", 4)) {
				set_opt(sbi, BG_GC);
				set_opt(sbi, FORCE_FG_GC);
			} else {
				kfree(name);
				return -EINVAL;
			}
			kfree(name);
			break;
		case Opt_disable_roll_forward:
			set_opt(sbi, DISABLE_ROLL_FORWARD);
			break;
		case Opt_norecovery:
			/* this option mounts f2fs with ro */
			set_opt(sbi, DISABLE_ROLL_FORWARD);
			if (!f2fs_readonly(sb))
				return -EINVAL;
			break;
		case Opt_discard:
			q = bdev_get_queue(sb->s_bdev);
			if (blk_queue_discard(q)) {
				set_opt(sbi, DISCARD);
			} else if (!f2fs_sb_mounted_blkzoned(sb)) {
				f2fs_msg(sb, KERN_WARNING,
					"mounting with \"discard\" option, but "
					"the device does not support discard");
			}
			break;
		case Opt_nodiscard:
			if (f2fs_sb_mounted_blkzoned(sb)) {
				f2fs_msg(sb, KERN_WARNING,
					"discard is required for zoned block devices");
				return -EINVAL;
			}
			clear_opt(sbi, DISCARD);
			break;
		case Opt_noheap:
			set_opt(sbi, NOHEAP);
			break;
		case Opt_heap:
			clear_opt(sbi, NOHEAP);
			break;
#ifdef CONFIG_F2FS_FS_XATTR
		case Opt_user_xattr:
			set_opt(sbi, XATTR_USER);
			break;
		case Opt_nouser_xattr:
			clear_opt(sbi, XATTR_USER);
			break;
		case Opt_inline_xattr:
			set_opt(sbi, INLINE_XATTR);
			break;
		case Opt_noinline_xattr:
			clear_opt(sbi, INLINE_XATTR);
			break;
#else
		case Opt_user_xattr:
			f2fs_msg(sb, KERN_INFO,
				"user_xattr options not supported");
			break;
		case Opt_nouser_xattr:
			f2fs_msg(sb, KERN_INFO,
				"nouser_xattr options not supported");
			break;
		case Opt_inline_xattr:
			f2fs_msg(sb, KERN_INFO,
				"inline_xattr options not supported");
			break;
		case Opt_noinline_xattr:
			f2fs_msg(sb, KERN_INFO,
				"noinline_xattr options not supported");
			break;
#endif
#ifdef CONFIG_F2FS_FS_POSIX_ACL
		case Opt_acl:
			set_opt(sbi, POSIX_ACL);
			break;
		case Opt_noacl:
			clear_opt(sbi, POSIX_ACL);
			break;
#else
		case Opt_acl:
			f2fs_msg(sb, KERN_INFO, "acl options not supported");
			break;
		case Opt_noacl:
			f2fs_msg(sb, KERN_INFO, "noacl options not supported");
			break;
#endif
		case Opt_active_logs:
			if (args->from && match_int(args, &arg))
				return -EINVAL;
			if (arg != 2 && arg != 4 && arg != NR_CURSEG_TYPE)
				return -EINVAL;
			sbi->active_logs = arg;
			break;
		case Opt_disable_ext_identify:
			set_opt(sbi, DISABLE_EXT_IDENTIFY);
			break;
		case Opt_inline_data:
			set_opt(sbi, INLINE_DATA);
			break;
		case Opt_inline_dentry:
			set_opt(sbi, INLINE_DENTRY);
			break;
		case Opt_noinline_dentry:
			clear_opt(sbi, INLINE_DENTRY);
			break;
		case Opt_flush_merge:
			set_opt(sbi, FLUSH_MERGE);
			break;
		case Opt_noflush_merge:
			clear_opt(sbi, FLUSH_MERGE);
			break;
		case Opt_nobarrier:
			set_opt(sbi, NOBARRIER);
			break;
		case Opt_fastboot:
			set_opt(sbi, FASTBOOT);
			break;
		case Opt_extent_cache:
			set_opt(sbi, EXTENT_CACHE);
			break;
		case Opt_noextent_cache:
			clear_opt(sbi, EXTENT_CACHE);
			break;
		case Opt_noinline_data:
			clear_opt(sbi, INLINE_DATA);
			break;
		case Opt_data_flush:
			set_opt(sbi, DATA_FLUSH);
			break;
		case Opt_mode:
			name = match_strdup(&args[0]);

			if (!name)
				return -ENOMEM;
			if (strlen(name) == 8 &&
					!strncmp(name, "adaptive", 8)) {
				if (f2fs_sb_mounted_blkzoned(sb)) {
					f2fs_msg(sb, KERN_WARNING,
						 "adaptive mode is not allowed with "
						 "zoned block device feature");
					kfree(name);
					return -EINVAL;
				}
				set_opt_mode(sbi, F2FS_MOUNT_ADAPTIVE);
			} else if (strlen(name) == 3 &&
					!strncmp(name, "lfs", 3)) {
				set_opt_mode(sbi, F2FS_MOUNT_LFS);
			} else {
				kfree(name);
				return -EINVAL;
			}
			kfree(name);
			break;
		case Opt_io_size_bits:
			if (args->from && match_int(args, &arg))
				return -EINVAL;
			if (arg > __ilog2_u32(BIO_MAX_PAGES)) {
				f2fs_msg(sb, KERN_WARNING,
					"Not support %d, larger than %d",
					1 << arg, BIO_MAX_PAGES);
				return -EINVAL;
			}
			sbi->write_io_size_bits = arg;
			break;
		case Opt_fault_injection:
			if (args->from && match_int(args, &arg))
				return -EINVAL;
#ifdef CONFIG_F2FS_FAULT_INJECTION
			f2fs_build_fault_attr(sbi, arg);
			set_opt(sbi, FAULT_INJECTION);
#else
			f2fs_msg(sb, KERN_INFO,
				"FAULT_INJECTION was not selected");
#endif
			break;
#ifdef CONFIG_QUOTA
		case Opt_usrquota:
			set_opt(sbi, USRQUOTA);
			break;
		case Opt_grpquota:
			set_opt(sbi, GRPQUOTA);
			break;
		case Opt_prjquota:
			/* A raw feature bit alone never selects the project owner. */
			if (!sbi->raw_super || f2fs_extra_attr_profile_size(sbi,
				le32_to_cpu(sbi->raw_super->feature)) !=
				F2FS_EXTRA_ATTR_PROJECT_8B_SIZE)
				return -EINVAL;
			set_opt(sbi, PRJQUOTA);
			break;
#else
		case Opt_prjquota:
			return -EINVAL;
		case Opt_usrquota:
		case Opt_grpquota:
			f2fs_msg(sb, KERN_INFO,
					"quota operations not supported");
			break;
#endif
		default:
			f2fs_msg(sb, KERN_ERR,
				"Unrecognized mount option \"%s\" or missing value",
				p);
			return -EINVAL;
		}
	}

	if (F2FS_IO_SIZE_BITS(sbi) && !test_opt(sbi, LFS)) {
		f2fs_msg(sb, KERN_ERR,
				"Should set mode=lfs with %uKB-sized IO",
				F2FS_IO_SIZE_KB(sbi));
		return -EINVAL;
	}
	return 0;
}

static struct inode *f2fs_alloc_inode(struct super_block *sb)
{
	struct f2fs_inode_info *fi;

	fi = kmem_cache_alloc(f2fs_inode_cachep, GFP_F2FS_ZERO);
	if (!fi)
		return NULL;

	init_once((void *) fi);

	/* Initialize f2fs-specific inode info */
	fi->vfs_inode.i_version = 1;
	atomic_set(&fi->dirty_pages, 0);
	fi->i_current_depth = 1;
	fi->i_advise = 0;
	init_rwsem(&fi->i_sem);
	INIT_LIST_HEAD(&fi->dirty_list);
	INIT_LIST_HEAD(&fi->gdirty_list);
	INIT_LIST_HEAD(&fi->inmem_pages);
	mutex_init(&fi->inmem_lock);
	init_rwsem(&fi->dio_rwsem[READ]);
	init_rwsem(&fi->dio_rwsem[WRITE]);
	init_rwsem(&fi->i_mmap_sem);
#ifdef CONFIG_FS_VERITY
	spin_lock_init(&fi->verity_layout_lock);
	init_rwsem(&fi->verity_sync_sem);
	fi->verity_enabling = false;
	fi->verity_read_layout_valid = false;
	memset(&fi->verity_read_layout, 0, sizeof(fi->verity_read_layout));
	memset(&fi->verity_enable_layout, 0, sizeof(fi->verity_enable_layout));
#endif

#ifdef CONFIG_QUOTA
	fi->i_reserved_quota = 0;
#endif
	/* Will be used by directory only */
	fi->i_dir_level = F2FS_SB(sb)->dir_level;

	fi->i_extra_isize = 0;
	fi->i_projid = make_kprojid(&init_user_ns, F2FS_DEF_PROJID);

	return &fi->vfs_inode;
}

static int f2fs_drop_inode(struct inode *inode)
{
	int ret;
	/*
	 * This is to avoid a deadlock condition like below.
	 * writeback_single_inode(inode)
	 *  - f2fs_write_data_page
	 *    - f2fs_gc -> iput -> evict
	 *       - inode_wait_for_writeback(inode)
	 */
	if ((!inode_unhashed(inode) && inode->i_state & I_SYNC)) {
		/* A selected read-only/terminal inode must defer to actual
		 * eviction without private pretruncate or raw node mutation. */
		if (!inode->i_nlink && !is_bad_inode(inode) &&
		    !f2fs_hidden_selected_no_write(F2FS_I_SB(inode))) {
			/* to avoid evict_inode call simultaneously */
			atomic_inc(&inode->i_count);
			spin_unlock(&inode->i_lock);

			/* some remained atomic pages should discarded */
			if (f2fs_is_atomic_file(inode))
				drop_inmem_pages(inode);

			/* should remain fi->extent_tree for writepage */
			f2fs_destroy_extent_node(inode);

			sb_start_intwrite(inode->i_sb);
			f2fs_i_size_write(inode, 0);

			if (F2FS_HAS_BLOCKS(inode))
				f2fs_truncate(inode);

			sb_end_intwrite(inode->i_sb);

			fscrypt_put_encryption_info(inode, NULL);
			spin_lock(&inode->i_lock);
			atomic_dec(&inode->i_count);
		}
		trace_f2fs_drop_inode(inode, 0);
		return 0;
	}
	ret = generic_drop_inode(inode);
#ifdef CONFIG_F2FS_FS_ENCRYPTION
	/* The legacy I_SYNC handling above owns early detachment/writeback.
	 * Only consider fscrypt's advisory decision on the ordinary last ref.
	 */
	if (!ret)
		ret = fscrypt_drop_inode(inode);
#endif
	trace_f2fs_drop_inode(inode, ret);
	return ret;
}

int f2fs_inode_dirtied(struct inode *inode, bool sync)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);
	int ret = 0;

	spin_lock(&sbi->inode_lock[DIRTY_META]);
	if (is_inode_flag_set(inode, FI_DIRTY_INODE)) {
		ret = 1;
	} else {
		set_inode_flag(inode, FI_DIRTY_INODE);
		stat_inc_dirty_inode(sbi, DIRTY_META);
	}
	if (sync && list_empty(&F2FS_I(inode)->gdirty_list)) {
		list_add_tail(&F2FS_I(inode)->gdirty_list,
				&sbi->inode_list[DIRTY_META]);
		inc_page_count(sbi, F2FS_DIRTY_IMETA);
	}
	spin_unlock(&sbi->inode_lock[DIRTY_META]);
	return ret;
}

void f2fs_inode_synced(struct inode *inode)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);

	spin_lock(&sbi->inode_lock[DIRTY_META]);
	if (!is_inode_flag_set(inode, FI_DIRTY_INODE)) {
		spin_unlock(&sbi->inode_lock[DIRTY_META]);
		return;
	}
	if (!list_empty(&F2FS_I(inode)->gdirty_list)) {
		list_del_init(&F2FS_I(inode)->gdirty_list);
		dec_page_count(sbi, F2FS_DIRTY_IMETA);
	}
	clear_inode_flag(inode, FI_DIRTY_INODE);
	clear_inode_flag(inode, FI_AUTO_RECOVER);
	stat_dec_dirty_inode(F2FS_I_SB(inode), DIRTY_META);
	spin_unlock(&sbi->inode_lock[DIRTY_META]);
}

/*
 * f2fs_dirty_inode() is called from __mark_inode_dirty()
 *
 * We should call set_dirty_inode to write the dirty inode through write_inode.
 */
static void f2fs_dirty_inode(struct inode *inode, int flags)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);

	if (inode->i_ino == F2FS_NODE_INO(sbi) ||
			inode->i_ino == F2FS_META_INO(sbi))
		return;

	if (is_inode_flag_set(inode, FI_AUTO_RECOVER))
		clear_inode_flag(inode, FI_AUTO_RECOVER);

	f2fs_inode_dirtied(inode, false);
}

static void f2fs_i_callback(struct rcu_head *head)
{
	struct inode *inode = container_of(head, struct inode, i_rcu);
	kmem_cache_free(f2fs_inode_cachep, F2FS_I(inode));
}

static void f2fs_destroy_inode(struct inode *inode)
{
	call_rcu(&inode->i_rcu, f2fs_i_callback);
}

static void destroy_percpu_info(struct f2fs_sb_info *sbi)
{
	percpu_counter_destroy(&sbi->alloc_valid_block_count);
	percpu_counter_destroy(&sbi->total_valid_inode_count);
}

static void destroy_device_list(struct f2fs_sb_info *sbi)
{
	int i;

	for (i = 0; i < sbi->s_ndevs; i++) {
		blkdev_put(FDEV(i).bdev, FMODE_EXCL);
#ifdef CONFIG_BLK_DEV_ZONED
		kfree(FDEV(i).blkz_type);
#endif
	}
	kfree(sbi->devs);
}

static void f2fs_quota_off_umount(struct super_block *sb);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
static void f2fs_put_hidden_selected_super(struct f2fs_sb_info *sbi);
#endif
static void f2fs_put_super(struct super_block *sb)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	int i;

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED)) {
		f2fs_put_hidden_selected_super(sbi);
		goto destroy_managers;
	}
#endif
	f2fs_quota_off_umount(sb);

	/* prevent remaining shrinker jobs */
	mutex_lock(&sbi->umount_mutex);

	/*
	 * We don't need to do checkpoint when superblock is clean.
	 * But, the previous checkpoint was not done by umount, it needs to do
	 * clean checkpoint again.
	 */
	if (is_sbi_flag_set(sbi, SBI_IS_DIRTY) ||
			!is_set_ckpt_flags(sbi, CP_UMOUNT_FLAG)) {
		struct cp_control cpc = {
			.reason = CP_UMOUNT,
		};
		write_checkpoint_locked(sbi, &cpc);
	}

	/* be sure to wait for any on-going discard commands */
	f2fs_wait_discard_bios(sbi);

	if (f2fs_discard_en(sbi) && !sbi->discard_blks) {
		struct cp_control cpc = {
			.reason = CP_UMOUNT | CP_TRIMMED,
		};
		write_checkpoint_locked(sbi, &cpc);
	}

	/* write_checkpoint can update stat informaion */
	f2fs_destroy_stats(sbi);

	/*
	 * normally superblock is clean, so we need to release this.
	 * In addition, EIO will skip do checkpoint, we need this as well.
	 */
	release_ino_entry(sbi, true);

	f2fs_leave_shrinker(sbi);
	mutex_unlock(&sbi->umount_mutex);

	/* our cp_error case, we can wait for any writeback page */
	f2fs_flush_merged_writes(sbi);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	f2fs_wait_bio_lifetime(sbi);
#endif

	iput(sbi->node_inode);
	iput(sbi->meta_inode);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
destroy_managers:
#endif
#if defined(CONFIG_F2FS_FS_ENCRYPTION) || defined(CONFIG_FS_VERITY)
	/* All file pages are evicted; drain callbacks before releasing mount state. */
	f2fs_destroy_post_read_wq(sbi);
#endif
	/* destroy f2fs internal modules */
	destroy_node_manager(sbi);
	destroy_segment_manager(sbi);

	kfree(sbi->ckpt);

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (!is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_SYSFS_STOPPED))
#endif
		f2fs_exit_sysfs(sbi);

	sb->s_fs_info = NULL;
	if (sbi->s_chksum_driver)
		crypto_free_shash(sbi->s_chksum_driver);
	kfree(sbi->raw_super);

	destroy_device_list(sbi);
	if (sbi->write_io_dummy)
		mempool_destroy(sbi->write_io_dummy);
	destroy_percpu_info(sbi);
	for (i = 0; i < NR_PAGE_TYPE; i++)
		kfree(sbi->write_io[i]);
	kfree(sbi);
}

#ifdef CONFIG_QUOTA
static int f2fs_sync_fs_common(struct super_block *sb, int sync,
					bool quota_locked)
#else
int f2fs_sync_fs(struct super_block *sb, int sync)
#endif
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	int err = 0;

	trace_f2fs_sync_fs(sb, sync);

	if (unlikely(is_sbi_flag_set(sbi, SBI_POR_DOING)))
		return -EAGAIN;

	if (sync) {
		struct cp_control cpc;

		cpc.reason = __get_cp_reason(sbi);

		mutex_lock(&sbi->gc_mutex);
#ifdef CONFIG_QUOTA
		err = quota_locked ? write_checkpoint_locked(sbi, &cpc) :
					write_checkpoint(sbi, &cpc);
#else
		err = write_checkpoint(sbi, &cpc);
#endif
		mutex_unlock(&sbi->gc_mutex);
	}
	f2fs_trace_ios(NULL, 1);

	return err;
}

#ifdef CONFIG_QUOTA
int f2fs_sync_fs(struct super_block *sb, int sync)
{
	int err;

	if (!sync || !f2fs_has_any_hidden_quota_identity(F2FS_SB(sb)))
		return f2fs_sync_fs_common(sb, sync, false);
	/* Own the complete sync before acquiring gc_mutex. */
	if (!down_read_trylock(&sb->s_umount))
		return -EAGAIN;
	err = f2fs_sync_fs_common(sb, sync, true);
	up_read(&sb->s_umount);
	return err;
}

/* The VFS sync_fs callback, remount and owned background sync hold s_umount. */
int f2fs_sync_fs_locked(struct super_block *sb, int sync)
{
	return f2fs_sync_fs_common(sb, sync, true);
}
#else
#define f2fs_sync_fs_locked f2fs_sync_fs
#endif

static int f2fs_freeze(struct super_block *sb)
{
	if (f2fs_readonly(sb))
		return 0;

	/* IO error happened before */
	if (unlikely(f2fs_cp_error(F2FS_SB(sb))))
		return -EIO;

	/* must be clean, since sync_filesystem() was already called */
	if (is_sbi_flag_set(F2FS_SB(sb), SBI_IS_DIRTY))
		return -EINVAL;
	return 0;
}

static int f2fs_unfreeze(struct super_block *sb)
{
	return 0;
}

#ifdef CONFIG_QUOTA
static int f2fs_hidden_qcop_state(struct f2fs_sb_info *sbi, int type,
				 bool write);

/*
 * Adapt upstream project statfs to native quota bytes. Report a conservative
 * intersection of the filesystem's global and project's available space.
 * Subtract allocated and reserved bytes before rounding to full F2FS
 * blocks, without adding two signed quota quantities. A nonzero limit
 * smaller than one block is still a limit, not unlimited quota.
 */
static int f2fs_project_statfs_apply(struct kstatfs *buf,
				     const struct mem_dqblk *dq, unsigned int bits)
{
	u64 limit, remaining;

	if (bits != F2FS_BLKSIZE_BITS || buf->f_bsize != F2FS_BLKSIZE ||
	    dq->dqb_bsoftlimit < 0 || dq->dqb_bhardlimit < 0 ||
	    dq->dqb_curspace < 0 || dq->dqb_rsvspace < 0 ||
	    dq->dqb_isoftlimit < 0 || dq->dqb_ihardlimit < 0 ||
	    dq->dqb_curinodes < 0)
		return -EINVAL;

	limit = min_not_zero(dq->dqb_bsoftlimit, dq->dqb_bhardlimit);
	if (limit) {
		remaining = limit > (u64)dq->dqb_curspace ?
				limit - dq->dqb_curspace : 0;
		remaining = remaining > (u64)dq->dqb_rsvspace ?
				remaining - dq->dqb_rsvspace : 0;
		buf->f_blocks = min(buf->f_blocks, limit >> bits);
		buf->f_bfree = min(buf->f_bfree, remaining >> bits);
		buf->f_bavail = min(buf->f_bavail, remaining >> bits);
	}
	limit = min_not_zero(dq->dqb_isoftlimit, dq->dqb_ihardlimit);
	if (limit) {
		remaining = limit > (u64)dq->dqb_curinodes ?
				limit - dq->dqb_curinodes : 0;
		buf->f_files = min(buf->f_files, limit);
		buf->f_ffree = min(buf->f_ffree, remaining);
	}
	return 0;
}

/*
 * Statfs can already own s_umount read (ustat) or run on a frozen
 * filesystem. Use the actual no-instantiation quota snapshot; never
 * acquire a mount writer or invoke ordinary dqget/dqput here.
 *
 * Lifecycle reader protects provider and limit-enable state, not numeric
 * usage. Project namespace protection is needed to observe the inode's
 * identity, but must be dropped before the generic quota mutexes. After
 * the read, recheck the same identity and owner before applying limits.
 */
static int f2fs_project_statfs(struct inode *inode, struct kstatfs *buf)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);
	struct f2fs_inode_info *fi = F2FS_I(inode);
	struct super_block *sb = inode->i_sb;
	struct mem_dqblk dq;
	kprojid_t projid;
	int ret = 0;

	/* A statfs racing a project flag/limit change is advisory. Skip
	 * ordinary global views early, then recheck selected views locked. */
	if (!S_ISDIR(inode->i_mode) ||
	    !f2fs_has_project_hidden_quota_identity(sbi) ||
	    !(ACCESS_ONCE(fi->i_flags) & F2FS_PROJINHERIT_FL) ||
	    !sb_has_quota_limits_enabled(sb, PRJQUOTA))
		return 0;
	if (!f2fs_hidden_quota_lifecycle_tryget(sbi))
		return -EAGAIN;
	if (!sb_has_quota_limits_enabled(sb, PRJQUOTA))
		goto out_lifecycle;
	if (!down_read_trylock(&sbi->project_namespace_sem)) {
		ret = -EAGAIN;
		goto out_lifecycle;
	}
	if (!(ACCESS_ONCE(fi->i_flags) & F2FS_PROJINHERIT_FL)) {
		up_read(&sbi->project_namespace_sem);
		goto out_lifecycle;
	}
	if (!f2fs_project_ops_selected(sbi) ||
	    fi->i_extra_isize != F2FS_EXTRA_ATTR_PROJECT_8B_SIZE ||
	    !f2fs_valid_project_id(fi->i_projid) || IS_NOQUOTA(inode)) {
		up_read(&sbi->project_namespace_sem);
		ret = -EIO;
		goto out_lifecycle;
	}
	projid = fi->i_projid;
	up_read(&sbi->project_namespace_sem);

	ret = f2fs_hidden_qcop_state(sbi, PRJQUOTA, false);
	if (ret)
		goto out_lifecycle;
	ret = dquot_read_project_snapshot(sb, projid, &dq);
	if (ret)
		goto out_lifecycle;
	ret = f2fs_hidden_qcop_state(sbi, PRJQUOTA, false);
	if (ret)
		goto out_lifecycle;
	if (!down_read_trylock(&sbi->project_namespace_sem)) {
		ret = -EAGAIN;
		goto out_lifecycle;
	}
	if (!(ACCESS_ONCE(fi->i_flags) & F2FS_PROJINHERIT_FL) ||
	    !projid_eq(fi->i_projid, projid) ||
	    fi->i_extra_isize != F2FS_EXTRA_ATTR_PROJECT_8B_SIZE ||
	    IS_NOQUOTA(inode)) {
		ret = -EAGAIN;
		goto out_namespace;
	}
	ret = f2fs_project_statfs_apply(buf, &dq, sb->s_blocksize_bits);
out_namespace:
	up_read(&sbi->project_namespace_sem);
out_lifecycle:
	f2fs_hidden_quota_lifecycle_put(sbi);
	return ret;
}
#endif

static int f2fs_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct super_block *sb = dentry->d_sb;
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	u64 id = huge_encode_dev(sb->s_bdev->bd_dev);
	block_t total_count, user_block_count, start_count, ovp_count;
	u64 avail_node_count;

	total_count = le64_to_cpu(sbi->raw_super->block_count);
	user_block_count = sbi->user_block_count;
	start_count = le32_to_cpu(sbi->raw_super->segment0_blkaddr);
	ovp_count = SM_I(sbi)->ovp_segments << sbi->log_blocks_per_seg;
	buf->f_type = F2FS_SUPER_MAGIC;
	buf->f_bsize = sbi->blocksize;

	buf->f_blocks = total_count - start_count;
	buf->f_bfree = user_block_count - valid_user_blocks(sbi) + ovp_count;
	buf->f_bavail = user_block_count - valid_user_blocks(sbi) -
						sbi->reserved_blocks;

	avail_node_count = sbi->total_node_count - F2FS_RESERVED_NODE_NUM;

	if (avail_node_count > user_block_count) {
		buf->f_files = user_block_count;
		buf->f_ffree = buf->f_bavail;
	} else {
		buf->f_files = avail_node_count;
		buf->f_ffree = min(avail_node_count - valid_node_count(sbi),
					buf->f_bavail);
	}

	buf->f_namelen = F2FS_NAME_LEN;
	buf->f_fsid.val[0] = (u32)id;
	buf->f_fsid.val[1] = (u32)(id >> 32);

#ifdef CONFIG_QUOTA
	return f2fs_project_statfs(d_inode(dentry), buf);
#else
	return 0;
#endif
}

static int f2fs_show_options(struct seq_file *seq, struct dentry *root)
{
	struct f2fs_sb_info *sbi = F2FS_SB(root->d_sb);

	if (!f2fs_readonly(sbi->sb) && test_opt(sbi, BG_GC)) {
		if (test_opt(sbi, FORCE_FG_GC))
			seq_printf(seq, ",background_gc=%s", "sync");
		else
			seq_printf(seq, ",background_gc=%s", "on");
	} else {
		seq_printf(seq, ",background_gc=%s", "off");
	}
	if (test_opt(sbi, DISABLE_ROLL_FORWARD))
		seq_puts(seq, ",disable_roll_forward");
	if (test_opt(sbi, DISCARD))
		seq_puts(seq, ",discard");
	if (test_opt(sbi, NOHEAP))
		seq_puts(seq, ",no_heap");
	else
		seq_puts(seq, ",heap");
#ifdef CONFIG_F2FS_FS_XATTR
	if (test_opt(sbi, XATTR_USER))
		seq_puts(seq, ",user_xattr");
	else
		seq_puts(seq, ",nouser_xattr");
	if (test_opt(sbi, INLINE_XATTR))
		seq_puts(seq, ",inline_xattr");
	else
		seq_puts(seq, ",noinline_xattr");
#endif
#ifdef CONFIG_F2FS_FS_POSIX_ACL
	if (test_opt(sbi, POSIX_ACL))
		seq_puts(seq, ",acl");
	else
		seq_puts(seq, ",noacl");
#endif
	if (test_opt(sbi, DISABLE_EXT_IDENTIFY))
		seq_puts(seq, ",disable_ext_identify");
	if (test_opt(sbi, INLINE_DATA))
		seq_puts(seq, ",inline_data");
	else
		seq_puts(seq, ",noinline_data");
	if (test_opt(sbi, INLINE_DENTRY))
		seq_puts(seq, ",inline_dentry");
	else
		seq_puts(seq, ",noinline_dentry");
	if (!f2fs_readonly(sbi->sb) && test_opt(sbi, FLUSH_MERGE))
		seq_puts(seq, ",flush_merge");
	if (test_opt(sbi, NOBARRIER))
		seq_puts(seq, ",nobarrier");
	if (test_opt(sbi, FASTBOOT))
		seq_puts(seq, ",fastboot");
	if (test_opt(sbi, EXTENT_CACHE))
		seq_puts(seq, ",extent_cache");
	else
		seq_puts(seq, ",noextent_cache");
	if (test_opt(sbi, DATA_FLUSH))
		seq_puts(seq, ",data_flush");

	seq_puts(seq, ",mode=");
	if (test_opt(sbi, ADAPTIVE))
		seq_puts(seq, "adaptive");
	else if (test_opt(sbi, LFS))
		seq_puts(seq, "lfs");
	seq_printf(seq, ",active_logs=%u", sbi->active_logs);
	if (F2FS_IO_SIZE_BITS(sbi))
		seq_printf(seq, ",io_size=%uKB", F2FS_IO_SIZE_KB(sbi));
#ifdef CONFIG_F2FS_FAULT_INJECTION
	if (test_opt(sbi, FAULT_INJECTION))
		seq_printf(seq, ",fault_injection=%u",
				sbi->fault_info.inject_rate);
#endif
#ifdef CONFIG_QUOTA
	if (test_opt(sbi, USRQUOTA))
		seq_puts(seq, ",usrquota");
	if (test_opt(sbi, GRPQUOTA))
		seq_puts(seq, ",grpquota");
	if (test_opt(sbi, PRJQUOTA))
		seq_puts(seq, ",prjquota");
#endif

	return 0;
}

static void default_options(struct f2fs_sb_info *sbi)
{
	/* init some FS parameters */
	sbi->active_logs = NR_CURSEG_TYPE;

	set_opt(sbi, BG_GC);
	set_opt(sbi, INLINE_XATTR);
	set_opt(sbi, INLINE_DATA);
	set_opt(sbi, INLINE_DENTRY);
	set_opt(sbi, EXTENT_CACHE);
	set_opt(sbi, NOHEAP);
	set_opt(sbi, FLUSH_MERGE);
	if (f2fs_sb_mounted_blkzoned(sbi->sb)) {
		set_opt_mode(sbi, F2FS_MOUNT_LFS);
		set_opt(sbi, DISCARD);
	} else {
		set_opt_mode(sbi, F2FS_MOUNT_ADAPTIVE);
	}

#ifdef CONFIG_F2FS_FS_XATTR
	set_opt(sbi, XATTR_USER);
#endif
#ifdef CONFIG_F2FS_FS_POSIX_ACL
	set_opt(sbi, POSIX_ACL);
#endif

#ifdef CONFIG_F2FS_FAULT_INJECTION
	f2fs_build_fault_attr(sbi, 0);
#endif
}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
/* Identity is immutable under s_umount. Live mode changes are limited to
 * the already selected clean owner and its exact typed provider. */
static unsigned int f2fs_hidden_live_required(struct f2fs_sb_info *sbi)
{
	unsigned int required = f2fs_hidden_quota_required(sbi);

	if (!is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) ||
	    required != f2fs_hidden_quota_provider_mask(sbi))
		return 0;
	if (required == F2FS_HIDDEN_QUOTA_MASK)
		return required;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_PROJECT_CLEAN
	if (required == F2FS_HIDDEN_PROJECT_QUOTA_MASK)
		return required;
#endif
	return 0;
}

static int f2fs_remount_hidden_selected(struct super_block *sb, int *flags, char *data);
#endif

static int f2fs_remount(struct super_block *sb, int *flags, char *data)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	struct f2fs_mount_info org_mount_opt;
	unsigned long old_sb_flags;
	int err, active_logs;
	bool need_restart_gc = false;
	bool need_stop_gc = false;
	bool no_extent_cache = !test_opt(sbi, EXTENT_CACHE);
#ifdef CONFIG_F2FS_FAULT_INJECTION
	struct f2fs_fault_info ffi = sbi->fault_info;
#endif

	/*
	 * Save the old mount options in case we
	 * need to restore them.
	 */
	org_mount_opt = sbi->mount_opt;
	old_sb_flags = sb->s_flags;
	active_logs = sbi->active_logs;

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED)) {
		if (!f2fs_hidden_live_required(sbi))
			return -EOPNOTSUPP;
		return f2fs_remount_hidden_selected(sb, flags, data);
	}
#endif

	/* recover superblocks we couldn't write due to previous RO mount */
	if (!(*flags & MS_RDONLY) && is_sbi_flag_set(sbi, SBI_NEED_SB_WRITE)) {
		err = f2fs_commit_super(sbi, false);
		f2fs_msg(sb, KERN_INFO,
			"Try to recover all the superblocks, ret: %d", err);
		if (!err)
			clear_sbi_flag(sbi, SBI_NEED_SB_WRITE);
	}

	default_options(sbi);

	/* parse mount options */
	err = parse_options(sb, data);
	if (err)
		goto restore_opts;

	/*
	 * Previous and new state of filesystem is RO,
	 * so skip checking GC and FLUSH_MERGE conditions.
	 */
	if (f2fs_readonly(sb) && (*flags & MS_RDONLY))
		goto skip;

	/* An initial RO mount has no flush controller. The direct flush
	 * path also needs it, even when flush merging stays disabled.
	 * Establish it before exposing RW to quota resume or GC.
	 */
	if (f2fs_readonly(sb) && !(*flags & MS_RDONLY)) {
		err = f2fs_prepare_flush_cmd_control(sbi);
		if (err)
			goto restore_opts;
	}

	if (!f2fs_readonly(sb) && (*flags & MS_RDONLY)) {
		err = dquot_suspend(sb, -1);
		if (err < 0)
			goto restore_opts;
	} else {
		/* dquot_resume needs RW */
		sb->s_flags &= ~MS_RDONLY;
		dquot_resume(sb, -1);
	}

	/* disallow enable/disable extent_cache dynamically */
	if (no_extent_cache == !!test_opt(sbi, EXTENT_CACHE)) {
		err = -EINVAL;
		f2fs_msg(sbi->sb, KERN_WARNING,
				"switch extent_cache option is not allowed");
		goto restore_opts;
	}

	/*
	 * We stop the GC thread if FS is mounted as RO
	 * or if background_gc = off is passed in mount
	 * option. Also sync the filesystem.
	 */
	if ((*flags & MS_RDONLY) || !test_opt(sbi, BG_GC)) {
		if (sbi->gc_thread) {
			stop_gc_thread(sbi);
			need_restart_gc = true;
		}
	} else if (!sbi->gc_thread) {
		err = start_gc_thread(sbi);
		if (err)
			goto restore_opts;
		need_stop_gc = true;
	}

	if (*flags & MS_RDONLY) {
		writeback_inodes_sb(sb, WB_REASON_SYNC);
		sync_inodes_sb(sb);

		set_sbi_flag(sbi, SBI_IS_DIRTY);
		set_sbi_flag(sbi, SBI_IS_CLOSE);
		f2fs_sync_fs_locked(sb, 1);
		clear_sbi_flag(sbi, SBI_IS_CLOSE);
	}

	/*
	 * We stop issue flush thread if FS is mounted as RO
	 * or if flush_merge is not passed in mount option.
	 */
	if ((*flags & MS_RDONLY) || !test_opt(sbi, FLUSH_MERGE)) {
		clear_opt(sbi, FLUSH_MERGE);
		destroy_flush_cmd_control(sbi, false);
	} else {
		err = create_flush_cmd_control(sbi);
		if (err)
			goto restore_gc;
	}
skip:
	/* Update the POSIXACL Flag */
	sb->s_flags = (sb->s_flags & ~MS_POSIXACL) |
		(test_opt(sbi, POSIX_ACL) ? MS_POSIXACL : 0);

	return 0;
restore_gc:
	if (need_restart_gc) {
		if (start_gc_thread(sbi))
			f2fs_msg(sbi->sb, KERN_WARNING,
				"background gc thread has stopped");
	} else if (need_stop_gc) {
		stop_gc_thread(sbi);
	}
restore_opts:
	sbi->mount_opt = org_mount_opt;
	sbi->active_logs = active_logs;
	sb->s_flags = old_sb_flags;
#ifdef CONFIG_F2FS_FAULT_INJECTION
	sbi->fault_info = ffi;
#endif
	return err;
}

#ifdef CONFIG_QUOTA
static bool f2fs_hidden_quota_load_inode(struct f2fs_sb_info *sbi, int type,
						struct inode *inode);

/*
 * Pin the active quota inode, not a new iget of the on-disk system inode.
 * The caller holds s_umount until writeback completes and must not hold
 * dqonoff_mutex. NULL means the selected type is inactive; the caller
 * owns an ordinary iput() reference on success.
 */
static bool f2fs_project_quota_active_inode(struct f2fs_sb_info *sbi, int type,
						struct inode *inode);

struct inode *f2fs_grab_active_hidden_quota_inode(struct f2fs_sb_info *sbi,
						int type)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	struct inode *inode, *ret = NULL;
	unsigned int required;

	lockdep_assert_held(&sb->s_umount);
	required = f2fs_hidden_quota_provider_mask(sbi);
	if (type < 0 || type >= MAXQUOTAS || !(required & (1U << type)))
		return ERR_PTR(-EINVAL);
	mutex_lock(&dqopt->dqonoff_mutex);
	if (!sb_has_quota_active(sb, type))
		goto out;

	inode = dqopt->files[type];
	if (!(dqopt->flags & DQUOT_QUOTA_SYS_FILE) ||
			!test_bit(DQF_SYS_FILE_B, &dqopt->info[type].dqi_flags) ||
			dqopt->info[type].dqi_fmt_id != QFMT_VFS_V1 ||
			(required == F2FS_HIDDEN_PROJECT_QUOTA_MASK ?
			 !f2fs_project_quota_active_inode(sbi, type, inode) :
			 !f2fs_hidden_quota_load_inode(sbi, type, inode))) {
		ret = ERR_PTR(-EIO);
		goto out;
	}
	ret = igrab(inode);
	if (!ret)
		ret = ERR_PTR(-EIO);
out:
	mutex_unlock(&dqopt->dqonoff_mutex);
	return ret;
}

/* Read data from quotafile */
static ssize_t f2fs_quota_read(struct super_block *sb, int type, char *data,
			       size_t len, loff_t off)
{
	struct inode *inode = sb_dqopt(sb)->files[type];
	struct address_space *mapping = inode->i_mapping;
	block_t blkidx = F2FS_BYTES_TO_BLK(off);
	int offset = off & (sb->s_blocksize - 1);
	int tocopy;
	size_t toread;
	loff_t i_size = i_size_read(inode);
	struct page *page;
	char *kaddr;

	if (off > i_size)
		return 0;

	if (off + len > i_size)
		len = i_size - off;
	toread = len;
	while (toread > 0) {
		tocopy = min_t(unsigned long, sb->s_blocksize - offset, toread);
repeat:
		page = read_cache_page_gfp(mapping, blkidx, GFP_NOFS);
		if (IS_ERR(page))
			return PTR_ERR(page);

		lock_page(page);

		if (unlikely(page->mapping != mapping)) {
			f2fs_put_page(page, 1);
			goto repeat;
		}
		if (unlikely(!PageUptodate(page))) {
			f2fs_put_page(page, 1);
			return -EIO;
		}

		kaddr = kmap_atomic(page);
		memcpy(data, kaddr + offset, tocopy);
		kunmap_atomic(kaddr);
		f2fs_put_page(page, 1);

		offset = 0;
		toread -= tocopy;
		data += tocopy;
		blkidx++;
	}
	return len;
}

/* Write to quotafile */
static ssize_t f2fs_quota_write(struct super_block *sb, int type,
				const char *data, size_t len, loff_t off)
{
	struct inode *inode = sb_dqopt(sb)->files[type];
	struct address_space *mapping = inode->i_mapping;
	const struct address_space_operations *a_ops = mapping->a_ops;
	int offset = off & (sb->s_blocksize - 1);
	size_t towrite = len;
	struct page *page;
	char *kaddr;
	int err = 0;
	int tocopy, copied;
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	bool hidden = f2fs_is_hidden_quota_io(inode);

	if (hidden) {
		lockdep_assert_held(&sbi->hidden_quota_sem);
		if (is_sbi_flag_set(sbi, SBI_QUOTA_TERMINAL_DETACH))
			return -EIO;
		if (f2fs_hidden_selected_no_write(sbi))
			return -EROFS;
	}

	while (towrite > 0) {
		/* Each chunk can allocate; do not admit another after RO. */
		if (hidden && f2fs_hidden_selected_no_write(sbi)) {
			err = f2fs_hidden_terminal_no_write(sbi) ? -EIO : -EROFS;
			break;
		}
		tocopy = min_t(unsigned long, sb->s_blocksize - offset,
								towrite);

		err = a_ops->write_begin(NULL, mapping, off, tocopy, 0,
							&page, NULL);
		if (unlikely(err))
			break;

		kaddr = kmap_atomic(page);
		memcpy(kaddr + offset, data, tocopy);
		kunmap_atomic(kaddr);
		flush_dcache_page(page);

		copied = a_ops->write_end(NULL, mapping, off, tocopy, tocopy,
						page, NULL);
		if (hidden) {
			if (copied < 0 || copied > tocopy) {
				err = copied < 0 ? copied : -EIO;
				break;
			}
			towrite -= copied;
			if (copied != tocopy) {
				err = -EIO;
				break;
			}
		} else {
			towrite -= tocopy;
		}
		offset = 0;
		off += tocopy;
		data += tocopy;
		cond_resched();
	}

	if (len == towrite)
		return err;
	inode->i_version++;
	inode->i_mtime = inode->i_ctime = current_time(inode);
	f2fs_mark_inode_dirty_sync(inode, false);
	if (hidden)
		f2fs_hidden_quota_mark_pending(sbi);
	return len - towrite;
}

static qsize_t *f2fs_get_reserved_space(struct inode *inode)
{
	return &F2FS_I(inode)->i_reserved_quota;
}

/*
 * The caller owns s_umount (read or write), not cp_rwsem or dqonoff_mutex.
 * Write the selected active hidden quota structures and submit their pages.
 * A later checkpoint must complete those pages and consume pending state.
 * This is not a quota enable operation or a durable checkpoint.
 */
int f2fs_sync_hidden_quota_locked(struct f2fs_sb_info *sbi, int type)
{
	struct super_block *sb = sbi->sb;
	unsigned int mask = f2fs_hidden_quota_provider_mask(sbi);
	bool active = false;
	int cnt, ret;

	if (type != -1 && !f2fs_hidden_quota_provider_type(sbi, type))
		return -EINVAL;

	lockdep_assert_held(&sb->s_umount);
	if (!mask)
		return -EINVAL;
	if (f2fs_readonly(sb))
		return -EROFS;
	if (is_sbi_flag_set(sbi, SBI_POR_DOING))
		return -EAGAIN;
	if (is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) || f2fs_cp_error(sbi))
		return -EIO;

	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		struct inode *inode;

		if (!(mask & (1U << cnt)) || (type != -1 && cnt != type))
			continue;

		inode = f2fs_grab_active_hidden_quota_inode(sbi, cnt);
		if (IS_ERR(inode)) {
			f2fs_hidden_quota_mark_repair(sbi);
			return PTR_ERR(inode);
		}
		if (!inode)
			continue;

		active = true;
		/* The quota callbacks and each data page acquire their own locks. */
		ret = dquot_writeback_dquots_checked(sb, cnt);
		if (ret) {
			f2fs_hidden_quota_mark_repair(sbi);
			iput(inode);
			return ret;
		}
		ret = filemap_fdatawrite(inode->i_mapping);
		if (ret == -EAGAIN)
			f2fs_hidden_quota_mark_pending(sbi);
		else if (ret)
			f2fs_hidden_quota_mark_repair(sbi);
		else if (is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) ||
				f2fs_cp_error(sbi)) {
			f2fs_hidden_quota_mark_repair(sbi);
			ret = -EIO;
		} else if (get_dirty_pages(inode)) {
			/* New quota work can arrive during submission. */
			f2fs_hidden_quota_mark_pending(sbi);
			ret = -EAGAIN;
		}
		iput(inode);
		if (ret)
			return ret;
	}

	return active ? 0 : -ESRCH;
}

/* Background caller that does not own s_umount. Never infer lock ownership. */
int f2fs_sync_hidden_quota_trylock(struct f2fs_sb_info *sbi, int type)
{
	struct super_block *sb = sbi->sb;
	int ret;

	if (!down_read_trylock(&sb->s_umount))
		return -EAGAIN;
	ret = f2fs_sync_hidden_quota_locked(sbi, type);
	up_read(&sb->s_umount);
	return ret;
}

/*
 * Drain the pages of a disabled hidden quota type using an owned inode
 * reference from before quota-off. The caller holds s_umount for write
 * and has quiesced ordinary quota users. Keep the hidden provider selected.
 * The caller still owns the reference and the eventual checkpoint.
 */
static int f2fs_drain_hidden_quota_inode_common(struct f2fs_sb_info *sbi,
			int type, struct inode *inode, bool rollback)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	int ret = 0;

	if (!f2fs_hidden_quota_provider_type(sbi, type) || !inode ||
			inode->i_sb != sb || !f2fs_is_hidden_quota_io(inode) ||
			inode->i_ino != sbi->hidden_quota_nid[type] ||
			!S_ISREG(inode->i_mode) || !IS_NOQUOTA(inode))
		return -EINVAL;

	lockdep_assert_held(&sb->s_umount);
	mutex_lock(&dqopt->dqonoff_mutex);
	if (!(dqopt->flags & DQUOT_QUOTA_SYS_FILE) ||
			sb_has_quota_loaded(sb, type) ||
			sb_has_quota_suspended(sb, type) || dqopt->files[type] ||
			dqopt->ops[type])
		ret = -EBUSY;
	mutex_unlock(&dqopt->dqonoff_mutex);
	if (ret)
		return ret;

	if (f2fs_readonly(sb))
		return -EROFS;
	if (is_sbi_flag_set(sbi, SBI_POR_DOING))
		return -EAGAIN;
	if (f2fs_cp_error(sbi))
		return -EIO;

	/* Exclusive mount ownership pins the disabled inode; pages lock CP. */
	ret = filemap_write_and_wait(inode->i_mapping);
	if (ret == -EAGAIN)
		f2fs_hidden_quota_mark_pending(sbi);
	else if (ret)
		f2fs_hidden_quota_mark_repair(sbi);
	else if ((!rollback && is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR)) ||
			f2fs_cp_error(sbi)) {
		f2fs_hidden_quota_mark_repair(sbi);
		ret = -EIO;
	} else if (get_dirty_pages(inode)) {
		f2fs_hidden_quota_mark_pending(sbi);
		ret = -EAGAIN;
	}
	return ret;
}

int f2fs_drain_hidden_quota_inode_locked(struct f2fs_sb_info *sbi, int type,
						struct inode *inode)
{
	return f2fs_drain_hidden_quota_inode_common(sbi, type, inode, false);
}

/*
 * Clean full quota-off for one type, not a user-visible limit toggle.
 * As soon as generic quota-off is attempted, transfer the extra inode
 * reference to the caller, even on an error. It prevents eviction of
 * final quota pages and must be retained through final drain/checkpoint
 * or explicit abort cleanup. Before quota-off an error leaves the type
 * active and no reference is transferred. No quota state is fabricated.
 */
int f2fs_off_hidden_quota_locked(struct f2fs_sb_info *sbi, int type,
						struct inode **held)
{
	struct inode *inode;
	int ret;

	if (!held || *held || !f2fs_hidden_quota_provider_type(sbi, type))
		return -EINVAL;

	lockdep_assert_held(&sbi->sb->s_umount);
	if (!f2fs_hidden_quota_cp_enabled(sbi))
		return -EINVAL;

	inode = f2fs_grab_active_hidden_quota_inode(sbi, type);
	if (IS_ERR(inode)) {
		f2fs_hidden_quota_mark_repair(sbi);
		return PTR_ERR(inode);
	}
	if (!inode)
		return -ESRCH;

	ret = f2fs_sync_hidden_quota_locked(sbi, type);
	if (ret) {
		iput(inode);
		return ret;
	}

	*held = inode;
	ret = dquot_quota_off(sbi->sb, type);
	if (ret) {
		f2fs_hidden_quota_mark_repair(sbi);
		return ret;
	}

	return f2fs_drain_hidden_quota_inode_locked(sbi, type, inode);
}

/*
 * A clean quota transition requires an actual checkpoint pack, not a clean
 * fast-path return or a quota skip marker. Caller owns s_umount and gc_mutex.
 */
static int f2fs_hidden_quota_checkpoint_locked(struct f2fs_sb_info *sbi,
						int reason)
{
	struct cp_control cpc = { .reason = reason };
	unsigned long long version = cur_cp_version(F2FS_CKPT(sbi));
	int ret;

	lockdep_assert_held(&sbi->sb->s_umount);
	lockdep_assert_held(&sbi->gc_mutex);

	if (f2fs_cp_error(sbi) ||
			is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR))
		return -EIO;

	set_sbi_flag(sbi, SBI_IS_DIRTY);
	ret = write_checkpoint_locked(sbi, &cpc);
	if (ret)
		return ret;
	if (f2fs_cp_error(sbi) ||
			is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR))
		return -EIO;
	if (cur_cp_version(F2FS_CKPT(sbi)) == version ||
			f2fs_hidden_quota_cp_pending(sbi) ||
			is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG))
		return -EAGAIN;
	return 0;
}

/*
 * Consume pending structure/page work only after every selected quota-off
 * and page drain succeeded. All ordinary quota users are quiesced and
 * the caller still owns every selected live system inode reference.
 */
static int f2fs_consume_hidden_quota_drained_locked(struct f2fs_sb_info *sbi,
						struct inode **held)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	unsigned int mask = f2fs_hidden_quota_provider_mask(sbi);
	int cnt, ret = 0;

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&sbi->gc_mutex);
	if (!mask || f2fs_hidden_quota_refs_mask(held) != mask)
		return -EINVAL;

	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		if (!(mask & (1U << cnt)))
			continue;
		if (!held[cnt] || held[cnt]->i_sb != sb ||
				held[cnt]->i_ino != sbi->hidden_quota_nid[cnt] ||
				!f2fs_is_hidden_quota_io(held[cnt]) ||
				!IS_NOQUOTA(held[cnt]) ||
				!S_ISREG(held[cnt]->i_mode))
			return -EINVAL;
	}

	mutex_lock(&dqopt->dqonoff_mutex);
	if (!(dqopt->flags & DQUOT_QUOTA_SYS_FILE))
		ret = -EINVAL;
	for (cnt = 0; cnt < MAXQUOTAS; cnt++)
		if (sb_has_quota_loaded(sb, cnt) ||
				sb_has_quota_suspended(sb, cnt) ||
				dqopt->files[cnt] || dqopt->ops[cnt])
			ret = -EBUSY;
	mutex_unlock(&dqopt->dqonoff_mutex);
	if (ret)
		return ret;

	f2fs_lock_all(sbi);
	if (!down_write_trylock(&sbi->hidden_quota_sem)) {
		ret = -EAGAIN;
		goto out_unlock;
	}
	if (f2fs_cp_error(sbi) ||
			is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR)) {
		ret = -EIO;
		goto out_sem;
	}
	if (is_sbi_flag_set(sbi, SBI_QUOTA_SKIP_FLUSH) ||
			is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG) ||
			atomic_read(&sbi->hidden_quota_dirty_pages)) {
		ret = -EAGAIN;
		goto out_sem;
	}
	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		struct inode *inode = held[cnt];

		if (!(mask & (1U << cnt)))
			continue;
		if (get_dirty_pages(inode) ||
				mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
				mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
			ret = -EAGAIN;
			goto out_sem;
		}
	}

	clear_sbi_flag(sbi, SBI_QUOTA_NEED_FLUSH);
	set_sbi_flag(sbi, SBI_IS_DIRTY);
out_sem:
	up_write(&sbi->hidden_quota_sem);
out_unlock:
	f2fs_unlock_all(sbi);
	return ret;
}

/*
 * Clean selected-type stop, with the GC thread stopped and ordinary quota users
 * quiesced. This is not a quotactl limit toggle. Caller owns s_umount for
 * write, not gc_mutex/cp_rwsem/dqonoff_mutex. The caller retains every
 * transferred reference, including on partial failure, and the previous
 * limit policy. Never report a partially completed stop as successful.
 */
int f2fs_off_hidden_quotas_locked(struct f2fs_sb_info *sbi,
			struct inode **held, unsigned int *limits, int reason)
{
	struct super_block *sb = sbi->sb;
	unsigned int mask = f2fs_hidden_quota_provider_mask(sbi), saved = 0;
	int cnt, ret;

	if (!held || !limits || f2fs_hidden_quota_refs_mask(held) ||
			(reason != CP_SYNC && reason != CP_UMOUNT))
		return -EINVAL;

	lockdep_assert_held(&sb->s_umount);
	if (!f2fs_hidden_quota_cp_enabled(sbi))
		return -EINVAL;
	if (sbi->gc_thread)
		return -EBUSY;
	if (f2fs_readonly(sb))
		return -EROFS;
	if (is_sbi_flag_set(sbi, SBI_POR_DOING))
		return -EAGAIN;

	if (!f2fs_hidden_quota_owner_all_active(sbi))
		return -EBUSY;

	/* Verify every owned active identity and save the actual policy. */
	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		struct inode *inode;

		if (!(mask & (1U << cnt)))
			continue;
		inode = f2fs_grab_active_hidden_quota_inode(sbi, cnt);
		if (IS_ERR(inode)) {
			f2fs_hidden_quota_mark_repair(sbi);
			return PTR_ERR(inode);
		}
		if (!inode)
			return -ESRCH;
		if (sb_has_quota_limits_enabled(sb, cnt))
			saved |= 1U << cnt;
		iput(inode);
	}
	*limits = saved;

	mutex_lock(&sbi->gc_mutex);
	ret = f2fs_hidden_quota_checkpoint_locked(sbi, CP_SYNC);
	if (ret)
		goto out;

	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		if (!(mask & (1U << cnt)))
			continue;
		ret = f2fs_off_hidden_quota_locked(sbi, cnt, &held[cnt]);
		if (ret)
			goto out;
	}

	ret = f2fs_consume_hidden_quota_drained_locked(sbi, held);
	if (ret)
		goto out;

	/* The table and all selected extra references survive the final pack. */
	ret = f2fs_hidden_quota_checkpoint_locked(sbi, reason);
	if (ret)
		f2fs_hidden_quota_mark_pending(sbi);
out:
	mutex_unlock(&sbi->gc_mutex);
	return ret;
}

static int f2fs_quota_sync(struct super_block *sb, int type)
{
	struct quota_info *dqopt = sb_dqopt(sb);
	int cnt;
	int ret;

	ret = dquot_writeback_dquots(sb, type);
	if (ret)
		return ret;

	/*
	 * Now when everything is written we can discard the pagecache so
	 * that userspace sees the changes.
	 */
	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		if (type != -1 && cnt != type)
			continue;
		if (!sb_has_quota_active(sb, cnt))
			continue;

		ret = filemap_write_and_wait(dqopt->files[cnt]->i_mapping);
		if (ret)
			return ret;

		inode_lock(dqopt->files[cnt]);
		truncate_inode_pages(&dqopt->files[cnt]->i_data, 0);
		inode_unlock(dqopt->files[cnt]);
	}
	return 0;
}

static int f2fs_quota_on(struct super_block *sb, int type, int format_id,
							struct path *path)
{
	struct inode *inode;
	int err;

	err = f2fs_quota_sync(sb, -1);
	if (err)
		return err;

	err = dquot_quota_on(sb, type, format_id, path);
	if (err)
		return err;

	inode = d_inode(path->dentry);

	inode_lock(inode);
	F2FS_I(inode)->i_flags |= FS_NOATIME_FL | FS_IMMUTABLE_FL;
	set_mask_bits(&inode->i_flags, S_NOATIME | S_IMMUTABLE,
					S_NOATIME | S_IMMUTABLE);
	inode_unlock(inode);
	f2fs_mark_inode_dirty_sync(inode, false);

	return 0;
}

static int f2fs_quota_off(struct super_block *sb, int type)
{
	struct inode *inode = sb_dqopt(sb)->files[type];
	int err;

	if (!inode || !igrab(inode))
		return dquot_quota_off(sb, type);

	f2fs_quota_sync(sb, -1);

	err = dquot_quota_off(sb, type);
	if (err)
		goto out_put;

	inode_lock(inode);
	F2FS_I(inode)->i_flags &= ~(FS_NOATIME_FL | FS_IMMUTABLE_FL);
	set_mask_bits(&inode->i_flags, S_NOATIME | S_IMMUTABLE, 0);
	inode_unlock(inode);
	f2fs_mark_inode_dirty_sync(inode, false);
out_put:
	iput(inode);
	return err;
}

static void f2fs_quota_off_umount(struct super_block *sb)
{
	int type;

	for (type = 0; type < MAXQUOTAS; type++)
		f2fs_quota_off(sb, type);
}

/*
 * Hidden sysfile provider, not selected until checkpoint and quota load
 * lifecycle are integrated. The ordinary external provider below is unchanged.
 */
static int f2fs_hidden_dquot_acquire(struct dquot *dquot)
{
	struct f2fs_sb_info *sbi = F2FS_SB(dquot->dq_sb);
	int ret;

	down_read(&sbi->hidden_quota_sem);
	ret = dquot_acquire(dquot);
	if (ret < 0)
		f2fs_hidden_quota_mark_repair(sbi);
	up_read(&sbi->hidden_quota_sem);
	return ret;
}

static int f2fs_hidden_dquot_commit(struct dquot *dquot)
{
	struct f2fs_sb_info *sbi = F2FS_SB(dquot->dq_sb);
	int ret;

	down_read(&sbi->hidden_quota_sem);
	ret = dquot_commit(dquot);
	if (ret < 0)
		f2fs_hidden_quota_mark_repair(sbi);
	up_read(&sbi->hidden_quota_sem);
	return ret;
}

static int f2fs_hidden_dquot_release(struct dquot *dquot)
{
	struct f2fs_sb_info *sbi = F2FS_SB(dquot->dq_sb);
	int ret;

	down_read(&sbi->hidden_quota_sem);
	ret = dquot_release(dquot);
	if (ret < 0)
		f2fs_hidden_quota_mark_repair(sbi);
	up_read(&sbi->hidden_quota_sem);
	return ret;
}

static int f2fs_hidden_dquot_mark_dirty(struct dquot *dquot)
{
	struct f2fs_sb_info *sbi = F2FS_SB(dquot->dq_sb);
	int ret = dquot_mark_dquot_dirty(dquot);

	if (ret < 0)
		f2fs_hidden_quota_mark_repair(sbi);
	else
		f2fs_hidden_quota_mark_pending(sbi);
	return ret;
}

static int f2fs_hidden_dquot_commit_info(struct super_block *sb, int type)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	int ret;

	down_read(&sbi->hidden_quota_sem);
	ret = dquot_commit_info(sb, type);
	if (ret < 0)
		f2fs_hidden_quota_mark_repair(sbi);
	up_read(&sbi->hidden_quota_sem);
	return ret;
}

const struct dquot_operations f2fs_hidden_quota_operations = {
	.get_reserved_space = f2fs_get_reserved_space,
	.write_dquot	= f2fs_hidden_dquot_commit,
	.acquire_dquot	= f2fs_hidden_dquot_acquire,
	.release_dquot	= f2fs_hidden_dquot_release,
	.mark_dirty	= f2fs_hidden_dquot_mark_dirty,
	.write_info	= f2fs_hidden_dquot_commit_info,
	.alloc_dquot	= dquot_alloc,
	.destroy_dquot	= dquot_destroy,
};

/* No legacy or user/group-only quota operation advertises project IDs. */
static int f2fs_hidden_get_projid(struct inode *inode, kprojid_t *projid)
{
	if (!f2fs_project_ops_selected(F2FS_I_SB(inode)) ||
	    F2FS_I(inode)->i_extra_isize != F2FS_EXTRA_ATTR_PROJECT_8B_SIZE ||
	    !f2fs_valid_project_id(F2FS_I(inode)->i_projid))
		return -EINVAL;
	*projid = F2FS_I(inode)->i_projid;
	return 0;
}

const struct dquot_operations f2fs_hidden_project_quota_operations = {
	.get_projid	= f2fs_hidden_get_projid,
	.get_reserved_space = f2fs_get_reserved_space,
	.write_dquot	= f2fs_hidden_dquot_commit,
	.acquire_dquot	= f2fs_hidden_dquot_acquire,
	.release_dquot	= f2fs_hidden_dquot_release,
	.mark_dirty	= f2fs_hidden_dquot_mark_dirty,
	.write_info	= f2fs_hidden_dquot_commit_info,
	.alloc_dquot	= dquot_alloc,
	.destroy_dquot	= dquot_destroy,
};

static const struct dquot_operations f2fs_quota_operations = {
	.get_reserved_space = f2fs_get_reserved_space,
	.write_dquot	= dquot_commit,
	.acquire_dquot	= dquot_acquire,
	.release_dquot	= dquot_release,
	.mark_dirty	= dquot_mark_dquot_dirty,
	.write_info	= dquot_commit_info,
	.alloc_dquot	= dquot_alloc,
	.destroy_dquot	= dquot_destroy,
};

static const struct quotactl_ops f2fs_quotactl_ops;
static const struct quotactl_ops f2fs_hidden_quotactl_ops;

/* Caller holds dqonoff_mutex and exclusive s_umount. */
static bool f2fs_hidden_quota_type_unloaded(struct super_block *sb, int type)
{
	return !sb_has_quota_loaded(sb, type) &&
		!sb_has_quota_suspended(sb, type) && !sb_dqopt(sb)->files[type] &&
		!sb_dqopt(sb)->ops[type];
}

static int f2fs_hidden_quota_fresh_state(struct super_block *sb, bool por,
					unsigned int required)
{
	struct quota_info *dqopt = sb_dqopt(sb);
	int cnt;

	for (cnt = 0; cnt < MAXQUOTAS; cnt++)
		if (!f2fs_hidden_quota_type_unloaded(sb, cnt))
			return -EBUSY;

	if (sb->dq_op == &f2fs_quota_operations) {
		if (sb->s_qcop != &f2fs_quotactl_ops ||
		    (dqopt->flags & DQUOT_QUOTA_SYS_FILE))
			return -EINVAL;
	} else if (por || f2fs_hidden_quota_provider_mask(F2FS_SB(sb)) != required ||
			sb->s_qcop != &f2fs_hidden_quotactl_ops ||
			!(dqopt->flags & DQUOT_QUOTA_SYS_FILE)) {
		return -EINVAL;
	}
	return 0;
}

static bool f2fs_hidden_quota_load_inode_common(struct f2fs_sb_info *sbi,
						int type, struct inode *inode)
{
	return f2fs_hidden_quota_identity_type(sbi, type) && inode &&
		inode->i_sb == sbi->sb &&
		inode->i_ino == sbi->hidden_quota_nid[type] &&
		S_ISREG(inode->i_mode) && IS_NOQUOTA(inode) &&
		IS_IMMUTABLE(inode) && inode->i_nlink == 1 &&
		!is_bad_inode(inode) && !file_is_encrypt(inode) &&
		(!F2FS_HAS_FEATURE(sbi->sb, F2FS_FEATURE_VERITY) ||
		 !file_is_verity(inode)) &&
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
		(!is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) ||
		 !file_is_verity(inode)) &&
#endif
		!(mapping_gfp_mask(inode->i_mapping) & __GFP_FS);
}

static bool f2fs_hidden_quota_load_inode(struct f2fs_sb_info *sbi, int type,
						struct inode *inode)
{
	return f2fs_has_hidden_quota_identity(sbi) &&
		f2fs_hidden_quota_type_supported(type) &&
		f2fs_hidden_quota_load_inode_common(sbi, type, inode);
}

static bool f2fs_project_quota_load_inode(struct f2fs_sb_info *sbi, int type,
						struct inode *inode)
{
	return f2fs_has_project_hidden_quota_identity(sbi) &&
		f2fs_hidden_quota_load_inode_common(sbi, type, inode) &&
		F2FS_I(inode)->i_extra_isize == F2FS_EXTRA_ATTR_PROJECT_8B_SIZE &&
		projid_eq(F2FS_I(inode)->i_projid,
			  make_kprojid(&init_user_ns, F2FS_DEF_PROJID)) &&
		!(F2FS_I(inode)->i_flags & F2FS_PROJINHERIT_FL) &&
		!f2fs_encrypted_inode(inode) && !file_is_verity(inode);
}

/* A transaction owns one exact, independently validated identity profile. */
static bool f2fs_hidden_quota_transaction_inode(struct f2fs_sb_info *sbi,
					unsigned int required, int type,
					struct inode *inode)
{
	if (required != f2fs_hidden_quota_required(sbi) ||
	    type < 0 || type >= MAXQUOTAS || !(required & (1U << type)))
		return false;
	if (required == F2FS_HIDDEN_PROJECT_QUOTA_MASK)
		return f2fs_project_quota_load_inode(sbi, type, inode);
	return f2fs_hidden_quota_load_inode(sbi, type, inode);
}

/*
 * Project-only fresh load preflight. The caller must own all raw refs;
 * this does not select ops, load quota, publish identity or admit a mount.
 * Initial unpublished owner only; live reopen requires a separate owner.
 */
int f2fs_validate_project_quota_fresh_locked(struct f2fs_sb_info *sbi,
			unsigned int limits, struct inode * const *held)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	int type;

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&dqopt->dqonoff_mutex);
	if (!held || (limits & ~F2FS_HIDDEN_PROJECT_QUOTA_MASK) ||
	    f2fs_hidden_quota_refs_mask(held) != F2FS_HIDDEN_PROJECT_QUOTA_MASK ||
	    !f2fs_has_project_hidden_quota_identity(sbi) || !sbi->raw_super ||
	    f2fs_extra_attr_profile_size(sbi,
		le32_to_cpu(sbi->raw_super->feature)) !=
		F2FS_EXTRA_ATTR_PROJECT_8B_SIZE ||
	    !sbi->ckpt || !NM_I(sbi) || !SM_I(sbi) ||
	    IS_ERR_OR_NULL(sbi->node_inode) || IS_ERR_OR_NULL(sbi->meta_inode) ||
	    !is_sbi_flag_set(sbi, SBI_POR_DOING) || sb->s_root ||
	    (sb->s_flags & MS_BORN) || sb->dq_op != &f2fs_quota_operations ||
	    sb->s_qcop != &f2fs_quotactl_ops ||
	    (dqopt->flags & DQUOT_QUOTA_SYS_FILE))
		return -EINVAL;
	if (sbi->gc_thread || is_sbi_flag_set(sbi, SBI_QUOTA_NEED_FLUSH) ||
	    is_sbi_flag_set(sbi, SBI_QUOTA_SKIP_FLUSH) ||
	    atomic_read(&sbi->hidden_quota_dirty_pages))
		return -EBUSY;
	if (f2fs_readonly(sb))
		return -EROFS;
	if (f2fs_cp_error(sbi) || is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) ||
	    is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG))
		return -EIO;
	for (type = 0; type < MAXQUOTAS; type++) {
		if (!f2fs_hidden_quota_type_unloaded(sb, type))
			return -EBUSY;
		if (!(F2FS_HIDDEN_PROJECT_QUOTA_MASK & (1U << type)))
			continue;
		if (!f2fs_project_quota_load_inode(sbi, type, held[type]))
			return -EIO;
		if (get_dirty_pages(held[type]) ||
		    mapping_tagged(held[type]->i_mapping, PAGECACHE_TAG_DIRTY) ||
		    mapping_tagged(held[type]->i_mapping, PAGECACHE_TAG_WRITEBACK))
			return -EBUSY;
	}
	return 0;
}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_PROJECT_CLEAN
/* The project initial-POR preflight remains a separate owner. Here the
 * VFS and lifecycle writers already exclude new mutating users and the
 * published project provider remains reserved with all slots unloaded. */
static int f2fs_validate_project_quota_live_locked(struct f2fs_sb_info *sbi,
			unsigned int limits, struct inode * const *held)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	int type;

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	lockdep_assert_held(&dqopt->dqonoff_mutex);
	if (!held || (limits & ~F2FS_HIDDEN_PROJECT_QUOTA_MASK) ||
	    f2fs_hidden_quota_refs_mask(held) != F2FS_HIDDEN_PROJECT_QUOTA_MASK ||
	    f2fs_hidden_live_required(sbi) != F2FS_HIDDEN_PROJECT_QUOTA_MASK ||
	    !sbi->raw_super || !sbi->ckpt || !NM_I(sbi) || !SM_I(sbi) ||
	    IS_ERR_OR_NULL(sbi->node_inode) || IS_ERR_OR_NULL(sbi->meta_inode) ||
	    is_sbi_flag_set(sbi, SBI_POR_DOING) ||
	    is_sbi_flag_set(sbi, SBI_IS_CLOSE) ||
	    !sb->s_root || (sb->s_flags & (MS_BORN | MS_ACTIVE)) !=
			(MS_BORN | MS_ACTIVE) ||
	    sbi->hidden_mount_phase != F2FS_HIDDEN_MOUNT_RO_OPENING ||
	    !sb->s_readonly_remount ||
	    sb->dq_op != &f2fs_hidden_project_quota_operations ||
	    sb->s_qcop != &f2fs_hidden_quotactl_ops ||
	    !(dqopt->flags & DQUOT_QUOTA_SYS_FILE))
		return -EINVAL;
	if (f2fs_readonly(sb))
		return -EROFS;
	if (f2fs_cp_error(sbi) || is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) ||
	    is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG) ||
	    f2fs_hidden_terminal_no_write(sbi))
		return -EIO;
	if (sbi->gc_thread || is_sbi_flag_set(sbi, SBI_QUOTA_NEED_FLUSH) ||
	    is_sbi_flag_set(sbi, SBI_QUOTA_SKIP_FLUSH) ||
	    atomic_read(&sbi->hidden_quota_dirty_pages))
		return -EBUSY;
	for (type = 0; type < MAXQUOTAS; type++) {
		if (!f2fs_hidden_quota_type_unloaded(sb, type))
			return -EBUSY;
		if (!(F2FS_HIDDEN_PROJECT_QUOTA_MASK & (1U << type)))
			continue;
		if (!f2fs_project_quota_load_inode(sbi, type, held[type]))
			return -EIO;
		if (get_dirty_pages(held[type]) ||
		    mapping_tagged(held[type]->i_mapping, PAGECACHE_TAG_DIRTY) ||
		    mapping_tagged(held[type]->i_mapping, PAGECACHE_TAG_WRITEBACK))
			return -EBUSY;
	}
	return 0;
}
#endif

/* A partially loaded transaction may only release its own V1 provider. */
static bool f2fs_project_quota_active_inode(struct f2fs_sb_info *sbi,
					    int type, struct inode *inode)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	struct mem_dqinfo *info = &dqopt->info[type];

	lockdep_assert_held(&dqopt->dqonoff_mutex);
	return f2fs_project_quota_load_inode(sbi, type, inode) &&
		sb_has_quota_active(sb, type) && dqopt->files[type] == inode &&
		dqopt->ops[type] && info->dqi_format &&
		info->dqi_format->qf_ops == dqopt->ops[type] &&
		info->dqi_format->qf_fmt_id == QFMT_VFS_V1 &&
		info->dqi_fmt_id == QFMT_VFS_V1 && info->dqi_priv &&
		(info->dqi_flags & DQF_SYS_FILE);
}

/*
 * Internal generic provider completion check, not a quotactl/checkpoint
 * or mount handoff. If the caller supplies held refs, each must match
 * the actual active slot. No new usage/limit bit or provider selection.
 */
int f2fs_validate_project_quota_active_locked(struct f2fs_sb_info *sbi,
			struct inode * const *held)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	int type;

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&dqopt->dqonoff_mutex);
	if (f2fs_hidden_quota_provider_mask(sbi) != F2FS_HIDDEN_PROJECT_QUOTA_MASK ||
	    !(dqopt->flags & DQUOT_QUOTA_SYS_FILE) ||
	    f2fs_hidden_quota_active_mask(sb) != F2FS_HIDDEN_PROJECT_QUOTA_MASK ||
	    (held && f2fs_hidden_quota_refs_mask(held) != F2FS_HIDDEN_PROJECT_QUOTA_MASK))
		return -EINVAL;
	for (type = 0; type < MAXQUOTAS; type++) {
		struct inode *inode = dqopt->files[type];

		if (!(F2FS_HIDDEN_PROJECT_QUOTA_MASK & (1U << type))) {
			if (!f2fs_hidden_quota_type_unloaded(sb, type))
				return -EIO;
			continue;
		}
		if (!f2fs_project_quota_active_inode(sbi, type, inode) ||
		    (held && held[type] != inode))
			return -EIO;
	}
	return 0;
}

/*
 * Fresh hidden quota load under exclusive s_umount, after identity
 * preparation and before ordinary quota users can run. All required typed raw
 * references are acquired before selecting the provider or loading quota.
 * The caller owns every held reference and each successful loaded bit,
 * including on failure. Initial POR abort is separate from live reopen.
 */
int f2fs_load_hidden_quotas_locked(struct f2fs_sb_info *sbi,
			unsigned int limits, struct f2fs_hidden_quota_load_state *state)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	bool por;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	bool quiesced = false;
#endif
	unsigned int required;
	int cnt, ret;

	if (!state || state->started || state->required || state->loaded || state->selected_here || state->por ||
			state->cp_version || f2fs_hidden_quota_refs_mask(state->held))
		return -EINVAL;

	lockdep_assert_held(&sb->s_umount);
	required = f2fs_hidden_quota_required(sbi);
	if (!required || (limits & ~required) || !sbi->ckpt ||
			!NM_I(sbi) || !SM_I(sbi) ||
			IS_ERR_OR_NULL(sbi->node_inode) ||
			IS_ERR_OR_NULL(sbi->meta_inode))
		return -EINVAL;
	if (sbi->gc_thread)
		return -EBUSY;
	if (f2fs_readonly(sb))
		return -EROFS;
	if (f2fs_cp_error(sbi) ||
			is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) ||
			is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG))
		return -EIO;
	if (is_sbi_flag_set(sbi, SBI_QUOTA_NEED_FLUSH) ||
			is_sbi_flag_set(sbi, SBI_QUOTA_SKIP_FLUSH) ||
			atomic_read(&sbi->hidden_quota_dirty_pages))
		return -EBUSY;

	por = is_sbi_flag_set(sbi, SBI_POR_DOING);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (!por && is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED)) {
		lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
		if (required != f2fs_hidden_live_required(sbi) ||
		    sbi->hidden_mount_phase != F2FS_HIDDEN_MOUNT_RO_OPENING ||
		    !sb->s_readonly_remount)
			return -EINVAL;
		quiesced = true;
	}
#endif
	if (por ? (sb->s_root || (sb->s_flags & MS_BORN)) :
				(!sb->s_root || !(sb->s_flags & MS_BORN)))
		return -EINVAL;

	mutex_lock(&dqopt->dqonoff_mutex);
	ret = f2fs_hidden_quota_fresh_state(sb, por, required);
	mutex_unlock(&dqopt->dqonoff_mutex);
	if (ret)
		return ret;

	state->started = true;
	state->required = required;
	state->por = por;
	state->cp_version = cur_cp_version(F2FS_CKPT(sbi));
	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		struct inode *inode;

		if (!(required & (1U << cnt)))
			continue;
		inode = f2fs_get_hidden_quota_inode(sbi, cnt);

		if (IS_ERR(inode))
			return PTR_ERR(inode);
		if (!f2fs_hidden_quota_transaction_inode(sbi, required, cnt, inode)) {
			f2fs_hidden_quota_mark_repair(sbi);
			/* A linked typed inode is not an owned active quota. */
			if (inode->i_sb == sb &&
			    inode->i_ino == sbi->hidden_quota_nid[cnt] &&
			    inode->i_nlink)
				iput(inode);
			else
				/* Keep unexpected raw refs for terminal ownership. */
				state->held[cnt] = inode;
			return -EIO;
		}
		state->held[cnt] = inode;
		if (get_dirty_pages(inode) ||
				mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
				mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))
			return -EBUSY;
	}

	mutex_lock(&dqopt->dqonoff_mutex);
	ret = f2fs_hidden_quota_fresh_state(sb, por, required);
	if (!ret && required == F2FS_HIDDEN_PROJECT_QUOTA_MASK && por)
		ret = f2fs_validate_project_quota_fresh_locked(sbi, limits, state->held);
	if (!ret && required == F2FS_HIDDEN_PROJECT_QUOTA_MASK && !por) {
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_PROJECT_CLEAN
		if (!quiesced)
			ret = -EINVAL;
		else
			ret = f2fs_validate_project_quota_live_locked(sbi, limits,
								 state->held);
#else
		ret = -EINVAL;
#endif
	}
	if (!ret && sb->dq_op == &f2fs_quota_operations) {
		dqopt->flags |= DQUOT_QUOTA_SYS_FILE;
		sb->dq_op = required == F2FS_HIDDEN_PROJECT_QUOTA_MASK ?
			&f2fs_hidden_project_quota_operations :
			&f2fs_hidden_quota_operations;
		sb->s_qcop = &f2fs_hidden_quotactl_ops;
		state->selected_here = true;
	}
	mutex_unlock(&dqopt->dqonoff_mutex);
	if (ret)
		return ret;

	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		unsigned int flags = DQUOT_USAGE_ENABLED;

		if (!(required & (1U << cnt)))
			continue;

		if (limits & (1U << cnt))
			flags |= DQUOT_LIMITS_ENABLED;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
		if (quiesced)
			ret = dquot_enable_sysfile_checked_quiesced(state->held[cnt], cnt,
							QFMT_VFS_V1, flags);
		else
#endif
			ret = dquot_enable_sysfile_checked(state->held[cnt], cnt,
							QFMT_VFS_V1, flags);
		if (ret) {
			f2fs_hidden_quota_mark_repair(sbi);
			return ret;
		}
		state->loaded |= 1U << cnt;
	}
	if (required == F2FS_HIDDEN_PROJECT_QUOTA_MASK) {
		mutex_lock(&dqopt->dqonoff_mutex);
		ret = f2fs_validate_project_quota_active_locked(sbi, state->held);
		mutex_unlock(&dqopt->dqonoff_mutex);
		if (ret)
			f2fs_hidden_quota_mark_repair(sbi);
		return ret;
	}
	return 0;
}

/*
 * Abort an unpublished initial mount before any recovery checkpoint.
 * POR deliberately does not run quota sync or checkpoint. Only previously
 * successful owned types are disabled; the caller retains any unresolved
 * references and must unwind the mount with node/meta managers still live.
 * This is not a live remount rollback or a repair of on-disk quota data.
 */
int f2fs_abort_hidden_quota_por_locked(struct f2fs_sb_info *sbi,
				struct f2fs_hidden_quota_load_state *state)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	int cnt, ret = 0;

	if (!state || !state->started || !state->por || !state->required ||
			state->required != f2fs_hidden_quota_required(sbi) ||
			(state->loaded & ~state->required) ||
			(f2fs_hidden_quota_refs_mask(state->held) & ~state->required))
		return -EINVAL;

	lockdep_assert_held(&sb->s_umount);
	if (!is_sbi_flag_set(sbi, SBI_POR_DOING) || sb->s_root ||
			(sb->s_flags & MS_BORN) || !sbi->ckpt ||
			state->cp_version != cur_cp_version(F2FS_CKPT(sbi)) ||
			!NM_I(sbi) || !SM_I(sbi) || sbi->gc_thread ||
			IS_ERR_OR_NULL(sbi->node_inode) ||
			IS_ERR_OR_NULL(sbi->meta_inode))
		return -EINVAL;
	if (get_pages(sbi, F2FS_WB_CP_DATA) || get_pages(sbi, F2FS_WB_DATA))
		return -EBUSY;

	mutex_lock(&dqopt->dqonoff_mutex);
	if (state->selected_here) {
		if (f2fs_hidden_quota_provider_mask(sbi) != state->required ||
				sb->s_qcop != &f2fs_hidden_quotactl_ops ||
				!(dqopt->flags & DQUOT_QUOTA_SYS_FILE))
			ret = -EINVAL;
	} else if (state->loaded || sb->dq_op != &f2fs_quota_operations ||
				sb->s_qcop != &f2fs_quotactl_ops ||
				(dqopt->flags & DQUOT_QUOTA_SYS_FILE)) {
		ret = -EINVAL;
	}
	for (cnt = 0; !ret && cnt < MAXQUOTAS; cnt++) {
		if (state->loaded & (1U << cnt)) {
			if (!f2fs_hidden_quota_transaction_inode(sbi, state->required, cnt, state->held[cnt]) ||
					!sb_has_quota_active(sb, cnt) ||
					dqopt->files[cnt] != state->held[cnt] ||
					(state->required == F2FS_HIDDEN_PROJECT_QUOTA_MASK &&
					 !f2fs_project_quota_active_inode(sbi, cnt, state->held[cnt])))
				ret = -EIO;
		} else if (!f2fs_hidden_quota_type_unloaded(sb, cnt)) {
			ret = -EBUSY;
		}
	}
	mutex_unlock(&dqopt->dqonoff_mutex);
	if (ret)
		return ret;

	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		int err;
		bool unloaded;

		if (!(state->loaded & (1U << cnt)))
			continue;
		err = dquot_quota_off(sb, cnt);
		mutex_lock(&dqopt->dqonoff_mutex);
		unloaded = f2fs_hidden_quota_type_unloaded(sb, cnt);
		mutex_unlock(&dqopt->dqonoff_mutex);
		if (unloaded)
			state->loaded &= ~(1U << cnt);
		else if (!err)
			err = -EBUSY;
		if (err) {
			f2fs_hidden_quota_mark_repair(sbi);
			if (!ret)
				ret = err;
		}
	}

	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		struct inode *inode = state->held[cnt];

		if (!inode || (state->loaded & (1U << cnt)))
			continue;
		if (!f2fs_hidden_quota_transaction_inode(sbi, state->required, cnt, inode) ||
				mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK) ||
				get_pages(sbi, F2FS_WB_CP_DATA) ||
				get_pages(sbi, F2FS_WB_DATA)) {
			if (!ret)
				ret = -EBUSY;
			continue;
		}

		/* Only uncommitted cache from the failed, unpublished mount. */
		truncate_inode_pages(inode->i_mapping, 0);
		if (get_dirty_pages(inode) ||
				mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
				mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
			if (!ret)
				ret = -EBUSY;
			continue;
		}
		iput(inode);
		state->held[cnt] = NULL;
	}

	if (state->loaded || f2fs_hidden_quota_refs_mask(state->held) ||
			atomic_read(&sbi->hidden_quota_dirty_pages))
		return ret ? ret : -EBUSY;

	mutex_lock(&dqopt->dqonoff_mutex);
	for (cnt = 0; cnt < MAXQUOTAS; cnt++)
		if (!f2fs_hidden_quota_type_unloaded(sb, cnt)) {
			mutex_unlock(&dqopt->dqonoff_mutex);
			return ret ? ret : -EBUSY;
		}
	if (state->selected_here) {
		dqopt->flags &= ~DQUOT_QUOTA_SYS_FILE;
		sb->dq_op = &f2fs_quota_operations;
		sb->s_qcop = &f2fs_quotactl_ops;
		state->selected_here = false;
	}
	mutex_unlock(&dqopt->dqonoff_mutex);
	state->started = false;
	state->required = 0;
	state->por = false;
	state->cp_version = 0;
	return ret;
}

/*
 * Complete ownership handoff only after the actual load and mount/reopen
 * preparation succeeded. Generic quota retains its own inode references.
 * No writeback or checkpoint durability is implied by releasing ours.
 */
int f2fs_finish_hidden_quota_load_locked(struct f2fs_sb_info *sbi,
				struct f2fs_hidden_quota_load_state *state)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	int cnt, ret = 0;

	if (!state || !state->started || !state->required ||
			state->required != f2fs_hidden_quota_required(sbi) ||
			state->loaded != state->required ||
			(f2fs_hidden_quota_refs_mask(state->held) & ~state->required))
		return -EINVAL;
	lockdep_assert_held(&sb->s_umount);
	if (!sb->s_root || state->por == !!(sb->s_flags & MS_BORN) ||
			is_sbi_flag_set(sbi, SBI_POR_DOING) ||
			f2fs_readonly(sb) ||
			f2fs_hidden_quota_provider_mask(sbi) != state->required ||
			sb->s_qcop != &f2fs_hidden_quotactl_ops)
		return -EINVAL;
	if (f2fs_cp_error(sbi) || is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) ||
			is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG))
		return -EIO;

	mutex_lock(&dqopt->dqonoff_mutex);
	if (!(dqopt->flags & DQUOT_QUOTA_SYS_FILE))
		ret = -EINVAL;
	for (cnt = 0; !ret && cnt < MAXQUOTAS; cnt++)
		if ((state->required & (1U << cnt)) && (!f2fs_hidden_quota_transaction_inode(sbi, state->required, cnt, state->held[cnt]) ||
				!sb_has_quota_active(sb, cnt) ||
				dqopt->files[cnt] != state->held[cnt] ||
				!test_bit(DQF_SYS_FILE_B, &dqopt->info[cnt].dqi_flags) ||
				dqopt->info[cnt].dqi_fmt_id != QFMT_VFS_V1))
			ret = -EIO;
	for (cnt = 0; !ret && cnt < MAXQUOTAS; cnt++)
		if (!(state->required & (1U << cnt)) && !f2fs_hidden_quota_type_unloaded(sb, cnt))
			ret = -EBUSY;
	if (!ret && state->required == F2FS_HIDDEN_PROJECT_QUOTA_MASK)
		ret = f2fs_validate_project_quota_active_locked(sbi, state->held);
	mutex_unlock(&dqopt->dqonoff_mutex);
	if (ret)
		return ret;
	for (cnt = 0; cnt < MAXQUOTAS; cnt++)
		if (state->required & (1U << cnt))
			iput(state->held[cnt]);
	memset(state, 0, sizeof(*state));
	return 0;
}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
static int f2fs_consume_validated_hidden_quota_refs_locked(
				struct f2fs_sb_info *sbi, struct inode **held);
#endif

/* Actual exclusive selected owner has already excluded ordinary users.
 * Publish the irreversible no-new-write boundary before any provider-off
 * callback or dying inode can enqueue more work. This never writes a CP. */
static void f2fs_begin_hidden_terminal_locked(struct f2fs_sb_info *sbi)
{
	lockdep_assert_held(&sbi->sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	/* Finish existing quota callbacks and CP-protected quota data
	 * submissions before forbidding any new writes. The checkpoint uses
	 * trylock for the reverse hidden-quota order. Neither writer is held
	 * across generic quota-off, which may call the actual quota provider. */
	down_write(&sbi->hidden_quota_sem);
	f2fs_lock_all(sbi);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	/* CP writer excludes quota OPU. Rendezvous node and meta page
	 * writers in the existing checkpoint order, with no page locks. */
	if (is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED)) {
		down_write(&sbi->node_write);
		down_write(&sbi->hidden_terminal_write_sem);
	}
#endif
	set_sbi_flag(sbi, SBI_QUOTA_TERMINAL_DETACH);
	f2fs_hidden_quota_mark_repair(sbi);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED)) {
		up_write(&sbi->hidden_terminal_write_sem);
		up_write(&sbi->node_write);
	}
#endif
	f2fs_unlock_all(sbi);
	up_write(&sbi->hidden_quota_sem);
}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
/*
 * Validate the actual initial POR load without clearing POR or exposing the
 * root.  All fallible mount preparation remains owned by the caller.
 */
static int f2fs_check_hidden_initial_slots_locked(struct f2fs_sb_info *sbi,
			struct f2fs_hidden_quota_load_state *state,
			unsigned int limits)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	unsigned int required;
	int cnt, ret = 0;

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	required = f2fs_hidden_quota_provider_mask(sbi);
	if (!required || required != f2fs_hidden_quota_required(sbi) ||
	    (limits & ~required) || !state || !state->started ||
	    !state->por || !state->selected_here ||
	    state->required != required ||
	    state->loaded != required ||
	    f2fs_hidden_quota_refs_mask(state->held) != required ||
	    f2fs_hidden_quota_refs_mask(sbi->hidden_mount_quota_inode) ||
	    sb->s_root || (sb->s_flags & (MS_BORN | MS_ACTIVE | MS_RDONLY)) ||
	    sb->s_qcop != &f2fs_hidden_quotactl_ops ||
	    f2fs_cp_error(sbi) || is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) ||
	    is_sbi_flag_set(sbi, SBI_QUOTA_NEED_FLUSH) ||
	    is_sbi_flag_set(sbi, SBI_QUOTA_SKIP_FLUSH) ||
	    is_sbi_flag_set(sbi, SBI_IS_DIRTY) ||
	    is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG) ||
	    !f2fs_hidden_por_cache_clean(sbi))
		return -EINVAL;

	mutex_lock(&dqopt->dqonoff_mutex);
	if (!(dqopt->flags & DQUOT_QUOTA_SYS_FILE))
		ret = -EINVAL;
	for (cnt = 0; !ret && cnt < MAXQUOTAS; cnt++) {
		if (!(required & (1U << cnt))) {
			if (!f2fs_hidden_quota_type_unloaded(sb, cnt))
				ret = -EBUSY;
			continue;
		}
		if (!f2fs_hidden_quota_transaction_inode(sbi, required, cnt,
							state->held[cnt]) ||
		    !sb_has_quota_active(sb, cnt) ||
		    dqopt->files[cnt] != state->held[cnt] ||
		    !dqopt->ops[cnt] || !dqopt->info[cnt].dqi_format ||
		    !dqopt->info[cnt].dqi_priv ||
		    !test_bit(DQF_SYS_FILE_B, &dqopt->info[cnt].dqi_flags) ||
		    dqopt->info[cnt].dqi_fmt_id != QFMT_VFS_V1 ||
		    get_dirty_pages(state->held[cnt]) ||
		    mapping_tagged(state->held[cnt]->i_mapping, PAGECACHE_TAG_DIRTY) ||
		    mapping_tagged(state->held[cnt]->i_mapping, PAGECACHE_TAG_WRITEBACK) ||
		    !!sb_has_quota_limits_enabled(sb, cnt) != !!(limits & (1U << cnt)))
			ret = -EIO;
	}
	if (!ret && required == F2FS_HIDDEN_PROJECT_QUOTA_MASK)
		ret = f2fs_validate_project_quota_active_locked(sbi, state->held);
	mutex_unlock(&dqopt->dqonoff_mutex);
	return ret;
}
static int f2fs_check_hidden_initial_load_locked(struct f2fs_sb_info *sbi,
			struct f2fs_hidden_quota_load_state *state,
			unsigned int limits)
{
	if (!state || !is_sbi_flag_set(sbi, SBI_POR_DOING) ||
	    state->cp_version != cur_cp_version(F2FS_CKPT(sbi)))
		return -EINVAL;
	return f2fs_check_hidden_initial_slots_locked(sbi, state, limits);
}
#endif

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
struct f2fs_clean_mount_state {
	struct f2fs_hidden_quota_load_state load;
	struct dentry *root;
	bool sysfs;
	bool mode_known;
	bool writable;
	unsigned int limits;
	unsigned long long cp_version;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
	enum f2fs_hidden_por_result por_result;
	int cp_pack;
	bool cp_attempted;
	bool cp_committed;
#endif
};

static bool f2fs_unpublished_checkpoint_valid(struct f2fs_sb_info *sbi,
				unsigned long long version, bool por)
{
	struct super_block *sb = sbi->sb;

	return !sb->s_root && !(sb->s_flags & (MS_BORN | MS_ACTIVE)) &&
		f2fs_hidden_quota_required(sbi) &&
		is_sbi_flag_set(sbi, SBI_POR_DOING) == por && sbi->ckpt &&
		version == cur_cp_version(F2FS_CKPT(sbi)) &&
		!is_set_ckpt_flags(sbi, CP_ORPHAN_PRESENT_FLAG) &&
		!is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG) &&
		!sbi->im[ORPHAN_INO].ino_num && !f2fs_cp_error(sbi) &&
		!is_sbi_flag_set(sbi, SBI_NEED_FSCK) &&
		!is_sbi_flag_set(sbi, SBI_IS_DIRTY) &&
		!is_sbi_flag_set(sbi, SBI_NEED_CP) &&
		!is_sbi_flag_set(sbi, SBI_IS_CLOSE) &&
		!is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) &&
		!is_sbi_flag_set(sbi, SBI_QUOTA_NEED_FLUSH) &&
		!is_sbi_flag_set(sbi, SBI_QUOTA_SKIP_FLUSH) &&
		f2fs_hidden_por_cache_clean(sbi);
}

static bool f2fs_clean_mount_checkpoint_valid(struct f2fs_sb_info *sbi,
				unsigned long long version)
{
	return f2fs_unpublished_checkpoint_valid(sbi, version, true) &&
		is_set_ckpt_flags(sbi, CP_UMOUNT_FLAG);
}

static bool f2fs_clean_mount_input_valid(struct f2fs_sb_info *sbi,
				struct f2fs_clean_mount_state *state)
{
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
	/* The scan result binds the exact checkpoint that was inspected,
	 * before any media write or quota activation changes its owner. */
	if (state->por_result == F2FS_HIDDEN_POR_CRC_NO_REPLAY)
		return state->writable && !state->cp_attempted &&
		       state->cp_pack == sbi->cur_cp_pack &&
		       f2fs_unpublished_checkpoint_valid(sbi, state->cp_version, true) &&
		       !is_set_ckpt_flags(sbi, CP_UMOUNT_FLAG) &&
		       is_set_ckpt_flags(sbi, CP_CRC_RECOVERY_FLAG) &&
		       !is_set_ckpt_flags(sbi, CP_NOCRC_RECOVERY_FLAG) &&
		       !is_set_ckpt_flags(sbi, CP_FASTBOOT_FLAG) &&
		       !is_set_ckpt_flags(sbi, CP_FSCK_FLAG);
#endif
	return f2fs_clean_mount_checkpoint_valid(sbi, state->cp_version);
}

static bool f2fs_clean_mount_producers_ready(struct f2fs_sb_info *sbi,
				unsigned long requested_opts, bool loaded)
{
	struct flush_cmd_control *fcc = SM_I(sbi)->fcc_info;
	bool rw = !f2fs_readonly(sbi->sb);

	return sbi->mount_opt.opt == (requested_opts &
			~(F2FS_MOUNT_DISCARD | F2FS_MOUNT_FLUSH_MERGE)) &&
		fcc && !fcc->dispatch_list && llist_empty(&fcc->issue_list) &&
		!atomic_read(&fcc->issing_flush) &&
		!!fcc->f2fs_issue_flush == !!(rw && (requested_opts &
			F2FS_MOUNT_FLUSH_MERGE)) &&
		!!sbi->gc_thread == !!(rw && loaded && (requested_opts &
			F2FS_MOUNT_BG_GC)) &&
		f2fs_discard_transition_idle(sbi);
}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
static int f2fs_commit_quiet_hidden_mount_locked(struct f2fs_sb_info *sbi,
			struct f2fs_clean_mount_state *state,
			unsigned long requested_opts)
{
	int ret;

	lockdep_assert_held(&sbi->sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	if (state->por_result != F2FS_HIDDEN_POR_CRC_NO_REPLAY ||
	    !state->root || !state->sysfs || state->cp_attempted ||
	    f2fs_hidden_quota_provider_mask(sbi) != F2FS_HIDDEN_QUOTA_MASK ||
	    !f2fs_clean_mount_input_valid(sbi, state) ||
	    !f2fs_clean_mount_producers_ready(sbi, requested_opts, true))
		return -EINVAL;
	ret = f2fs_check_hidden_initial_load_locked(sbi, &state->load,
							state->limits);
	if (ret)
		return ret;

	/* Only this actual, already verified unpublished quota owner can
	 * permit a genuine checkpoint. No root, shrinker, sysfs writer or
	 * independent worker can access it. The original CP and raw-load
	 * epoch stay unchanged in the local transaction state. */
	state->cp_attempted = true;
	down_write(&sbi->hidden_terminal_write_sem);
	sbi->hidden_mount_phase = F2FS_HIDDEN_MOUNT_INITIAL_CP;
	clear_sbi_flag(sbi, SBI_POR_DOING);
	up_write(&sbi->hidden_terminal_write_sem);
	mutex_lock(&sbi->gc_mutex);
	ret = f2fs_hidden_quota_checkpoint_locked(sbi, CP_UMOUNT);
	if (!ret) {
		mutex_lock(&sbi->cp_mutex);
		ret = f2fs_verify_quiet_checkpoint_locked(sbi, state->cp_version,
					state->cp_pack, state->root->d_inode, state->load.held);
		mutex_unlock(&sbi->cp_mutex);
	}
	mutex_unlock(&sbi->gc_mutex);
	if (ret)
		return ret;
	state->cp_committed = true;

	/* The new checkpoint was verified; the actual same typed quota
	 * refs and generic slots must remain owned before publication. */
	if (!f2fs_unpublished_checkpoint_valid(sbi, state->cp_version + 1, false) ||
	    !f2fs_clean_mount_producers_ready(sbi, requested_opts, true))
		return -EIO;
	return f2fs_check_hidden_initial_slots_locked(sbi, &state->load,
							state->limits);
}
#endif

static int f2fs_prepare_clean_hidden_mount_locked(struct f2fs_sb_info *sbi,
			struct f2fs_clean_mount_state *state,
			unsigned long requested_opts)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	struct inode *root;
	unsigned int required, limits = 0;
	int ret;

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	if (!state || state->root || state->sysfs || state->mode_known ||
	    state->writable || state->limits || state->cp_version ||
	    state->load.started || state->load.required ||
	    state->load.loaded || state->load.por ||
	    state->load.selected_here || state->load.cp_version ||
	    f2fs_hidden_quota_refs_mask(state->load.held) ||
	    sbi->hidden_mount_phase != F2FS_HIDDEN_MOUNT_UNPUBLISHED ||
	    sbi->hidden_mount_requested_opts || sbi->hidden_mount_limit_mask ||
	    f2fs_hidden_quota_refs_mask(sbi->hidden_mount_quota_inode) ||
	    !is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) ||
	    !is_sbi_flag_set(sbi, SBI_POR_DOING) || sb->s_root ||
	    (sb->s_flags & (MS_BORN | MS_ACTIVE)) || !sbi->ckpt ||
	    sbi->mount_opt.opt != (requested_opts &
			~(F2FS_MOUNT_DISCARD | F2FS_MOUNT_FLUSH_MERGE)))
		return -EINVAL;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
	if (state->por_result || state->cp_pack || state->cp_attempted ||
	    state->cp_committed)
		return -EINVAL;
#endif
	state->mode_known = true;
	state->writable = !f2fs_readonly(sb);
	state->cp_version = cur_cp_version(F2FS_CKPT(sbi));
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
	state->cp_pack = sbi->cur_cp_pack;
#endif
	if (requested_opts & F2FS_MOUNT_USRQUOTA)
		limits |= 1U << USRQUOTA;
	if (requested_opts & F2FS_MOUNT_GRPQUOTA)
		limits |= 1U << GRPQUOTA;
	if (requested_opts & F2FS_MOUNT_PRJQUOTA)
		limits |= 1U << PRJQUOTA;
	state->limits = limits;

	/* Establish immutable typed identities, then an actual read-only
	 * POR scan while both generic quota tables and producers are idle. */
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_PROJECT_CLEAN
	if (is_sbi_flag_set(sbi, SBI_EXTRA_ATTR_PROJECT_8B_SELECTED))
		ret = f2fs_prepare_hidden_project_quota_identity(sbi);
	else
#endif
		ret = f2fs_prepare_hidden_quota_identity(sbi);
	if (ret)
		return ret;
	/* Both installers establish the complete immutable typed identity. */
	required = f2fs_hidden_quota_required(sbi);
	if (!required || (limits & ~required))
		return -EINVAL;
	ret = f2fs_check_hidden_clean_por_locked(sbi);
	if (ret < 0)
		return ret;
	if (ret != F2FS_HIDDEN_POR_CLEAN) {
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
		if (ret != F2FS_HIDDEN_POR_CRC_NO_REPLAY ||
		    !state->writable || required != F2FS_HIDDEN_QUOTA_MASK ||
		    test_opt(sbi, DISABLE_ROLL_FORWARD))
			return -EOPNOTSUPP;
		state->por_result = ret;
#else
		return -EOPNOTSUPP;
#endif
	}
	if (state->cp_version != cur_cp_version(F2FS_CKPT(sbi)))
		return -EINVAL;

	root = f2fs_iget(sb, F2FS_ROOT_INO(sbi));
	if (IS_ERR(root))
		return PTR_ERR(root);
	if (!S_ISDIR(root->i_mode) || !root->i_blocks || !root->i_size) {
		iput(root);
		return -EINVAL;
	}
	state->root = d_make_root(root);
	if (!state->root)
		return -ENOMEM;
	f2fs_wait_bio_lifetime(sbi);
	if (!f2fs_hidden_por_cache_clean(sbi))
		return -EBUSY;

	ret = f2fs_init_sysfs(sbi);
	if (ret)
		return ret;
	state->sysfs = true;
	ret = f2fs_prepare_discard_thread_locked(sbi);
	if (ret)
		return ret;

	if (!state->writable) {
		/* Initial RO mount keeps its immutable identities with no actual
		 * quota usage provider slots loaded. The paired table prevents
		 * a fallback to ordinary external quota operations. */
		f2fs_wait_bio_lifetime(sbi);
		if (!f2fs_readonly(sb) ||
		    !f2fs_clean_mount_input_valid(sbi, state) ||
		    !f2fs_clean_mount_producers_ready(sbi, requested_opts, false))
			return -EBUSY;
		mutex_lock(&dqopt->dqonoff_mutex);
		ret = f2fs_hidden_quota_fresh_state(sb, true, required);
		if (!ret) {
			dqopt->flags |= DQUOT_QUOTA_SYS_FILE;
			sb->dq_op = required == F2FS_HIDDEN_PROJECT_QUOTA_MASK ?
				&f2fs_hidden_project_quota_operations :
				&f2fs_hidden_quota_operations;
			sb->s_qcop = &f2fs_hidden_quotactl_ops;
		}
		mutex_unlock(&dqopt->dqonoff_mutex);
		return ret;
	}


	/* Keep the initial mode immutable. A real error can change MS_RDONLY;
	 * do not reinterpret a RW owner as an initially inactive RO owner. */
	if (f2fs_readonly(sb))
		return -EROFS;
	/* Direct flush remains in use throughout the unpublished load. */
	if (requested_opts & F2FS_MOUNT_FLUSH_MERGE) {
		ret = f2fs_prepare_flush_thread_locked(sbi);
		if (ret)
			return ret;
	}
	if (!f2fs_clean_mount_input_valid(sbi, state) ||
	    !f2fs_clean_mount_producers_ready(sbi, requested_opts, false))
		return -EBUSY;
	ret = f2fs_load_hidden_quotas_locked(sbi, limits, &state->load);
	if (ret)
		return ret;
	if (requested_opts & F2FS_MOUNT_BG_GC) {
		ret = f2fs_prepare_gc_thread_locked(sbi);
		if (ret)
			return ret;
	}
	/* Actual quota-file reads can unlock pages before the read callback's
	 * last access. No prepared worker has run yet. */
	f2fs_wait_bio_lifetime(sbi);
	if (f2fs_readonly(sb) ||
	    !f2fs_clean_mount_input_valid(sbi, state) ||
	    !f2fs_clean_mount_producers_ready(sbi, requested_opts, true))
		return -EBUSY;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
	if (state->por_result == F2FS_HIDDEN_POR_CRC_NO_REPLAY)
		return f2fs_commit_quiet_hidden_mount_locked(sbi, state,
							requested_opts);
#endif
	return f2fs_check_hidden_initial_load_locked(sbi, &state->load, limits);
}

/* No fallible step may occur between this checked handoff and completion
 * of the initial mount. Transfer each real raw reference to the selected
 * mount owner; generic quota independently retains its own reference. */
static void f2fs_publish_clean_hidden_mount_locked(struct f2fs_sb_info *sbi,
			struct f2fs_clean_mount_state *state,
			unsigned long requested_opts)
{
	struct super_block *sb = sbi->sb;
	int cnt;

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);

	/* RW limits were checked against actual active slots; RO retains
	 * the explicit desired policy for its first future activation. */
	sbi->hidden_mount_requested_opts = requested_opts;
	sbi->hidden_mount_limit_mask = state->limits;
	sbi->hidden_mount_phase = state->writable ? F2FS_HIDDEN_MOUNT_RW_ACTIVE :
					 F2FS_HIDDEN_MOUNT_RO_INACTIVE;
	sb->s_root = state->root;
	state->root = NULL;
	clear_sbi_flag(sbi, SBI_POR_DOING);

	if (state->writable) {
		for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
			if (!(state->load.required & (1U << cnt)))
				continue;
			sbi->hidden_mount_quota_inode[cnt] = state->load.held[cnt];
			state->load.held[cnt] = NULL;
		}
		memset(&state->load, 0, sizeof(state->load));
		sbi->mount_opt.opt = requested_opts;
		f2fs_wake_flush_thread_locked(sbi);
		f2fs_wake_gc_thread_locked(sbi);
		f2fs_restore_discard_worker_locked(sbi, false);
	} else {
		sbi->mount_opt.opt = requested_opts & ~F2FS_MOUNT_FLUSH_MERGE;
	}
	f2fs_wake_discard_thread_locked(sbi);
}

/* Only the actual unpublished selected owner reaches this cancellation.
 * The initial caller owns s_umount and the lifecycle writer, never put a
 * dentry in sb->s_root, and has not joined the shrinker. Consume the real
 * prepared resources even when the preparatory operation returned an I/O
 * status. The result is health/status only, not ownership completion. */
static void f2fs_consume_terminal_metadata_cache_locked(struct f2fs_sb_info *sbi);

static int f2fs_cancel_clean_hidden_mount_locked(struct f2fs_sb_info *sbi,
			struct f2fs_clean_mount_state *state)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	int ret;

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);

	/* Actual independently prepared tasks may be absent. Preserve the
	 * direct controller until manager destruction. */
	stop_gc_thread(sbi);
	stop_discard_thread(sbi);
	destroy_flush_cmd_control(sbi, false);
	if (state->sysfs) {
		f2fs_exit_sysfs(sbi);
		state->sysfs = false;
	}
	/* Even before provider selection an initial read may have changed
	 * cache bookkeeping. Seal the dying POR owner before root iput. */
	f2fs_begin_hidden_terminal_locked(sbi);
	if (state->root) {
		dput(state->root);
		state->root = NULL;
	}
	f2fs_wait_bio_lifetime(sbi);

	/* Either fresh original pair with no actual loaded slots, or exact
	 * selected provider with the transaction's genuine typed references.
	 * Full generic off consumes all actual loaded types, and the actual
	 * held raw mappings are drained and released before we restore tables. */
	ret = f2fs_consume_validated_hidden_quota_refs_locked(sbi,
							state->load.held);

	/* No new checkpoint during cancellation. An explicit quiet owner
	 * may already have attempted a real pack; never restore its old
	 * version or claim that disk changes were undone. */
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CRC_CHECKPOINT
	if (state->cp_attempted)
		f2fs_msg(sb, KERN_ERR, "Unpublished quiet checkpoint %s",
			state->cp_committed ? "verified before cancellation" :
					      "attempted, not verified");
#endif
	/* The actual unpublished owner has no independent producers;
	 * consume dying cache through real invalidation. */
	f2fs_consume_terminal_metadata_cache_locked(sbi);
	mutex_lock(&dqopt->dqonoff_mutex);
	if (f2fs_hidden_quota_provider_mask(sbi)) {
		dqopt->flags &= ~DQUOT_QUOTA_SYS_FILE;
		sb->dq_op = &f2fs_quota_operations;
		sb->s_qcop = &f2fs_quotactl_ops;
	}
	mutex_unlock(&dqopt->dqonoff_mutex);
	memset(state, 0, sizeof(*state));
	return ret;
}
#endif

/*
 * Cancel a live, not yet published RW reopen while the caller still owns
 * exclusive s_umount and ordinary users remain quiesced. The caller keeps
 * the original load/transition error separately. No live cache discard.
 * A persisted sticky repair flag is not a repaired or healthy filesystem.
 */
int f2fs_abort_hidden_quota_reopen_locked(struct f2fs_sb_info *sbi,
				struct f2fs_hidden_quota_load_state *state)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	struct cp_control cpc = { .reason = CP_SYNC };
	unsigned long long version;
	bool hidden, repair;
	int cnt, ret = 0;

	if (!state || !state->started || state->por || !state->required ||
			state->required != f2fs_hidden_quota_required(sbi) ||
			(state->loaded & ~state->required) ||
			(f2fs_hidden_quota_refs_mask(state->held) & ~state->required))
		return -EINVAL;
	lockdep_assert_held(&sb->s_umount);
	if (!sb->s_root || !(sb->s_flags & MS_BORN) ||
			is_sbi_flag_set(sbi, SBI_POR_DOING) || f2fs_readonly(sb) ||
			!f2fs_has_any_hidden_quota_identity(sbi) || !sbi->ckpt ||
			!NM_I(sbi) || !SM_I(sbi) || sbi->gc_thread ||
			IS_ERR_OR_NULL(sbi->node_inode) ||
			IS_ERR_OR_NULL(sbi->meta_inode))
		return -EINVAL;

	mutex_lock(&dqopt->dqonoff_mutex);
	hidden = f2fs_hidden_quota_provider_mask(sbi) == state->required;
	if (hidden ? (!(dqopt->flags & DQUOT_QUOTA_SYS_FILE) ||
			  sb->s_qcop != &f2fs_hidden_quotactl_ops) :
			(state->selected_here || state->loaded ||
			 sb->dq_op != &f2fs_quota_operations ||
			 sb->s_qcop != &f2fs_quotactl_ops ||
			 (dqopt->flags & DQUOT_QUOTA_SYS_FILE)))
		ret = -EINVAL;
	for (cnt = 0; !ret && cnt < MAXQUOTAS; cnt++) {
		struct inode *inode = state->held[cnt];

		if (state->loaded & (1U << cnt)) {
			if (!f2fs_hidden_quota_transaction_inode(sbi, state->required, cnt, inode) ||
					!sb_has_quota_active(sb, cnt) ||
					dqopt->files[cnt] != inode ||
					!test_bit(DQF_SYS_FILE_B, &dqopt->info[cnt].dqi_flags) ||
					dqopt->info[cnt].dqi_fmt_id != QFMT_VFS_V1 ||
					(state->required == F2FS_HIDDEN_PROJECT_QUOTA_MASK &&
					 !f2fs_project_quota_active_inode(sbi, cnt, inode)))
				ret = -EIO;
		} else if (!f2fs_hidden_quota_type_unloaded(sb, cnt)) {
			ret = -EBUSY;
		}
	}
	mutex_unlock(&dqopt->dqonoff_mutex);
	if (ret)
		return ret;

	mutex_lock(&sbi->gc_mutex);
	/* The raw references outlive all generic off and final page I/O. */
	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		bool unloaded;
		int err;

		if (!(state->loaded & (1U << cnt)))
			continue;
		err = dquot_quota_off(sb, cnt);
		mutex_lock(&dqopt->dqonoff_mutex);
		unloaded = f2fs_hidden_quota_type_unloaded(sb, cnt);
		mutex_unlock(&dqopt->dqonoff_mutex);
		if (unloaded)
			state->loaded &= ~(1U << cnt);
		else if (!err)
			err = -EBUSY;
		if (err) {
			f2fs_hidden_quota_mark_repair(sbi);
			if (!ret)
				ret = err;
		}
	}
	if (state->loaded)
		goto out;

	/* Before provider selection no quota pages should have been produced. */
	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		struct inode *inode = state->held[cnt];
		int err = 0;

		if (!inode)
			continue;
		if (!f2fs_hidden_quota_transaction_inode(sbi, state->required, cnt, inode) ||
				inode->i_nlink != 1)
			err = -EIO;
		else if (hidden)
			err = f2fs_drain_hidden_quota_inode_common(sbi, cnt, inode, true);
		if (!err && (get_dirty_pages(inode) ||
				mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
				mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK)))
			err = -EBUSY;
		if (err && !ret)
			ret = err;
	}
	if (ret)
		goto out;
	if (atomic_read(&sbi->hidden_quota_dirty_pages)) {
		ret = -EBUSY;
		goto out;
	}

	repair = is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR);
	if (hidden && !repair &&
			f2fs_hidden_quota_refs_mask(state->held) == state->required) {
		ret = f2fs_consume_hidden_quota_drained_locked(sbi, state->held);
		if (ret)
			goto out;
	} else if (!repair && f2fs_hidden_quota_cp_pending(sbi)) {
		ret = -EBUSY;
		goto out;
	}

	/* For selected sysfiles (or a real repair marker), commit a real pack. */
	if (hidden || repair) {
		version = cur_cp_version(F2FS_CKPT(sbi));
		set_sbi_flag(sbi, SBI_IS_DIRTY);
		ret = write_checkpoint_locked(sbi, &cpc);
		if (ret)
			goto out;
		if (f2fs_cp_error(sbi)) {
			ret = -EIO;
			goto out;
		}
		if (cur_cp_version(F2FS_CKPT(sbi)) == version ||
				(repair && !is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG)) ||
				(!repair && (f2fs_hidden_quota_cp_pending(sbi) ||
				 is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG)))) {
			ret = -EAGAIN;
			goto out;
		}
	}

	/* No quota owner or dirty quota data survives the successful drain. */
	if (atomic_read(&sbi->hidden_quota_dirty_pages)) {
		ret = -EBUSY;
		goto out;
	}
	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		struct inode *inode = state->held[cnt];

		if (inode && (get_dirty_pages(inode) ||
				mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
				mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))) {
			ret = -EBUSY;
			goto out;
		}
	}
	for (cnt = 0; cnt < MAXQUOTAS; cnt++)
		if (state->held[cnt])
			iput(state->held[cnt]);
	mutex_lock(&dqopt->dqonoff_mutex);
	if (state->selected_here) {
		dqopt->flags &= ~DQUOT_QUOTA_SYS_FILE;
		sb->dq_op = &f2fs_quota_operations;
		sb->s_qcop = &f2fs_quotactl_ops;
	}
	mutex_unlock(&dqopt->dqonoff_mutex);
	memset(state, 0, sizeof(*state));
out:
	if (ret && hidden)
		f2fs_hidden_quota_mark_pending(sbi);
	mutex_unlock(&sbi->gc_mutex);
	return ret;
}

/* Caller owns exclusive s_umount and the lifecycle writer. This is a
 * one-way terminal boundary, never a successful quota sync or a remount. */
static int __f2fs_terminal_hidden_quota_detach_locked(
			struct f2fs_sb_info *sbi, struct inode **held,
			unsigned int *loaded, bool *detached)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	unsigned int required, active = 0;
	int cnt, ret = 0;
	DEFINE_WAIT(wait);

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	required = f2fs_hidden_quota_provider_mask(sbi);
	if (!required || required != f2fs_hidden_quota_required(sbi) ||
	    !held || (f2fs_hidden_quota_refs_mask(held) & ~required) ||
	    (loaded && (*loaded & ~required)) || sbi->gc_thread ||
		    sb->s_qcop != &f2fs_hidden_quotactl_ops || !sbi->ckpt ||
		    !NM_I(sbi) || !SM_I(sbi) ||
		    IS_ERR_OR_NULL(sbi->node_inode) ||
		    IS_ERR_OR_NULL(sbi->meta_inode))
		return -EINVAL;

	/* Retain the actual raw inodes before any generic off call. No
	 * fabricated ownership or cleanup of an unexpected unlinked inode. */
	mutex_lock(&dqopt->dqonoff_mutex);
	if (!(dqopt->flags & DQUOT_QUOTA_SYS_FILE)) {
		ret = -EINVAL;
		goto out_mutex;
	}
	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		struct inode *inode = dqopt->files[cnt];

		if (held[cnt] && (IS_ERR(held[cnt]) ||
		    !f2fs_hidden_quota_transaction_inode(sbi, required, cnt, held[cnt]))) {
			ret = -EINVAL;
			goto out_mutex;
		}
		if (f2fs_hidden_quota_type_unloaded(sb, cnt))
			continue;
		if (!(required & (1U << cnt)) ||
		    !sb_has_quota_active(sb, cnt) ||
		    !f2fs_hidden_quota_transaction_inode(sbi, required, cnt, inode) ||
		    !dqopt->ops[cnt] ||
		    !test_bit(DQF_SYS_FILE_B, &dqopt->info[cnt].dqi_flags) ||
		    dqopt->info[cnt].dqi_fmt_id != QFMT_VFS_V1 ||
		    (required == F2FS_HIDDEN_PROJECT_QUOTA_MASK &&
		     !f2fs_project_quota_active_inode(sbi, cnt, inode)) ||
		    (held[cnt] && held[cnt] != inode)) {
			ret = -EIO;
			goto out_mutex;
		}
		active |= 1U << cnt;
		if (!held[cnt]) {
			held[cnt] = igrab(inode);
			if (!held[cnt]) {
				ret = -EIO;
				goto out_mutex;
			}
		}
	}
	if (loaded && *loaded != active)
		ret = -EINVAL;
out_mutex:
	mutex_unlock(&dqopt->dqonoff_mutex);
	if (ret)
		return ret; /* caller still owns each retained reference */

	f2fs_begin_hidden_terminal_locked(sbi);

	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		int err;
		bool unloaded;

		if (!(active & (1U << cnt)))
			continue;
		err = dquot_quota_off(sb, cnt);
		mutex_lock(&dqopt->dqonoff_mutex);
		unloaded = f2fs_hidden_quota_type_unloaded(sb, cnt);
		mutex_unlock(&dqopt->dqonoff_mutex);
		if (unloaded && loaded)
			*loaded &= ~(1U << cnt);
		if (!unloaded && !err)
			err = -EBUSY;
		if (err && !ret)
			ret = err;
	}

	/* Generic detach must really be complete; no manual clearing of the
	 * table or release of refs to a still-attached quota owner. */
	mutex_lock(&dqopt->dqonoff_mutex);
	for (cnt = 0; cnt < MAXQUOTAS; cnt++)
		if (!f2fs_hidden_quota_type_unloaded(sb, cnt)) {
			mutex_unlock(&dqopt->dqonoff_mutex);
			return ret ? ret : -EBUSY;
		}
	mutex_unlock(&dqopt->dqonoff_mutex);

	f2fs_flush_merged_writes(sbi);
	for (;;) {
		prepare_to_wait(&sbi->cp_wait, &wait, TASK_UNINTERRUPTIBLE);
		if (!get_pages(sbi, F2FS_WB_CP_DATA) &&
		    !get_pages(sbi, F2FS_WB_DATA))
			break;
		io_schedule_timeout(5 * HZ);
	}
	finish_wait(&sbi->cp_wait, &wait);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	f2fs_wait_bio_lifetime(sbi);
#endif

	/* This is discarded dying cache, not a durable clean transition.
	 * The terminal flag forbids a later checkpoint or new quota write. */
	for (cnt = 0; cnt < MAXQUOTAS; cnt++) {
		struct inode *inode = held[cnt];

		if (!inode)
			continue;
		if (!f2fs_hidden_quota_transaction_inode(sbi, required, cnt, inode))
			return ret ? ret : -EIO;
		truncate_inode_pages(inode->i_mapping, 0);
		if (get_dirty_pages(inode) ||
		    mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
		    mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))
			return ret ? ret : -EBUSY;
	}
	if (atomic_read(&sbi->hidden_quota_dirty_pages) ||
	    get_pages(sbi, F2FS_WB_CP_DATA) || get_pages(sbi, F2FS_WB_DATA))
		return ret ? ret : -EBUSY;
	for (cnt = 0; cnt < MAXQUOTAS; cnt++)
		if (held[cnt]) {
			iput(held[cnt]);
			held[cnt] = NULL;
		}
	*detached = true;
	return ret;
}

/* The caller retains the original shutdown error. A true detached output
 * only means that generic ownership and the retained refs are gone. */
int f2fs_terminal_hidden_quota_detach_locked(struct f2fs_sb_info *sbi,
			struct inode **held, bool *detached)
{
	struct super_block *sb = sbi->sb;

	if (!detached)
		return -EINVAL;
	*detached = false;
	if (atomic_read(&sb->s_active) || sb->s_root ||
	    (sb->s_flags & MS_ACTIVE) ||
	    !is_sbi_flag_set(sbi, SBI_IS_CLOSE) ||
	    is_sbi_flag_set(sbi, SBI_POR_DOING))
		return -EINVAL;
	return __f2fs_terminal_hidden_quota_detach_locked(sbi, held,
							 NULL, detached);
}

/* Distinct unpublished POR owner. A successful detach consumes the actual
 * load state, but does not publish a root or a recovery checkpoint. */
int f2fs_terminal_hidden_quota_por_locked(struct f2fs_sb_info *sbi,
			struct f2fs_hidden_quota_load_state *state, bool *detached)
{
	struct super_block *sb = sbi->sb;
	int refs = atomic_read(&sb->s_active), ret;

	if (!detached)
		return -EINVAL;
	*detached = false;
	if (!state || !state->started || !state->por || !state->selected_here ||
	    !state->required ||
	    state->required != f2fs_hidden_quota_provider_mask(sbi) ||
	    state->required != f2fs_hidden_quota_required(sbi) ||
	    (refs != 0 && refs != 1) || sb->s_root ||
	    (sb->s_flags & (MS_BORN | MS_ACTIVE)) ||
	    !is_sbi_flag_set(sbi, SBI_POR_DOING) || !sbi->ckpt ||
	    state->cp_version != cur_cp_version(F2FS_CKPT(sbi)))
		return -EINVAL;
	ret = __f2fs_terminal_hidden_quota_detach_locked(sbi, state->held,
						       &state->loaded, detached);
	if (*detached)
		memset(state, 0, sizeof(*state));
	return ret;
}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
static bool f2fs_hidden_final_pair(struct f2fs_sb_info *sbi)
{
	struct super_block *sb = sbi->sb;
	unsigned int required = f2fs_hidden_quota_provider_mask(sbi);

	return is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) &&
		required && required == f2fs_hidden_quota_required(sbi) &&
		sb->s_qcop == &f2fs_hidden_quotactl_ops &&
		(sb_dqopt(sb)->flags & DQUOT_QUOTA_SYS_FILE);
}

static bool f2fs_hidden_final_flush_idle(struct f2fs_sb_info *sbi)
{
	struct flush_cmd_control *fcc = SM_I(sbi)->fcc_info;

	return fcc && !ACCESS_ONCE(fcc->dispatch_list) &&
		llist_empty(&fcc->issue_list) &&
		!atomic_read(&fcc->issing_flush);
}

/* Only the actual checked, published clean owner reaches this void kill
 * path. VFS owns exclusive s_umount with s_active zero; it still has a root.
 * Prepared controllers and sysfs registration are actual mount ownership. */
void f2fs_prepare_hidden_final_kill_locked(struct f2fs_sb_info *sbi)
{
	struct flush_cmd_control *fcc = SM_I(sbi)->fcc_info;

	lockdep_assert_held(&sbi->sb->s_umount);
	set_sbi_flag(sbi, SBI_IS_CLOSE);
	f2fs_exit_sysfs(sbi);
	set_sbi_flag(sbi, SBI_HIDDEN_QUOTA_SYSFS_STOPPED);

	down_write(&sbi->hidden_quota_lifecycle_sem);
	/* Exclusive s_umount excludes another selected GC/DCC iteration.
	 * Pause the actual discard task, then join both real task owners. */
	f2fs_restore_discard_worker_locked(sbi, true);
	stop_discard_thread(sbi);
	stop_gc_thread(sbi);

	/* No independent merge callers remain. A completed caller can leave
	 * its dispatch worker finishing the list; wait for its actual idle
	 * notifications before stop. Without a worker this is already idle. */
	wake_up_all(&fcc->flush_wait_queue);
	wait_event(fcc->flush_wait_queue, f2fs_hidden_final_flush_idle(sbi));
	clear_opt(sbi, FLUSH_MERGE);
	destroy_flush_cmd_control(sbi, false);
	clear_opt(sbi, DISCARD);
	set_sbi_flag(sbi, SBI_HIDDEN_QUOTA_PRODUCERS_STOPPED);
	up_write(&sbi->hidden_quota_lifecycle_sem);
}

static bool f2fs_hidden_final_unloaded(struct f2fs_sb_info *sbi)
{
	struct super_block *sb = sbi->sb;
	struct quota_info *dqopt = sb_dqopt(sb);
	int cnt;

	mutex_lock(&dqopt->dqonoff_mutex);
	for (cnt = 0; cnt < MAXQUOTAS; cnt++)
		if (!f2fs_hidden_quota_type_unloaded(sb, cnt))
			break;
	mutex_unlock(&dqopt->dqonoff_mutex);
	return cnt == MAXQUOTAS;
}

static void f2fs_hidden_final_wait_writeback(struct f2fs_sb_info *sbi)
{
	DEFINE_WAIT(wait);

	f2fs_flush_merged_writes(sbi);
	for (;;) {
		prepare_to_wait(&sbi->cp_wait, &wait, TASK_UNINTERRUPTIBLE);
		if (!get_pages(sbi, F2FS_WB_CP_DATA) &&
		    !get_pages(sbi, F2FS_WB_DATA))
			break;
		io_schedule_timeout(5 * HZ);
	}
	finish_wait(&sbi->cp_wait, &wait);
	f2fs_wait_bio_lifetime(sbi);
}

/* The selected mount transaction has validated and retained these actual
 * raw references. No new quota user or write can appear after the shared
 * terminal gate. The selected pair owns U/G or U/G/P. Full generic off uses
 * USAGE|LIMITS, never SUSPENDED:
 * its fixed flags cannot take the generic invalid/suspend-busy exits.
 * Initial ordinary-provider unwind owns no loaded generic slots at all.
 * Return the actual generic status, not a second ownership assertion. */
static int f2fs_consume_validated_hidden_quota_refs_locked(
				struct f2fs_sb_info *sbi, struct inode **held)
{
	int type, ret = 0;

	lockdep_assert_held(&sbi->sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	if (f2fs_hidden_final_pair(sbi))
		ret = dquot_quota_off(sbi->sb, -1);
	f2fs_hidden_final_wait_writeback(sbi);
	for (type = 0; type < MAXQUOTAS; type++) {
		struct inode *inode = held[type];

		if (!inode)
			continue;
		/* Real mapping invalidation consumes the dirty-page charge.
		 * Existing BIOs completed; no new allocation is admitted. */
		truncate_inode_pages(inode->i_mapping, 0);
		iput(inode);
		held[type] = NULL;
	}
	return ret;
}

static bool f2fs_hidden_terminal_imeta_empty(struct f2fs_sb_info *sbi)
{
	bool empty;

	spin_lock(&sbi->inode_lock[DIRTY_META]);
	empty = list_empty(&sbi->inode_list[DIRTY_META]) &&
		!get_pages(sbi, F2FS_DIRTY_IMETA);
	spin_unlock(&sbi->inode_lock[DIRTY_META]);
	return empty;
}

/* Dying metadata cache. The actual terminal gate has drained
 * active writepage readers and forbids new media work; existing merged
 * BIOs must still complete. Never run this on a healthy checkpoint or
 * manufacture a successful dirty-count reset. */
static bool f2fs_hidden_terminal_por_pair(struct f2fs_sb_info *sbi)
{
	struct super_block *sb = sbi->sb;

	return f2fs_hidden_final_pair(sbi) ||
		(sb->dq_op == &f2fs_quota_operations &&
		 sb->s_qcop == &f2fs_quotactl_ops &&
		 !(sb_dqopt(sb)->flags & DQUOT_QUOTA_SYS_FILE));
}

/* Actual cache consumption after the shared no-new-write gate. Both
 * original special inode references remain held until the caller iputs. */
static void f2fs_consume_terminal_metadata_cache_locked(struct f2fs_sb_info *sbi)
{
	f2fs_hidden_final_wait_writeback(sbi);
	/* Actual invalidatepage consumes dirty metadata page accounting.
	 * Do not hold the terminal writer while truncating page-locked cache. */
	truncate_inode_pages(sbi->node_inode->i_mapping, 0);
	truncate_inode_pages(sbi->meta_inode->i_mapping, 0);
	f2fs_wait_bio_lifetime(sbi);
}

static int __f2fs_discard_hidden_terminal_metadata_locked(
				struct f2fs_sb_info *sbi, bool por)
{
	struct super_block *sb = sbi->sb;
	struct inode *node = sbi->node_inode, *meta = sbi->meta_inode;

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	if (!f2fs_hidden_terminal_no_write(sbi) ||
	    !(por ? f2fs_hidden_terminal_por_pair(sbi) : f2fs_hidden_final_pair(sbi)) ||
	    !SM_I(sbi) || !NM_I(sbi) ||
	    !SM_I(sbi)->dcc_info || !SM_I(sbi)->fcc_info || sbi->gc_thread ||
	    SM_I(sbi)->dcc_info->f2fs_issue_discard ||
	    SM_I(sbi)->fcc_info->f2fs_issue_flush ||
	    !f2fs_hidden_final_flush_idle(sbi) ||
	    f2fs_hidden_quota_refs_mask(sbi->hidden_mount_quota_inode) ||
	    !f2fs_hidden_final_unloaded(sbi) ||
	    IS_ERR_OR_NULL(node) || IS_ERR_OR_NULL(meta) || node == meta ||
	    node->i_sb != sb || meta->i_sb != sb ||
	    node->i_ino != F2FS_NODE_INO(sbi) || meta->i_ino != F2FS_META_INO(sbi) ||
	    node->i_mapping->host != node || meta->i_mapping->host != meta)
		return -EINVAL;

	f2fs_consume_terminal_metadata_cache_locked(sbi);
	if (!f2fs_hidden_terminal_imeta_empty(sbi) ||
	    node->i_mapping->nrpages || meta->i_mapping->nrpages ||
	    mapping_tagged(node->i_mapping, PAGECACHE_TAG_DIRTY) ||
	    mapping_tagged(node->i_mapping, PAGECACHE_TAG_WRITEBACK) ||
	    mapping_tagged(meta->i_mapping, PAGECACHE_TAG_DIRTY) ||
	    mapping_tagged(meta->i_mapping, PAGECACHE_TAG_WRITEBACK) ||
	    get_pages(sbi, F2FS_DIRTY_NODES) || get_pages(sbi, F2FS_DIRTY_META) ||
	    get_pages(sbi, F2FS_WB_CP_DATA) || get_pages(sbi, F2FS_WB_DATA))
		return -EBUSY;
	return 0;
}

/* Actual checked, published final owner, after quota ownership consumption.
 * No ordinary inode or special writepage producer can rematerialize these
 * mappings; actual truncation and callback waits cannot return incomplete. */
void f2fs_discard_hidden_terminal_metadata_locked(struct f2fs_sb_info *sbi)
{
	lockdep_assert_held(&sbi->sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	f2fs_consume_terminal_metadata_cache_locked(sbi);
}

/* Distinct failed, unpublished POR owner. Call only after all actual
 * initial refs were consumed, with original CP and either the selected
 * unloaded or the original fresh provider; no recovery checkpoint. */
int f2fs_discard_hidden_terminal_por_metadata_locked(struct f2fs_sb_info *sbi,
						unsigned long long version)
{
	struct super_block *sb = sbi->sb;
	int refs = atomic_read(&sb->s_active);

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	if ((refs != 0 && refs != 1) || sb->s_root ||
	    (sb->s_flags & (MS_BORN | MS_ACTIVE)) ||
	    sbi->hidden_mount_phase != F2FS_HIDDEN_MOUNT_UNPUBLISHED ||
	    !is_sbi_flag_set(sbi, SBI_POR_DOING) || !sbi->ckpt ||
	    version != cur_cp_version(F2FS_CKPT(sbi)) ||
	    !f2fs_hidden_terminal_por_pair(sbi))
		return -EINVAL;
	return __f2fs_discard_hidden_terminal_metadata_locked(sbi, true);
}

/* Actual checked published typed owner. All ordinary VFS inodes have been
 * evicted before the put_super callback, and selected quota-on/off cannot
 * change usage ownership. The mount owns actual pins for original RW and
 * no slots/pins for original RO. A health status is not incomplete cleanup. */
int f2fs_finish_hidden_final_locked(struct f2fs_sb_info *sbi)
{
	struct super_block *sb = sbi->sb;
	struct inode **pins = sbi->hidden_mount_quota_inode;
	struct inode *held[MAXQUOTAS] = { NULL };
	unsigned int required, limits, pins_mask;
	int type, ret = 0, err;

	lockdep_assert_held(&sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	required = f2fs_hidden_quota_provider_mask(sbi);
	pins_mask = f2fs_hidden_quota_refs_mask(pins);
	if (sbi->hidden_mount_phase == F2FS_HIDDEN_MOUNT_RO_INACTIVE && !pins_mask) {
		/* A real inactive RO epoch has no generic slots or raw pins. */
		f2fs_wait_bio_lifetime(sbi);
		if (!required || !f2fs_hidden_final_pair(sbi) ||
		    !f2fs_hidden_final_unloaded(sbi) ||
		    !f2fs_readonly(sb) || f2fs_cp_error(sbi) ||
		    is_sbi_flag_set(sbi, SBI_IS_DIRTY) ||
		    is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) ||
		    f2fs_hidden_quota_cp_pending(sbi) ||
		    is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG) ||
		    !is_set_ckpt_flags(sbi, CP_UMOUNT_FLAG))
			ret = -EIO;
		return ret;
	}

	/* A retained/failing owner is never treated as an inactive RO epoch.
	 * Clean off requires the actual complete active typed pin set. */
	if (sbi->hidden_mount_phase != F2FS_HIDDEN_MOUNT_RW_ACTIVE ||
	    !required || !f2fs_hidden_final_pair(sbi) ||
	    pins_mask != required || f2fs_cp_error(sbi))
		ret = -EIO;
	else if (f2fs_readonly(sb))
		ret = -EROFS;
	else
		ret = f2fs_off_hidden_quotas_locked(sbi, held, &limits, CP_UMOUNT);
	if (!ret) {
		f2fs_hidden_final_wait_writeback(sbi);
		if (!f2fs_hidden_final_unloaded(sbi) || f2fs_cp_error(sbi) ||
		    is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) ||
		    f2fs_hidden_quota_cp_pending(sbi) ||
		    is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG) ||
		    !is_set_ckpt_flags(sbi, CP_UMOUNT_FLAG) ||
		    atomic_read(&sbi->hidden_quota_dirty_pages) ||
		    f2fs_hidden_quota_refs_mask(held) != required)
			ret = -EIO;
	}
	for (type = 0; type < MAXQUOTAS; type++) {
		/* The clean-off helper produces its own extra references. */
		if (!held[type])
			continue;
		if (!ret && (held[type] != pins[type] ||
		    !f2fs_hidden_quota_transaction_inode(sbi, required, type, held[type]) ||
		    get_dirty_pages(held[type]) ||
		    mapping_tagged(held[type]->i_mapping, PAGECACHE_TAG_DIRTY) ||
		    mapping_tagged(held[type]->i_mapping, PAGECACHE_TAG_WRITEBACK)))
			ret = -EIO;
		iput(held[type]);
		held[type] = NULL;
	}
	if (ret) {
		/* Original RW pins cannot be lost by a partial clean stop. Full
		 * generic off consumes every still-active slot, then the actual
		 * retained raw mappings and mount references. No clean CP. */
		sbi->hidden_mount_phase = F2FS_HIDDEN_MOUNT_RW_RETAINED;
		f2fs_begin_hidden_terminal_locked(sbi);
		err = f2fs_consume_validated_hidden_quota_refs_locked(sbi, pins);
		if (err)
			f2fs_msg(sb, KERN_ERR, "Terminal quota off status %d", err);
	} else {
		for (type = 0; type < MAXQUOTAS; type++)
			if (pins[type]) {
				iput(pins[type]);
				pins[type] = NULL;
			}
	}
	/* Actual quota slots/pins were consumed above; late RW DCC and
	 * BIO ownership still belong to this final epoch. */
	sbi->hidden_mount_phase = F2FS_HIDDEN_MOUNT_RW_DRAINED;
	return ret;
}

/* The VFS void put_super cannot abandon ownership. The checked initial
 * handoff established every object consumed here and excludes remount or
 * usage-off; each operation joins/waits/releases its actual owner. Health
 * status is logged separately, never used to leave live mount resources. */
static void f2fs_put_hidden_selected_super(struct f2fs_sb_info *sbi)
{
	struct super_block *sb = sbi->sb;
	int ret;

	lockdep_assert_held(&sb->s_umount);
	/* Exclude the real F2FS shrinker before disposing special cache. */
	mutex_lock(&sbi->umount_mutex);
	f2fs_leave_shrinker(sbi);
	mutex_unlock(&sbi->umount_mutex);

	down_write(&sbi->hidden_quota_lifecycle_sem);
	ret = f2fs_finish_hidden_final_locked(sbi);
	if (f2fs_hidden_terminal_no_write(sbi))
		f2fs_discard_hidden_terminal_metadata_locked(sbi);
	else if (f2fs_hidden_mount_rw_owner(sbi))
		f2fs_hidden_final_wait_writeback(sbi);
	else {
		/* Original RO has no write owner. Consume actual read-only
		 * metadata cache without a checkpoint or a write submission. */
		f2fs_wait_bio_lifetime(sbi);
		truncate_inode_pages(sbi->node_inode->i_mapping, 0);
		truncate_inode_pages(sbi->meta_inode->i_mapping, 0);
		f2fs_wait_bio_lifetime(sbi);
	}

	/* Each special inode has its real mount reference; generic shutdown
	 * already evicted ordinary inodes. iput waits its final writeback and
	 * actual eviction before the owned pointer is consumed. */
	iput(sbi->node_inode);
	sbi->node_inode = NULL;
	iput(sbi->meta_inode);
	sbi->meta_inode = NULL;
	if (f2fs_hidden_mount_rw_owner(sbi))
		f2fs_flush_merged_writes(sbi);
	f2fs_wait_bio_lifetime(sbi);
	f2fs_drain_hidden_final_discards_locked(sbi);
	up_write(&sbi->hidden_quota_lifecycle_sem);

	if (ret)
		f2fs_msg(sb, KERN_ERR, "Final hidden quota checkpoint status %d; fsck required", ret);
	/* No callback or allocation can now add entries or use stats. */
	release_ino_entry(sbi, true);
	f2fs_destroy_stats(sbi);
}

/*
 * The live clean owner keeps its original options, and limits describe
 * actual policy independently of mount flags. No option-change remounts
 * or dirty recovery are admitted here.
 */
static bool f2fs_hidden_live_checkpoint_clean(struct f2fs_sb_info *sbi)
{
	return is_set_ckpt_flags(sbi, CP_UMOUNT_FLAG) &&
		!is_set_ckpt_flags(sbi, CP_ORPHAN_PRESENT_FLAG) &&
		!is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG) &&
		!sbi->im[ORPHAN_INO].ino_num && !f2fs_cp_error(sbi) &&
		!is_sbi_flag_set(sbi, SBI_NEED_FSCK) &&
		!is_sbi_flag_set(sbi, SBI_IS_DIRTY) &&
		!is_sbi_flag_set(sbi, SBI_NEED_CP) &&
		!is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) &&
		!f2fs_hidden_quota_cp_pending(sbi) &&
		f2fs_hidden_por_cache_clean(sbi);
}

static bool f2fs_hidden_live_active_refs(struct f2fs_sb_info *sbi,
					struct inode **refs, unsigned int limits)
{
	struct super_block *sb = sbi->sb;
	unsigned int required = f2fs_hidden_live_required(sbi);
	int type;

	if (!required || (limits & ~required) ||
	    !f2fs_hidden_quota_owner_all_active(sbi) ||
	    f2fs_hidden_quota_refs_mask(refs) != required)
		return false;
	for (type = 0; type < MAXQUOTAS; type++) {
		struct inode *inode;
		bool valid;

		if (!(required & (1U << type)))
			continue;
		inode = f2fs_grab_active_hidden_quota_inode(sbi, type);
		if (IS_ERR_OR_NULL(inode))
			return false;
		valid = inode == refs[type] &&
			sb_has_quota_limits_enabled(sb, type) == !!(limits & (1U << type));
		iput(inode);
		if (!valid)
			return false;
	}
	return true;
}

/* Current writers, not live read completions, belong to a live remount.
 * The caller quiesces producers and clears real dirty work first. */
static void f2fs_hidden_live_wait_writes(struct f2fs_sb_info *sbi)
{
	f2fs_flush_merged_writes(sbi);
	f2fs_wait_write_bio_lifetime(sbi);
}

/* This is deliberately not the one-way dying-mount terminal flag. */
static void f2fs_hidden_live_publish_ro_locked(struct f2fs_sb_info *sbi,
						bool retained)
{
	lockdep_assert_held(&sbi->sb->s_umount);
	lockdep_assert_held(&sbi->hidden_quota_lifecycle_sem);
	down_write(&sbi->hidden_quota_sem);
	f2fs_lock_all(sbi);
	down_write(&sbi->node_write);
	down_write(&sbi->hidden_terminal_write_sem);
	sbi->sb->s_flags |= MS_RDONLY;
	if (retained) {
		sbi->hidden_mount_phase = F2FS_HIDDEN_MOUNT_RW_RETAINED;
		f2fs_hidden_quota_mark_repair(sbi);
	}
	up_write(&sbi->hidden_terminal_write_sem);
	up_write(&sbi->node_write);
	f2fs_unlock_all(sbi);
	up_write(&sbi->hidden_quota_sem);
	/* VFS owns clearing s_readonly_remount on callback return. */
	smp_wmb();
}

static void f2fs_hidden_live_drop_refs(struct inode **refs)
{
	int type;

	for (type = 0; type < MAXQUOTAS; type++) {
		if (refs[type]) {
			iput(refs[type]);
			refs[type] = NULL;
		}
	}
}

static void f2fs_hidden_live_stop_flush_locked(struct f2fs_sb_info *sbi)
{
	struct flush_cmd_control *fcc = SM_I(sbi)->fcc_info;

	wake_up_all(&fcc->flush_wait_queue);
	wait_event(fcc->flush_wait_queue, f2fs_hidden_final_flush_idle(sbi));
	clear_opt(sbi, FLUSH_MERGE);
	destroy_flush_cmd_control(sbi, false);
}

/* All aliases have been write-held and checked by VFS, including the
 * forced-RO case. Keep actual raw mount refs until generic full off,
 * final clean CP and the real DCC drain complete. */
static int f2fs_hidden_live_close_locked(struct f2fs_sb_info *sbi)
{
	struct super_block *sb = sbi->sb;
	struct inode **pins = sbi->hidden_mount_quota_inode;
	struct inode *held[MAXQUOTAS] = { NULL };
	unsigned int limits = 0, required = f2fs_hidden_live_required(sbi);
	bool prior;
	int type, ret;

	if (!required || sbi->hidden_mount_phase != F2FS_HIDDEN_MOUNT_RW_ACTIVE ||
	    !f2fs_hidden_live_active_refs(sbi, pins, sbi->hidden_mount_limit_mask) ||
	    f2fs_cp_error(sbi) || is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR))
		return -EIO;
	ret = f2fs_pause_discard_worker_locked(sbi, &prior);
	if (ret)
		return ret;
	/* Actual read-derived updates that were already admitted finish
	 * before the new closing epoch. The checkpoint may still write. */
	down_write(&sbi->hidden_terminal_write_sem);
	sbi->hidden_mount_phase = F2FS_HIDDEN_MOUNT_RW_CLOSING;
	up_write(&sbi->hidden_terminal_write_sem);
	stop_gc_thread(sbi);
	writeback_inodes_sb(sb, WB_REASON_SYNC);
	sync_inodes_sb(sb);
	f2fs_hidden_live_wait_writes(sbi);
	f2fs_hidden_live_stop_flush_locked(sbi);

	ret = f2fs_off_hidden_quotas_locked(sbi, held, &limits, CP_UMOUNT);
	if (ret)
		goto retained;
	f2fs_hidden_live_wait_writes(sbi);
	if (limits != sbi->hidden_mount_limit_mask ||
	    !f2fs_hidden_final_unloaded(sbi) ||
	    f2fs_hidden_quota_refs_mask(held) != required ||
	    !f2fs_hidden_live_checkpoint_clean(sbi)) {
		ret = -EIO;
		goto retained;
	}
	for (type = 0; type < MAXQUOTAS; type++) {
		if (!(required & (1U << type)))
			continue;
		if (held[type] != pins[type] || get_dirty_pages(held[type]) ||
		    mapping_tagged(held[type]->i_mapping, PAGECACHE_TAG_DIRTY) ||
		    mapping_tagged(held[type]->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
			ret = -EIO;
			goto retained;
		}
	}

	/* CP generated actual committed discard commands. Do not use the
	 * dying-mount discard-entry destructor on a live filesystem. */
	if (f2fs_readonly(sb) || f2fs_cp_error(sbi)) {
		ret = -EIO;
		goto retained;
	}
	f2fs_wait_discard_bios(sbi);
	if (!f2fs_discard_transition_idle(sbi)) {
		ret = -EIO;
		goto retained;
	}

	f2fs_hidden_live_publish_ro_locked(sbi, false);
	f2fs_hidden_live_wait_writes(sbi);
	if (!f2fs_hidden_live_checkpoint_clean(sbi)) {
		ret = -EIO;
		goto retained;
	}
	f2fs_hidden_live_drop_refs(held);
	f2fs_hidden_live_drop_refs(pins);
	if (!f2fs_hidden_live_checkpoint_clean(sbi)) {
		ret = -EIO;
		goto retained;
	}
	sbi->hidden_mount_phase = F2FS_HIDDEN_MOUNT_RO_INACTIVE;
	sbi->mount_opt.opt = sbi->hidden_mount_requested_opts & ~F2FS_MOUNT_FLUSH_MERGE;
	return 0;

retained:
	/* No fake rollback: if clean stop failed, the actual former RW
	 * resources remain owned by this read-only mount until final. */
	f2fs_hidden_live_publish_ro_locked(sbi, true);
	f2fs_hidden_live_wait_writes(sbi);
	f2fs_hidden_live_drop_refs(held);
	sbi->mount_opt.opt = sbi->hidden_mount_requested_opts &
		~(F2FS_MOUNT_DISCARD | F2FS_MOUNT_FLUSH_MERGE);
	return ret;
}

/* Ordinary RO->RW first loads real selected typed slots while all aliases
 * remain write-held. Existing read I/O may proceed, but new raw writes
 * and background workers are explicitly gated by RO_OPENING. */
static int f2fs_hidden_live_open_locked(struct f2fs_sb_info *sbi)
{
	struct super_block *sb = sbi->sb;
	struct f2fs_hidden_quota_load_state state = { };
	struct inode **pins = sbi->hidden_mount_quota_inode;
	unsigned long opts = sbi->hidden_mount_requested_opts;
	unsigned long long version;
	unsigned int required = f2fs_hidden_live_required(sbi);
	int type, ret;

	if (!required || (sbi->hidden_mount_limit_mask & ~required) ||
	    sbi->hidden_mount_phase != F2FS_HIDDEN_MOUNT_RO_INACTIVE ||
	    f2fs_hidden_quota_refs_mask(pins) || !f2fs_hidden_final_unloaded(sbi) ||
	    !f2fs_hidden_live_checkpoint_clean(sbi) ||
	    is_sbi_flag_set(sbi, SBI_NEED_SB_WRITE) || sbi->gc_thread ||
	    !f2fs_discard_transition_idle(sbi) ||
	    !f2fs_hidden_final_flush_idle(sbi) || SM_I(sbi)->fcc_info->f2fs_issue_flush)
		return -EIO;

	version = cur_cp_version(F2FS_CKPT(sbi));
	/* All regular write admissions are still excluded by the VFS
	 * transition flag while the actual generic loader sees writable. */
	down_write(&sbi->hidden_terminal_write_sem);
	sbi->hidden_mount_phase = F2FS_HIDDEN_MOUNT_RO_OPENING;
	smp_wmb();
	sb->s_flags &= ~MS_RDONLY;
	up_write(&sbi->hidden_terminal_write_sem);
	sbi->mount_opt.opt = opts & ~(F2FS_MOUNT_DISCARD | F2FS_MOUNT_FLUSH_MERGE);
	if (opts & F2FS_MOUNT_FLUSH_MERGE) {
		ret = f2fs_prepare_flush_thread_locked(sbi);
		if (ret)
			goto retained;
	}
	ret = f2fs_load_hidden_quotas_locked(sbi, sbi->hidden_mount_limit_mask, &state);
	if (ret)
		goto retained;
	if (state.por || state.required != required ||
	    state.loaded != required ||
	    state.cp_version != version ||
	    !f2fs_hidden_live_active_refs(sbi, state.held, sbi->hidden_mount_limit_mask)) {
		ret = -EIO;
		goto retained;
	}
	if (opts & F2FS_MOUNT_BG_GC) {
		ret = f2fs_prepare_gc_thread_locked(sbi);
		if (ret)
			goto retained;
	}
	if (f2fs_readonly(sb) || cur_cp_version(F2FS_CKPT(sbi)) != version ||
	    !f2fs_hidden_live_checkpoint_clean(sbi) ||
	    !f2fs_clean_mount_producers_ready(sbi, opts, true)) {
		ret = -EIO;
		goto retained;
	}
	for (type = 0; type < MAXQUOTAS; type++) {
		pins[type] = state.held[type];
		state.held[type] = NULL;
	}
	sbi->mount_opt.opt = opts;
	sbi->hidden_mount_phase = F2FS_HIDDEN_MOUNT_RW_ACTIVE;
	f2fs_wake_flush_thread_locked(sbi);
	f2fs_wake_gc_thread_locked(sbi);
	f2fs_restore_discard_worker_locked(sbi, false);
	return 0;

retained:
	/* Keep actual partial refs and slots; a live mount must not use a
	 * dying-mount discard or pretend the previous RO state was restored. */
	for (type = 0; type < MAXQUOTAS; type++) {
		pins[type] = state.held[type];
		state.held[type] = NULL;
	}
	f2fs_hidden_live_publish_ro_locked(sbi, true);
	stop_gc_thread(sbi);
	f2fs_hidden_live_stop_flush_locked(sbi);
	f2fs_hidden_live_wait_writes(sbi);
	return ret;
}

static int f2fs_remount_hidden_selected(struct super_block *sb, int *flags, char *data)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	bool ro = !!(*flags & MS_RDONLY);
	int ret;

	lockdep_assert_held(&sb->s_umount);
	/* First profile: explicit mode-only transition, no option changes. */
	if ((data && *data) || ro == f2fs_readonly(sb) ||
	    ((*flags ^ sb->s_flags) & (MS_RMT_MASK & ~MS_RDONLY)))
		return -EOPNOTSUPP;
	if (!down_write_trylock(&sbi->hidden_quota_lifecycle_sem))
		return -EAGAIN;
	if (!f2fs_hidden_live_required(sbi) || !f2fs_hidden_final_pair(sbi) ||
	    !sb->s_root || (sb->s_flags & (MS_BORN | MS_ACTIVE)) !=
			(MS_BORN | MS_ACTIVE) ||
	    is_sbi_flag_set(sbi, SBI_POR_DOING) ||
	    is_sbi_flag_set(sbi, SBI_IS_CLOSE) ||
	    f2fs_hidden_terminal_no_write(sbi) || !SM_I(sbi)->fcc_info) {
		ret = -EIO;
		goto out;
	}
	ret = ro ? sb_recheck_remount_ro(sb) : sb_prepare_remount_rw(sb);
	if (!ret)
		ret = ro ? f2fs_hidden_live_close_locked(sbi) :
			   f2fs_hidden_live_open_locked(sbi);
out:
	up_write(&sbi->hidden_quota_lifecycle_sem);
	return ret;
}

#endif

/*
 * Hidden system-file quota controls. Ordinary external quota file callbacks
 * must never be reached while the validated system-file owner is selected.
 */
static int f2fs_hidden_qcop_state(struct f2fs_sb_info *sbi, int type,
				 bool write)
{
	struct super_block *sb = sbi->sb;

	if (type != -1 && !f2fs_hidden_quota_provider_type(sbi, type))
		return -EINVAL;
	if (!f2fs_hidden_quota_provider_mask(sbi) ||
	    sb->s_qcop != &f2fs_hidden_quotactl_ops)
		return -EINVAL;
	if (is_sbi_flag_set(sbi, SBI_POR_DOING))
		return -EAGAIN;
	if (f2fs_cp_error(sbi) || is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR))
		return -EIO;
	#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) &&
	    sbi->hidden_mount_phase == F2FS_HIDDEN_MOUNT_RW_RETAINED)
		return -EIO;
#endif
	if (!f2fs_hidden_quota_owner_all_active(sbi))
		return -ESRCH;
	if (write && f2fs_readonly(sb))
		return -EROFS;
	return 0;
}

/* Q_QUOTAON/OFF already own s_umount exclusively via quotactl. */
static int f2fs_hidden_quota_limits(struct super_block *sb, int type,
				   int format, bool enable)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	struct inode *inode = NULL;
	int ret;

	if (!f2fs_hidden_quota_provider_type(sbi, type) ||
	    (enable && format != QFMT_VFS_V1))
		return -EINVAL;
	lockdep_assert_held(&sb->s_umount);
	if (!down_write_trylock(&sbi->hidden_quota_lifecycle_sem))
		return -EAGAIN;
	ret = f2fs_hidden_qcop_state(sbi, type, true);
	if (ret)
		goto out;
	if (!sb_start_write_trylock(sb)) {
		ret = -EAGAIN;
		goto out;
	}
	if (enable) {
		inode = f2fs_grab_active_hidden_quota_inode(sbi, type);
		if (IS_ERR(inode)) {
			ret = PTR_ERR(inode);
			inode = NULL;
		} else if (!inode) {
			ret = -ESRCH;
		} else {
			/* Usage already active, enable only the actual limit bit. */
			ret = dquot_enable(inode, type, format, DQUOT_LIMITS_ENABLED);
		}
	} else {
		/* Do not unload or suspend the system file. */
		ret = dquot_disable(sb, type, DQUOT_LIMITS_ENABLED);
	}
	if (!ret && (!f2fs_hidden_quota_owner_all_active(sbi) ||
		     sb_has_quota_limits_enabled(sb, type) != enable)) {
		f2fs_hidden_quota_mark_repair(sbi);
		ret = -EIO;
	}
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	/* Preserve the actual desired policy across a future clean RO/RW
	 * owner transition, only after the real generic toggle was verified. */
	if (!ret && is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED) &&
	    sbi->hidden_mount_phase == F2FS_HIDDEN_MOUNT_RW_ACTIVE) {
		if (sb_has_quota_limits_enabled(sb, type))
			sbi->hidden_mount_limit_mask |= 1U << type;
		else
			sbi->hidden_mount_limit_mask &= ~(1U << type);
	}
#endif
	if (inode)
		iput(inode);
	if (!ret && (f2fs_cp_error(sbi) ||
		     is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR)))
		ret = -EIO;
	sb_end_write(sb);
out:
	up_write(&sbi->hidden_quota_lifecycle_sem);
	return ret;
}

static int f2fs_hidden_quota_limits_on(struct super_block *sb, int type, int fmt)
{
	return f2fs_hidden_quota_limits(sb, type, fmt, true);
}

static int f2fs_hidden_quota_limits_off(struct super_block *sb, int type)
{
	return f2fs_hidden_quota_limits(sb, type, QFMT_VFS_V1, false);
}

/* Ordinary controls own s_umount read and a real lifecycle reader. */
static int f2fs_hidden_qcop_begin(struct f2fs_sb_info *sbi, int type, bool write)
{
	int ret;

	lockdep_assert_held(&sbi->sb->s_umount);
	if (!down_read_trylock(&sbi->hidden_quota_lifecycle_sem))
		return -EAGAIN;
	ret = f2fs_hidden_qcop_state(sbi, type, write);
	if (!ret && write && !sb_start_write_trylock(sbi->sb))
		ret = -EAGAIN;
	if (ret)
		up_read(&sbi->hidden_quota_lifecycle_sem);
	return ret;
}

static int f2fs_hidden_qcop_end(struct f2fs_sb_info *sbi, bool write, int ret)
{
	if (!ret && (f2fs_cp_error(sbi) ||
		     is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR)))
		ret = -EIO;
	if (write)
		sb_end_write(sbi->sb);
	up_read(&sbi->hidden_quota_lifecycle_sem);
	return ret;
}

static int f2fs_hidden_qcop_get_info(struct super_block *sb, int type,
				    struct if_dqinfo *info)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	int ret;

	if (!f2fs_hidden_quota_provider_type(sbi, type))
		return -EINVAL;
	ret = f2fs_hidden_qcop_begin(sbi, type, false);
	if (ret)
		return ret;
	return f2fs_hidden_qcop_end(sbi, false, dquot_get_dqinfo(sb, type, info));
}

static int f2fs_hidden_qcop_set_info(struct super_block *sb, int type,
				    struct if_dqinfo *info)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	int ret;

	if (!f2fs_hidden_quota_provider_type(sbi, type))
		return -EINVAL;
	ret = f2fs_hidden_qcop_begin(sbi, type, true);
	if (ret)
		return ret;
	return f2fs_hidden_qcop_end(sbi, true, dquot_set_dqinfo_checked(sb, type, info));
}

static int f2fs_hidden_qcop_get_dqblk(struct super_block *sb, struct kqid qid,
				     struct fs_disk_quota *blk)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	int ret;

	if (!f2fs_hidden_quota_provider_type(sbi, qid.type))
		return -EINVAL;
	/* dqget/dqput may instantiate a real quota record. */
	ret = f2fs_hidden_qcop_begin(sbi, qid.type, true);
	if (ret)
		return ret;
	return f2fs_hidden_qcop_end(sbi, true, dquot_get_dqblk_checked(sb, qid, blk));
}

static int f2fs_hidden_qcop_set_dqblk(struct super_block *sb, struct kqid qid,
				     struct fs_disk_quota *blk)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	int ret;

	if (!f2fs_hidden_quota_provider_type(sbi, qid.type))
		return -EINVAL;
	ret = f2fs_hidden_qcop_begin(sbi, qid.type, true);
	if (ret)
		return ret;
	return f2fs_hidden_qcop_end(sbi, true, dquot_set_dqblk_checked(sb, qid, blk));
}

static int f2fs_hidden_qcop_sync(struct super_block *sb, int type)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	int ret;

	if (type != -1 && !f2fs_hidden_quota_provider_type(sbi, type))
		return -EINVAL;
	lockdep_assert_held(&sb->s_umount);
	/* A completely drained selected read-only owner has no quota work. */
	if (f2fs_readonly(sb)) {
		struct quota_info *dqopt = sb_dqopt(sb);
		int cnt;

		if (!down_read_trylock(&sbi->hidden_quota_lifecycle_sem))
			return -EAGAIN;
		ret = -EROFS;
		if (f2fs_hidden_quota_cp_enabled(sbi) &&
		    sb->s_qcop == &f2fs_hidden_quotactl_ops &&
		    !is_sbi_flag_set(sbi, SBI_POR_DOING) &&
		    !is_sbi_flag_set(sbi, SBI_IS_DIRTY) &&
		    !f2fs_cp_error(sbi) &&
		    !is_sbi_flag_set(sbi, SBI_QUOTA_NEED_REPAIR) &&
		    !f2fs_hidden_quota_cp_pending(sbi) &&
		    !is_set_ckpt_flags(sbi, CP_QUOTA_NEED_FSCK_FLAG) &&
		    !atomic_read(&sbi->hidden_quota_dirty_pages) &&
		    !get_pages(sbi, F2FS_WB_CP_DATA) &&
		    !get_pages(sbi, F2FS_WB_DATA)) {
			mutex_lock(&dqopt->dqonoff_mutex);
			for (cnt = 0; cnt < MAXQUOTAS; cnt++)
				if (!f2fs_hidden_quota_type_unloaded(sb, cnt))
					break;
			if (cnt == MAXQUOTAS)
				ret = 0;
			mutex_unlock(&dqopt->dqonoff_mutex);
		}
		up_read(&sbi->hidden_quota_lifecycle_sem);
		return ret;
	}

	ret = f2fs_hidden_qcop_begin(sbi, type, true);
	if (ret)
		return ret;
	mutex_lock(&sbi->gc_mutex);
	ret = f2fs_hidden_quota_checkpoint_locked(sbi, CP_SYNC);
	mutex_unlock(&sbi->gc_mutex);
	return f2fs_hidden_qcop_end(sbi, true, ret);
}

static const struct quotactl_ops f2fs_hidden_quotactl_ops = {
	.quota_on_meta	= f2fs_hidden_quota_limits_on,
	.quota_off	= f2fs_hidden_quota_limits_off,
	.quota_sync	= f2fs_hidden_qcop_sync,
	.get_info	= f2fs_hidden_qcop_get_info,
	.set_info	= f2fs_hidden_qcop_set_info,
	.get_dqblk	= f2fs_hidden_qcop_get_dqblk,
	.set_dqblk	= f2fs_hidden_qcop_set_dqblk,
	.quota_sync_checked = f2fs_hidden_qcop_sync,
};

static const struct quotactl_ops f2fs_quotactl_ops = {
	.quota_on	= f2fs_quota_on,
	.quota_off	= f2fs_quota_off,
	.quota_sync	= f2fs_quota_sync,
	.get_info	= dquot_get_dqinfo,
	.set_info	= dquot_set_dqinfo,
	.get_dqblk	= dquot_get_dqblk,
	.set_dqblk	= dquot_set_dqblk,
};
#else
static inline void f2fs_quota_off_umount(struct super_block *sb)
{
}
#endif

static struct super_operations f2fs_sops = {
	.alloc_inode	= f2fs_alloc_inode,
	.drop_inode	= f2fs_drop_inode,
	.destroy_inode	= f2fs_destroy_inode,
	.write_inode	= f2fs_write_inode,
	.dirty_inode	= f2fs_dirty_inode,
	.show_options	= f2fs_show_options,
#ifdef CONFIG_QUOTA
	.quota_read	= f2fs_quota_read,
	.quota_write	= f2fs_quota_write,
#endif
	.evict_inode	= f2fs_evict_inode,
	.put_super	= f2fs_put_super,
	.sync_fs	= f2fs_sync_fs_locked,
	.freeze_fs	= f2fs_freeze,
	.unfreeze_fs	= f2fs_unfreeze,
	.statfs		= f2fs_statfs,
	.remount_fs	= f2fs_remount,
};

#ifdef CONFIG_F2FS_FS_ENCRYPTION
static int f2fs_get_context(struct inode *inode, void *ctx, size_t len)
{
	return f2fs_getxattr(inode, F2FS_XATTR_INDEX_ENCRYPTION,
				F2FS_XATTR_NAME_ENCRYPTION_CONTEXT,
				ctx, len, NULL);
}

static int f2fs_set_context(struct inode *inode, const void *ctx, size_t len,
							void *fs_data)
{
	return f2fs_setxattr(inode, F2FS_XATTR_INDEX_ENCRYPTION,
				F2FS_XATTR_NAME_ENCRYPTION_CONTEXT,
				ctx, len, fs_data, XATTR_CREATE);
}

static unsigned f2fs_max_namelen(struct inode *inode)
{
	return S_ISLNK(inode->i_mode) ?
			inode->i_sb->s_blocksize : F2FS_NAME_LEN;
}

static const struct fscrypt_operations f2fs_cryptops = {
	.key_prefix	= "f2fs:",
	.get_context	= f2fs_get_context,
	.set_context	= f2fs_set_context,
	.is_encrypted	= f2fs_encrypted_inode,
	.empty_dir	= f2fs_empty_dir,
	.max_namelen	= f2fs_max_namelen,
};
#else
static const struct fscrypt_operations f2fs_cryptops = {
	.is_encrypted	= f2fs_encrypted_inode,
};
#endif

#ifdef CONFIG_QUOTA
static struct inode *f2fs_nfs_get_inode_common(struct super_block *sb,
		u64 ino, u32 generation)
#else
static struct inode *f2fs_nfs_get_inode(struct super_block *sb,
		u64 ino, u32 generation)
#endif
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	struct inode *inode;

	if (check_nid_range(sbi, ino))
		return ERR_PTR(-ESTALE);

	/*
	 * f2fs_iget isn't quite right if the inode is currently unallocated!
	 * However f2fs_iget currently does appropriate checks to handle stale
	 * inodes so everything is OK.
	 */
	inode = f2fs_iget_public(sb, ino);
	if (IS_ERR(inode))
		return ERR_CAST(inode);
	if (unlikely(generation && inode->i_generation != generation)) {
		/* we didn't find the right inode.. */
		iput(inode);
		return ERR_PTR(-ESTALE);
	}
	return inode;
}

#ifdef CONFIG_QUOTA
static struct inode *f2fs_nfs_get_inode(struct super_block *sb,
		u64 ino, u32 generation)
{
	struct f2fs_sb_info *sbi = F2FS_SB(sb);
	struct inode *inode;

	if (!f2fs_hidden_quota_lifecycle_tryget(sbi))
		return ERR_PTR(-EAGAIN);
	inode = f2fs_nfs_get_inode_common(sb, ino, generation);
	f2fs_hidden_quota_lifecycle_put(sbi);
	return inode;
}
#endif

static struct dentry *f2fs_fh_to_dentry(struct super_block *sb, struct fid *fid,
		int fh_len, int fh_type)
{
	return generic_fh_to_dentry(sb, fid, fh_len, fh_type,
				    f2fs_nfs_get_inode);
}

static struct dentry *f2fs_fh_to_parent(struct super_block *sb, struct fid *fid,
		int fh_len, int fh_type)
{
	return generic_fh_to_parent(sb, fid, fh_len, fh_type,
				    f2fs_nfs_get_inode);
}

static const struct export_operations f2fs_export_ops = {
	.fh_to_dentry = f2fs_fh_to_dentry,
	.fh_to_parent = f2fs_fh_to_parent,
	.get_parent = f2fs_get_parent,
};

static loff_t max_file_blocks(void)
{
	loff_t result = (DEF_ADDRS_PER_INODE - F2FS_INLINE_XATTR_ADDRS);
	loff_t leaf_count = ADDRS_PER_BLOCK;

	/* two direct node blocks */
	result += (leaf_count * 2);

	/* two indirect node blocks */
	leaf_count *= NIDS_PER_BLOCK;
	result += (leaf_count * 2);

	/* one double indirect node block */
	leaf_count *= NIDS_PER_BLOCK;
	result += leaf_count;

	return result;
}

static int __f2fs_commit_super(struct buffer_head *bh,
			struct f2fs_super_block *super)
{
	lock_buffer(bh);
	if (super)
		memcpy(bh->b_data + F2FS_SUPER_OFFSET, super, sizeof(*super));
	set_buffer_uptodate(bh);
	set_buffer_dirty(bh);
	unlock_buffer(bh);

	/* it's rare case, we can do fua all the time */
	return __sync_dirty_buffer(bh, WRITE_FLUSH_FUA);
}

static inline bool sanity_check_area_boundary(struct f2fs_sb_info *sbi,
					struct buffer_head *bh)
{
	struct f2fs_super_block *raw_super = (struct f2fs_super_block *)
					(bh->b_data + F2FS_SUPER_OFFSET);
	struct super_block *sb = sbi->sb;
	u32 segment0_blkaddr = le32_to_cpu(raw_super->segment0_blkaddr);
	u32 cp_blkaddr = le32_to_cpu(raw_super->cp_blkaddr);
	u32 sit_blkaddr = le32_to_cpu(raw_super->sit_blkaddr);
	u32 nat_blkaddr = le32_to_cpu(raw_super->nat_blkaddr);
	u32 ssa_blkaddr = le32_to_cpu(raw_super->ssa_blkaddr);
	u32 main_blkaddr = le32_to_cpu(raw_super->main_blkaddr);
	u32 segment_count_ckpt = le32_to_cpu(raw_super->segment_count_ckpt);
	u32 segment_count_sit = le32_to_cpu(raw_super->segment_count_sit);
	u32 segment_count_nat = le32_to_cpu(raw_super->segment_count_nat);
	u32 segment_count_ssa = le32_to_cpu(raw_super->segment_count_ssa);
	u32 segment_count_main = le32_to_cpu(raw_super->segment_count_main);
	u32 segment_count = le32_to_cpu(raw_super->segment_count);
	u32 log_blocks_per_seg = le32_to_cpu(raw_super->log_blocks_per_seg);
	u64 main_end_blkaddr = main_blkaddr +
				(segment_count_main << log_blocks_per_seg);
	u64 seg_end_blkaddr = segment0_blkaddr +
				(segment_count << log_blocks_per_seg);

	if (segment0_blkaddr != cp_blkaddr) {
		f2fs_msg(sb, KERN_INFO,
			"Mismatch start address, segment0(%u) cp_blkaddr(%u)",
			segment0_blkaddr, cp_blkaddr);
		return true;
	}

	if (cp_blkaddr + (segment_count_ckpt << log_blocks_per_seg) !=
							sit_blkaddr) {
		f2fs_msg(sb, KERN_INFO,
			"Wrong CP boundary, start(%u) end(%u) blocks(%u)",
			cp_blkaddr, sit_blkaddr,
			segment_count_ckpt << log_blocks_per_seg);
		return true;
	}

	if (sit_blkaddr + (segment_count_sit << log_blocks_per_seg) !=
							nat_blkaddr) {
		f2fs_msg(sb, KERN_INFO,
			"Wrong SIT boundary, start(%u) end(%u) blocks(%u)",
			sit_blkaddr, nat_blkaddr,
			segment_count_sit << log_blocks_per_seg);
		return true;
	}

	if (nat_blkaddr + (segment_count_nat << log_blocks_per_seg) !=
							ssa_blkaddr) {
		f2fs_msg(sb, KERN_INFO,
			"Wrong NAT boundary, start(%u) end(%u) blocks(%u)",
			nat_blkaddr, ssa_blkaddr,
			segment_count_nat << log_blocks_per_seg);
		return true;
	}

	if (ssa_blkaddr + (segment_count_ssa << log_blocks_per_seg) !=
							main_blkaddr) {
		f2fs_msg(sb, KERN_INFO,
			"Wrong SSA boundary, start(%u) end(%u) blocks(%u)",
			ssa_blkaddr, main_blkaddr,
			segment_count_ssa << log_blocks_per_seg);
		return true;
	}

	if (main_end_blkaddr > seg_end_blkaddr) {
		f2fs_msg(sb, KERN_INFO,
			"Wrong MAIN_AREA boundary, start(%u) end(%u) block(%u)",
			main_blkaddr,
			segment0_blkaddr +
				(segment_count << log_blocks_per_seg),
			segment_count_main << log_blocks_per_seg);
		return true;
	} else if (main_end_blkaddr < seg_end_blkaddr) {
		int err = 0;
		char *res;

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
		if (is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED))
			return true;
#endif
		/* fix in-memory information all the time */
		raw_super->segment_count = cpu_to_le32((main_end_blkaddr -
				segment0_blkaddr) >> log_blocks_per_seg);

		if (f2fs_readonly(sb) || bdev_read_only(sb->s_bdev)) {
			set_sbi_flag(sbi, SBI_NEED_SB_WRITE);
			res = "internally";
		} else {
			err = __f2fs_commit_super(bh, NULL);
			res = err ? "failed" : "done";
		}
		f2fs_msg(sb, KERN_INFO,
			"Fix alignment : %s, start(%u) end(%u) block(%u)",
			res, main_blkaddr,
			segment0_blkaddr +
				(segment_count << log_blocks_per_seg),
			segment_count_main << log_blocks_per_seg);
		if (err)
			return true;
	}
	return false;
}

static int sanity_check_raw_super(struct f2fs_sb_info *sbi,
				struct buffer_head *bh)
{
	struct f2fs_super_block *raw_super = (struct f2fs_super_block *)
					(bh->b_data + F2FS_SUPER_OFFSET);
	struct super_block *sb = sbi->sb;
	unsigned int blocksize;

	if (F2FS_SUPER_MAGIC != le32_to_cpu(raw_super->magic)) {
		f2fs_msg(sb, KERN_INFO,
			"Magic Mismatch, valid(0x%x) - read(0x%x)",
			F2FS_SUPER_MAGIC, le32_to_cpu(raw_super->magic));
		return 1;
	}

	/* Do not enter an unselected inode geometry. No mount selects it yet. */
	if (f2fs_extra_attr_profile_size(sbi,
				le32_to_cpu(raw_super->feature)) < 0) {
		f2fs_msg(sb, KERN_INFO, "EXTRA_ATTR geometry not selected");
		return 1;
	}

	/* Currently, support only 4KB page cache size */
	if (F2FS_BLKSIZE != PAGE_SIZE) {
		f2fs_msg(sb, KERN_INFO,
			"Invalid page_cache_size (%lu), supports only 4KB\n",
			PAGE_SIZE);
		return 1;
	}

	/* Currently, support only 4KB block size */
	blocksize = 1 << le32_to_cpu(raw_super->log_blocksize);
	if (blocksize != F2FS_BLKSIZE) {
		f2fs_msg(sb, KERN_INFO,
			"Invalid blocksize (%u), supports only 4KB\n",
			blocksize);
		return 1;
	}

	/* check log blocks per segment */
	if (le32_to_cpu(raw_super->log_blocks_per_seg) != 9) {
		f2fs_msg(sb, KERN_INFO,
			"Invalid log blocks per segment (%u)\n",
			le32_to_cpu(raw_super->log_blocks_per_seg));
		return 1;
	}

	/* Currently, support 512/1024/2048/4096 bytes sector size */
	if (le32_to_cpu(raw_super->log_sectorsize) >
				F2FS_MAX_LOG_SECTOR_SIZE ||
		le32_to_cpu(raw_super->log_sectorsize) <
				F2FS_MIN_LOG_SECTOR_SIZE) {
		f2fs_msg(sb, KERN_INFO, "Invalid log sectorsize (%u)",
			le32_to_cpu(raw_super->log_sectorsize));
		return 1;
	}
	if (le32_to_cpu(raw_super->log_sectors_per_block) +
		le32_to_cpu(raw_super->log_sectorsize) !=
			F2FS_MAX_LOG_SECTOR_SIZE) {
		f2fs_msg(sb, KERN_INFO,
			"Invalid log sectors per block(%u) log sectorsize(%u)",
			le32_to_cpu(raw_super->log_sectors_per_block),
			le32_to_cpu(raw_super->log_sectorsize));
		return 1;
	}

	/* check reserved ino info */
	if (le32_to_cpu(raw_super->node_ino) != 1 ||
		le32_to_cpu(raw_super->meta_ino) != 2 ||
		le32_to_cpu(raw_super->root_ino) != 3) {
		f2fs_msg(sb, KERN_INFO,
			"Invalid Fs Meta Ino: node(%u) meta(%u) root(%u)",
			le32_to_cpu(raw_super->node_ino),
			le32_to_cpu(raw_super->meta_ino),
			le32_to_cpu(raw_super->root_ino));
		return 1;
	}

	if (le32_to_cpu(raw_super->segment_count) > F2FS_MAX_SEGMENT) {
		f2fs_msg(sb, KERN_INFO,
			"Invalid segment count (%u)",
			le32_to_cpu(raw_super->segment_count));
		return 1;
	}

	/* check CP/SIT/NAT/SSA/MAIN_AREA area boundary */
	if (sanity_check_area_boundary(sbi, bh))
		return 1;

	return 0;
}

int sanity_check_ckpt(struct f2fs_sb_info *sbi)
{
	unsigned int total, fsmeta;
	struct f2fs_super_block *raw_super = F2FS_RAW_SUPER(sbi);
	struct f2fs_checkpoint *ckpt = F2FS_CKPT(sbi);
	unsigned int ovp_segments, reserved_segments;
	unsigned int main_segs, blocks_per_seg;
	int i;

	total = le32_to_cpu(raw_super->segment_count);
	fsmeta = le32_to_cpu(raw_super->segment_count_ckpt);
	fsmeta += le32_to_cpu(raw_super->segment_count_sit);
	fsmeta += le32_to_cpu(raw_super->segment_count_nat);
	fsmeta += le32_to_cpu(ckpt->rsvd_segment_count);
	fsmeta += le32_to_cpu(raw_super->segment_count_ssa);

	if (unlikely(fsmeta >= total))
		return 1;

	ovp_segments = le32_to_cpu(ckpt->overprov_segment_count);
	reserved_segments = le32_to_cpu(ckpt->rsvd_segment_count);

	if (unlikely(fsmeta < F2FS_MIN_SEGMENTS ||
			ovp_segments == 0 || reserved_segments == 0)) {
		f2fs_msg(sbi->sb, KERN_ERR,
			"Wrong layout: check mkfs.f2fs version");
		return 1;
	}

	main_segs = le32_to_cpu(raw_super->segment_count_main);
	blocks_per_seg = sbi->blocks_per_seg;

	for (i = 0; i < NR_CURSEG_NODE_TYPE; i++) {
		if (le32_to_cpu(ckpt->cur_node_segno[i]) >= main_segs ||
			le16_to_cpu(ckpt->cur_node_blkoff[i]) >= blocks_per_seg)
			return 1;
	}
	for (i = 0; i < NR_CURSEG_DATA_TYPE; i++) {
		if (le32_to_cpu(ckpt->cur_data_segno[i]) >= main_segs ||
			le16_to_cpu(ckpt->cur_data_blkoff[i]) >= blocks_per_seg)
			return 1;
	}

	if (unlikely(f2fs_cp_error(sbi))) {
		f2fs_msg(sbi->sb, KERN_ERR, "A bug case: need to run fsck");
		return 1;
	}
	return 0;
}

static void init_sb_info(struct f2fs_sb_info *sbi)
{
	struct f2fs_super_block *raw_super = sbi->raw_super;
	int i, j;

	sbi->log_sectors_per_block =
		le32_to_cpu(raw_super->log_sectors_per_block);
	sbi->log_blocksize = le32_to_cpu(raw_super->log_blocksize);
	sbi->blocksize = 1 << sbi->log_blocksize;
	sbi->log_blocks_per_seg = le32_to_cpu(raw_super->log_blocks_per_seg);
	sbi->blocks_per_seg = 1 << sbi->log_blocks_per_seg;
	sbi->segs_per_sec = le32_to_cpu(raw_super->segs_per_sec);
	sbi->secs_per_zone = le32_to_cpu(raw_super->secs_per_zone);
	sbi->total_sections = le32_to_cpu(raw_super->section_count);
	sbi->total_node_count =
		(le32_to_cpu(raw_super->segment_count_nat) / 2)
			* sbi->blocks_per_seg * NAT_ENTRY_PER_BLOCK;
	sbi->root_ino_num = le32_to_cpu(raw_super->root_ino);
	sbi->node_ino_num = le32_to_cpu(raw_super->node_ino);
	sbi->meta_ino_num = le32_to_cpu(raw_super->meta_ino);
	sbi->cur_victim_sec = NULL_SECNO;
	sbi->max_victim_search = DEF_MAX_VICTIM_SEARCH;

	sbi->dir_level = DEF_DIR_LEVEL;
	sbi->interval_time[CP_TIME] = DEF_CP_INTERVAL;
	sbi->interval_time[REQ_TIME] = DEF_IDLE_INTERVAL;
	clear_sbi_flag(sbi, SBI_NEED_FSCK);

	for (i = 0; i < NR_COUNT_TYPE; i++)
		atomic_set(&sbi->nr_pages[i], 0);
#ifdef CONFIG_QUOTA
	atomic_set(&sbi->hidden_quota_dirty_pages, 0);
	init_rwsem(&sbi->hidden_quota_sem);
	init_rwsem(&sbi->hidden_quota_lifecycle_sem);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	init_rwsem(&sbi->hidden_terminal_write_sem);
#endif
	init_rwsem(&sbi->project_namespace_sem);
#endif

	atomic_set(&sbi->wb_sync_req, 0);

	INIT_LIST_HEAD(&sbi->s_list);
	mutex_init(&sbi->umount_mutex);
	for (i = 0; i < NR_PAGE_TYPE - 1; i++)
		for (j = HOT; j < NR_TEMP_TYPE; j++)
			mutex_init(&sbi->wio_mutex[i][j]);
	spin_lock_init(&sbi->cp_lock);
}

static int init_percpu_info(struct f2fs_sb_info *sbi)
{
	int err;

	err = percpu_counter_init(&sbi->alloc_valid_block_count, 0);
	if (err)
		return err;

	return percpu_counter_init(&sbi->total_valid_inode_count, 0);
}

#ifdef CONFIG_BLK_DEV_ZONED
static int init_blkz_info(struct f2fs_sb_info *sbi, int devi)
{
	struct block_device *bdev = FDEV(devi).bdev;
	sector_t nr_sectors = bdev->bd_part->nr_sects;
	sector_t sector = 0;
	struct blk_zone *zones;
	unsigned int i, nr_zones;
	unsigned int n = 0;
	int err = -EIO;

	if (!f2fs_sb_mounted_blkzoned(sbi->sb))
		return 0;

	if (sbi->blocks_per_blkz && sbi->blocks_per_blkz !=
				SECTOR_TO_BLOCK(bdev_zone_sectors(bdev)))
		return -EINVAL;
	sbi->blocks_per_blkz = SECTOR_TO_BLOCK(bdev_zone_sectors(bdev));
	if (sbi->log_blocks_per_blkz && sbi->log_blocks_per_blkz !=
				__ilog2_u32(sbi->blocks_per_blkz))
		return -EINVAL;
	sbi->log_blocks_per_blkz = __ilog2_u32(sbi->blocks_per_blkz);
	FDEV(devi).nr_blkz = SECTOR_TO_BLOCK(nr_sectors) >>
					sbi->log_blocks_per_blkz;
	if (nr_sectors & (bdev_zone_sectors(bdev) - 1))
		FDEV(devi).nr_blkz++;

	FDEV(devi).blkz_type = kmalloc(FDEV(devi).nr_blkz, GFP_KERNEL);
	if (!FDEV(devi).blkz_type)
		return -ENOMEM;

#define F2FS_REPORT_NR_ZONES   4096

	zones = kcalloc(F2FS_REPORT_NR_ZONES, sizeof(struct blk_zone),
			GFP_KERNEL);
	if (!zones)
		return -ENOMEM;

	/* Get block zones type */
	while (zones && sector < nr_sectors) {

		nr_zones = F2FS_REPORT_NR_ZONES;
		err = blkdev_report_zones(bdev, sector,
					  zones, &nr_zones,
					  GFP_KERNEL);
		if (err)
			break;
		if (!nr_zones) {
			err = -EIO;
			break;
		}

		for (i = 0; i < nr_zones; i++) {
			FDEV(devi).blkz_type[n] = zones[i].type;
			sector += zones[i].len;
			n++;
		}
	}

	kfree(zones);

	return err;
}
#endif

/*
 * Read f2fs raw super block.
 * Because we have two copies of super block, so read both of them
 * to get the first valid one. If any one of them is broken, we pass
 * them recovery flag back to the caller.
 */
/* This target admits only formats backed by an actual enabled owner.  Do
 * not infer mount support from a dormant geometry or quota helper. */
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
/* The Android 12L checker can refresh only the recorded kernel version
 * in one superblock copy. It is not immutable on-disk geometry. Require
 * equality of every other byte, including init_version and feature/IDs. */
static bool f2fs_clean_super_immutable_equal(
		const struct f2fs_super_block *first,
		const struct f2fs_super_block *second)
{
	size_t start = offsetof(struct f2fs_super_block, version);
	size_t end = start + sizeof(first->version);

	return !memcmp(first, second, start) &&
		!memcmp((const u8 *)first + end, (const u8 *)second + end,
			sizeof(*first) - end);
}
#endif

static bool f2fs_raw_features_supported(const struct f2fs_super_block *raw)
{
	u32 supported = 0;
#ifdef CONFIG_F2FS_FS_ENCRYPTION
	supported |= F2FS_FEATURE_ENCRYPT;
#endif
#ifdef CONFIG_BLK_DEV_ZONED
	supported |= F2FS_FEATURE_BLKZONED;
#endif
#ifdef CONFIG_FS_VERITY
	if (fsverity_is_ready())
		supported |= F2FS_FEATURE_VERITY;
#endif
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (le32_to_cpu(raw->feature) & F2FS_FEATURE_QUOTA_INO) {
		u32 features = le32_to_cpu(raw->feature);
		int i;
		/* No-extra layouts predate modern inline tail handling. First
		 * qualify the exact Android 12L default zero-byte feature set,
		 * or an explicit extra-attribute 4-byte U/G layout. */
		if (!(features & F2FS_FEATURE_EXTRA_ATTR) &&
		    features != (F2FS_FEATURE_ENCRYPT | F2FS_FEATURE_QUOTA_INO |
				 F2FS_FEATURE_VERITY))
			return false;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_PROJECT_CLEAN
		/* Project selection is restricted to the exact Android producer,
		 * with actual encryption and initialized verity support. */
		if (features & F2FS_FEATURE_PRJQUOTA) {
			if (features != F2FS_ANDROID12L_PROJECT_FEATURES ||
			    !(supported & F2FS_FEATURE_ENCRYPT) ||
			    !(supported & F2FS_FEATURE_VERITY))
				return false;
			supported |= F2FS_FEATURE_PRJQUOTA;
		}
#endif
		for (i = 0; i < MAX_DEVICES; i++)
			if (raw->devs[i].path[0] ||
			    le32_to_cpu(raw->devs[i].total_segments))
				return false;
		supported &= ~F2FS_FEATURE_BLKZONED;
		supported |= F2FS_FEATURE_QUOTA_INO | F2FS_FEATURE_EXTRA_ATTR;
	}
#endif
	return !(le32_to_cpu(raw->feature) & ~supported);
}

static int read_raw_super_block(struct f2fs_sb_info *sbi,
			struct f2fs_super_block **raw_super,
			int *valid_super_block, int *recovery, bool *hidden_attempt)
{
	struct super_block *sb = sbi->sb;
	int block;
	struct buffer_head *bhs[2] = { NULL, NULL };
	struct buffer_head *bh;
	struct f2fs_super_block *super;
	u32 feature_word = 0;
	bool have_feature_word = false;
	int err = 0;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	int readable_magic = 0;
#endif

	*hidden_attempt = false;

	super = kzalloc(sizeof(struct f2fs_super_block), GFP_KERNEL);
	if (!super)
		return -ENOMEM;

	/* Retain both readable copies before any sanity check, since the
	 * existing sanity checker can repair segment alignment on disk. */
	for (block = 0; block < 2; block++) {
		struct f2fs_super_block *raw;
		u32 features;

		bh = sb_bread(sb, block);
		if (!bh) {
			f2fs_msg(sb, KERN_ERR, "Unable to read %dth superblock",
				block + 1);
			continue;
		}
		bhs[block] = bh;
		raw = (void *)(bh->b_data + F2FS_SUPER_OFFSET);
		if (le32_to_cpu(raw->magic) != F2FS_SUPER_MAGIC)
			continue;
		features = le32_to_cpu(raw->feature);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
		readable_magic++;
		if (features & F2FS_FEATURE_QUOTA_INO)
			*hidden_attempt = true;
#endif
		if (!f2fs_raw_features_supported(raw)) {
			f2fs_msg(sb, KERN_ERR,
				"Unsupported filesystem features (0x%x)", features);
			err = -EOPNOTSUPP;
			goto out_reject;
		}
		/* The immutable inode/layout owner must be identical in both
		 * readable copies.  Do not choose or repair on disagreement. */
		if (have_feature_word && feature_word != features) {
			f2fs_msg(sb, KERN_ERR,
				"Inconsistent filesystem feature words");
			err = -EINVAL;
			goto out_reject;
		}
		feature_word = features;
		have_feature_word = true;
	}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (*hidden_attempt) {
#ifdef CONFIG_BLK_DEV_ZONED
		if (bdev_zoned_model(sb->s_bdev) != BLK_ZONED_NONE) {
			err = -EOPNOTSUPP;
			goto out_reject;
		}
#endif
		/* Require both readable, identical immutable copies; no repair. */
		if (readable_magic != 2 || !bhs[0] || !bhs[1] ||
		    !f2fs_clean_super_immutable_equal(
			(const struct f2fs_super_block *)
				(bhs[0]->b_data + F2FS_SUPER_OFFSET),
			(const struct f2fs_super_block *)
				(bhs[1]->b_data + F2FS_SUPER_OFFSET))) {
			err = -EINVAL;
			goto out_reject;
		}
		set_sbi_flag(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_PROJECT_CLEAN
		if (feature_word == F2FS_ANDROID12L_PROJECT_FEATURES)
			set_sbi_flag(sbi, SBI_EXTRA_ATTR_PROJECT_8B_SELECTED);
		else
#endif
		if (feature_word & F2FS_FEATURE_EXTRA_ATTR)
			set_sbi_flag(sbi, SBI_EXTRA_ATTR_4B_SELECTED);
	}
#endif
	for (block = 0; block < 2; block++) {
		bh = bhs[block];
		if (!bh) {
			err = -EIO;
			continue;
		}

		/* sanity checking of raw super */
		if (sanity_check_raw_super(sbi, bh)) {
			f2fs_msg(sb, KERN_ERR,
				"Can't find valid F2FS filesystem in %dth superblock",
				block + 1);
			err = -EINVAL;
			brelse(bh);
			continue;
		}

		if (!*raw_super) {
			memcpy(super, bh->b_data + F2FS_SUPER_OFFSET,
						sizeof(*super));
			*valid_super_block = block;
			*raw_super = super;
		}
		brelse(bh);
	}

	/* Fail to read any one of the superblocks*/
	if (err < 0)
		*recovery = 1;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (*hidden_attempt && *recovery) {
		kfree(super);
		*raw_super = NULL;
		return -EINVAL;
	}
#endif

	/* No valid superblock */
	if (!*raw_super)
		kfree(super);
	else
		err = 0;
	return err;

out_reject:
	for (block = 0; block < 2; block++)
		if (bhs[block])
			brelse(bhs[block]);
	kfree(super);
	*raw_super = NULL;
	return err;
}

int f2fs_commit_super(struct f2fs_sb_info *sbi, bool recover)
{
	struct buffer_head *bh;
	int err;

	if ((recover && f2fs_readonly(sbi->sb)) ||
				bdev_read_only(sbi->sb->s_bdev)) {
		set_sbi_flag(sbi, SBI_NEED_SB_WRITE);
		return -EROFS;
	}

	/* write back-up superblock first */
	bh = sb_getblk(sbi->sb, sbi->valid_super_block ? 0: 1);
	if (!bh)
		return -EIO;
	err = __f2fs_commit_super(bh, F2FS_RAW_SUPER(sbi));
	brelse(bh);

	/* if we are in recovery path, skip writing valid superblock */
	if (recover || err)
		return err;

	/* write current valid superblock */
	bh = sb_getblk(sbi->sb, sbi->valid_super_block);
	if (!bh)
		return -EIO;
	err = __f2fs_commit_super(bh, F2FS_RAW_SUPER(sbi));
	brelse(bh);
	return err;
}

static int f2fs_scan_devices(struct f2fs_sb_info *sbi)
{
	struct f2fs_super_block *raw_super = F2FS_RAW_SUPER(sbi);
	unsigned int max_devices = MAX_DEVICES;
	int i;

	/* Initialize single device information */
	if (!RDEV(0).path[0]) {
#ifdef CONFIG_BLK_DEV_ZONED
		if (!bdev_is_zoned(sbi->sb->s_bdev))
			return 0;
		max_devices = 1;
#else
		return 0;
#endif
	}

	/*
	 * Initialize multiple devices information, or single
	 * zoned block device information.
	 */
	sbi->devs = kcalloc(max_devices, sizeof(struct f2fs_dev_info),
				GFP_KERNEL);
	if (!sbi->devs)
		return -ENOMEM;

	for (i = 0; i < max_devices; i++) {

		if (i > 0 && !RDEV(i).path[0])
			break;

		if (max_devices == 1) {
			/* Single zoned block device mount */
			FDEV(0).bdev =
				blkdev_get_by_dev(sbi->sb->s_bdev->bd_dev,
					sbi->sb->s_mode, sbi->sb->s_type);
		} else {
			/* Multi-device mount */
			memcpy(FDEV(i).path, RDEV(i).path, MAX_PATH_LEN);
			FDEV(i).total_segments =
				le32_to_cpu(RDEV(i).total_segments);
			if (i == 0) {
				FDEV(i).start_blk = 0;
				FDEV(i).end_blk = FDEV(i).start_blk +
				    (FDEV(i).total_segments <<
				    sbi->log_blocks_per_seg) - 1 +
				    le32_to_cpu(raw_super->segment0_blkaddr);
			} else {
				FDEV(i).start_blk = FDEV(i - 1).end_blk + 1;
				FDEV(i).end_blk = FDEV(i).start_blk +
					(FDEV(i).total_segments <<
					sbi->log_blocks_per_seg) - 1;
			}
			FDEV(i).bdev = blkdev_get_by_path(FDEV(i).path,
					sbi->sb->s_mode, sbi->sb->s_type);
		}
		if (IS_ERR(FDEV(i).bdev))
			return PTR_ERR(FDEV(i).bdev);

		/* to release errored devices */
		sbi->s_ndevs = i + 1;

#ifdef CONFIG_BLK_DEV_ZONED
		if (bdev_zoned_model(FDEV(i).bdev) == BLK_ZONED_HM &&
				!f2fs_sb_mounted_blkzoned(sbi->sb)) {
			f2fs_msg(sbi->sb, KERN_ERR,
				"Zoned block device feature not enabled\n");
			return -EINVAL;
		}
		if (bdev_zoned_model(FDEV(i).bdev) != BLK_ZONED_NONE) {
			if (init_blkz_info(sbi, i)) {
				f2fs_msg(sbi->sb, KERN_ERR,
					"Failed to initialize F2FS blkzone information");
				return -EINVAL;
			}
			if (max_devices == 1)
				break;
			f2fs_msg(sbi->sb, KERN_INFO,
				"Mount Device [%2d]: %20s, %8u, %8x - %8x (zone: %s)",
				i, FDEV(i).path,
				FDEV(i).total_segments,
				FDEV(i).start_blk, FDEV(i).end_blk,
				bdev_zoned_model(FDEV(i).bdev) == BLK_ZONED_HA ?
				"Host-aware" : "Host-managed");
			continue;
		}
#endif
		f2fs_msg(sbi->sb, KERN_INFO,
			"Mount Device [%2d]: %20s, %8u, %8x - %8x",
				i, FDEV(i).path,
				FDEV(i).total_segments,
				FDEV(i).start_blk, FDEV(i).end_blk);
	}
	f2fs_msg(sbi->sb, KERN_INFO,
			"IO Block Size: %8d KB", F2FS_IO_SIZE_KB(sbi));
	return 0;
}

static int f2fs_fill_super(struct super_block *sb, void *data, int silent)
{
	struct f2fs_sb_info *sbi;
	struct f2fs_super_block *raw_super;
	struct inode *root;
	int err;
	bool retry = true, need_fsck = false;
	bool hidden_attempt = false;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	unsigned long requested_opts = 0;
#endif
	char *options = NULL;
	int recovery, i, valid_super_block;
	struct curseg_info *seg_i;

try_onemore:
	err = -EINVAL;
	raw_super = NULL;
	valid_super_block = -1;
	recovery = 0;

	/* allocate memory for f2fs-specific super block info */
	sbi = kzalloc(sizeof(struct f2fs_sb_info), GFP_KERNEL);
	if (!sbi)
		return -ENOMEM;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	f2fs_init_bio_lifetime(sbi);
#endif

	sbi->sb = sb;

	/* Load the checksum driver */
	sbi->s_chksum_driver = crypto_alloc_shash("crc32", 0, 0);
	if (IS_ERR(sbi->s_chksum_driver)) {
		f2fs_msg(sb, KERN_ERR, "Cannot load crc32 driver.");
		err = PTR_ERR(sbi->s_chksum_driver);
		sbi->s_chksum_driver = NULL;
		goto free_sbi;
	}

	/* set a block size */
	if (unlikely(!sb_set_blocksize(sb, F2FS_BLKSIZE))) {
		f2fs_msg(sb, KERN_ERR, "unable to set blocksize");
		goto free_sbi;
	}

	err = read_raw_super_block(sbi, &raw_super, &valid_super_block,
								&recovery, &hidden_attempt);
	if (err) {
		if (hidden_attempt)
			retry = false;
		goto free_sbi;
	}
	if (hidden_attempt)
		retry = false;

	sb->s_fs_info = sbi;
	sbi->raw_super = raw_super;

#if defined(CONFIG_F2FS_FS_ENCRYPTION) || defined(CONFIG_FS_VERITY)
	err = f2fs_init_post_read_wq(sbi);
	if (err)
		goto free_sb_buf;
#endif
	/*
	 * The BLKZONED feature indicates that the drive was formatted with
	 * zone alignment optimization. This is optional for host-aware
	 * devices, but mandatory for host-managed zoned block devices.
	 */
#ifndef CONFIG_BLK_DEV_ZONED
	if (f2fs_sb_mounted_blkzoned(sb)) {
		f2fs_msg(sb, KERN_ERR,
			 "Zoned block device support is not enabled\n");
		err = -EOPNOTSUPP;
		goto free_sb_buf;
	}
#endif
	default_options(sbi);
	/* parse mount options */
	options = kstrdup((const char *)data, GFP_KERNEL);
	if (data && !options) {
		err = -ENOMEM;
		goto free_sb_buf;
	}

	err = parse_options(sb, options);
	if (err)
		goto free_options;
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (hidden_attempt) {
		if (test_opt(sbi, NOBARRIER)) {
			err = -EINVAL;
			goto free_options;
		}
		requested_opts = sbi->mount_opt.opt;
		clear_opt(sbi, DISCARD);
		clear_opt(sbi, FLUSH_MERGE);
	}
#endif
	sbi->max_file_blocks = max_file_blocks();
	sb->s_maxbytes = sbi->max_file_blocks <<
				le32_to_cpu(raw_super->log_blocksize);
	sb->s_max_links = F2FS_LINK_MAX;
	get_random_bytes(&sbi->s_next_generation, sizeof(u32));

#ifdef CONFIG_QUOTA
	sb->dq_op = &f2fs_quota_operations;
	sb->s_qcop = &f2fs_quotactl_ops;
#endif

	sb->s_op = &f2fs_sops;
	sb->s_cop = &f2fs_cryptops;
#ifdef CONFIG_FS_VERITY
	/* Feature and initialized owner were checked before mount setup. */
	sb->s_vop = F2FS_HAS_FEATURE(sb, F2FS_FEATURE_VERITY) ?
		&f2fs_verityops : NULL;
#endif
	sb->s_xattr = f2fs_xattr_handlers;
	sb->s_export_op = &f2fs_export_ops;
	sb->s_magic = F2FS_SUPER_MAGIC;
	sb->s_time_gran = 1;
	sb->s_flags = (sb->s_flags & ~MS_POSIXACL) |
		(test_opt(sbi, POSIX_ACL) ? MS_POSIXACL : 0);
	memcpy(sb->s_uuid, raw_super->uuid, sizeof(raw_super->uuid));

	/* init f2fs-specific super block info */
	sbi->valid_super_block = valid_super_block;
	mutex_init(&sbi->gc_mutex);
	mutex_init(&sbi->cp_mutex);
	init_rwsem(&sbi->node_write);
	init_rwsem(&sbi->node_change);

	/* disallow all the data/node/meta page writes */
	set_sbi_flag(sbi, SBI_POR_DOING);
	spin_lock_init(&sbi->stat_lock);

	for (i = 0; i < NR_PAGE_TYPE; i++) {
		int n = (i == META) ? 1: NR_TEMP_TYPE;
		int j;

		sbi->write_io[i] = kmalloc(n * sizeof(struct f2fs_bio_info),
								GFP_KERNEL);
		if (!sbi->write_io[i]) {
			err = -ENOMEM;
			goto free_options;
		}

		for (j = HOT; j < n; j++) {
			init_rwsem(&sbi->write_io[i][j].io_rwsem);
			sbi->write_io[i][j].sbi = sbi;
			sbi->write_io[i][j].bio = NULL;
			spin_lock_init(&sbi->write_io[i][j].io_lock);
			INIT_LIST_HEAD(&sbi->write_io[i][j].io_list);
		}
	}

	init_rwsem(&sbi->cp_rwsem);
	init_waitqueue_head(&sbi->cp_wait);
	init_sb_info(sbi);

	err = init_percpu_info(sbi);
	if (err)
		goto free_options;

	if (F2FS_IO_SIZE(sbi) > 1) {
		sbi->write_io_dummy =
			mempool_create_page_pool(2 * (F2FS_IO_SIZE(sbi) - 1), 0);
		if (!sbi->write_io_dummy) {
			err = -ENOMEM;
			goto free_options;
		}
	}

	/* get an inode for meta space */
	sbi->meta_inode = f2fs_iget(sb, F2FS_META_INO(sbi));
	if (IS_ERR(sbi->meta_inode)) {
		f2fs_msg(sb, KERN_ERR, "Failed to read F2FS meta data inode");
		err = PTR_ERR(sbi->meta_inode);
		goto free_io_dummy;
	}

	err = get_valid_checkpoint(sbi);
	if (err) {
		f2fs_msg(sb, KERN_ERR, "Failed to get valid F2FS checkpoint");
		goto free_meta_inode;
	}

	/* Initialize device list */
	err = f2fs_scan_devices(sbi);
	if (err) {
		f2fs_msg(sb, KERN_ERR, "Failed to find devices");
		goto free_devices;
	}

	sbi->total_valid_node_count =
				le32_to_cpu(sbi->ckpt->valid_node_count);
	percpu_counter_set(&sbi->total_valid_inode_count,
				le32_to_cpu(sbi->ckpt->valid_inode_count));
	sbi->user_block_count = le64_to_cpu(sbi->ckpt->user_block_count);
	sbi->total_valid_block_count =
				le64_to_cpu(sbi->ckpt->valid_block_count);
	sbi->last_valid_block_count = sbi->total_valid_block_count;
	sbi->reserved_blocks = 0;

	for (i = 0; i < NR_INODE_TYPE; i++) {
		INIT_LIST_HEAD(&sbi->inode_list[i]);
		spin_lock_init(&sbi->inode_lock[i]);
	}

	init_extent_cache_info(sbi);

	init_ino_entry_info(sbi);

	/* setup f2fs internal modules */
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (hidden_attempt)
		err = f2fs_build_segment_manager_deferred_discard(sbi);
	else
#endif
		err = build_segment_manager(sbi);
	if (err) {
		f2fs_msg(sb, KERN_ERR,
			"Failed to initialize F2FS segment manager");
		goto free_sm;
	}
	err = build_node_manager(sbi);
	if (err) {
		f2fs_msg(sb, KERN_ERR,
			"Failed to initialize F2FS node manager");
		goto free_nm;
	}

	/* For write statistics */
	if (sb->s_bdev->bd_part)
		sbi->sectors_written_start =
			(u64)part_stat_read(sb->s_bdev->bd_part, sectors[1]);

	/* Read accumulated write IO statistics if exists */
	seg_i = CURSEG_I(sbi, CURSEG_HOT_NODE);
	if (__exist_node_summaries(sbi))
		sbi->kbytes_written =
			le64_to_cpu(seg_i->journal->info.kbytes_written);

	build_gc_manager(sbi);

	/* get an inode for node space */
	sbi->node_inode = f2fs_iget(sb, F2FS_NODE_INO(sbi));
	if (IS_ERR(sbi->node_inode)) {
		f2fs_msg(sb, KERN_ERR, "Failed to read node inode");
		err = PTR_ERR(sbi->node_inode);
		goto free_nm;
	}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (hidden_attempt) {
		struct f2fs_clean_mount_state state = { };
		int health;

		/* Nothing can reach this mount through the shrinker until all
		 * fallible unpublished preparation has completed. */
		err = f2fs_build_stats(sbi);
		if (err)
			goto free_hidden_node_inode;

		lockdep_assert_held(&sb->s_umount);
		down_write(&sbi->hidden_quota_lifecycle_sem);
		err = f2fs_prepare_clean_hidden_mount_locked(sbi, &state,
							requested_opts);
		if (err) {
			/* Cancellation consumes all unpublished ownership.
			 * Preserve the original mount failure; health is diagnostic. */
			health = f2fs_cancel_clean_hidden_mount_locked(sbi, &state);
			up_write(&sbi->hidden_quota_lifecycle_sem);
			if (health)
				f2fs_msg(sb, KERN_ERR,
					"Cancelled clean hidden mount, health: %d",
					health);
			goto free_hidden_stats;
		}
		/* No failure, replay, checkpoint or superblock repair after checked prepare. */
		f2fs_join_shrinker(sbi);
		f2fs_publish_clean_hidden_mount_locked(sbi, &state,
							requested_opts);
		up_write(&sbi->hidden_quota_lifecycle_sem);
		kfree(options);
		goto mounted;
	}
#endif
	f2fs_join_shrinker(sbi);

	err = f2fs_build_stats(sbi);
	if (err)
		goto free_nm;

	/* if there are nt orphan nodes free them */
	err = recover_orphan_inodes(sbi);
	if (err)
		goto free_node_inode;

	/* read root inode and dentry */
	root = f2fs_iget(sb, F2FS_ROOT_INO(sbi));
	if (IS_ERR(root)) {
		f2fs_msg(sb, KERN_ERR, "Failed to read root inode");
		err = PTR_ERR(root);
		goto free_node_inode;
	}
	if (!S_ISDIR(root->i_mode) || !root->i_blocks || !root->i_size) {
		iput(root);
		err = -EINVAL;
		goto free_node_inode;
	}

	sb->s_root = d_make_root(root); /* allocate root dentry */
	if (!sb->s_root) {
		err = -ENOMEM;
		goto free_root_inode;
	}

	err = f2fs_init_sysfs(sbi);
	if (err)
		goto free_root_inode;

	/* recover fsynced data */
	if (!test_opt(sbi, DISABLE_ROLL_FORWARD)) {
		/*
		 * mount should be failed, when device has readonly mode, and
		 * previous checkpoint was not done by clean system shutdown.
		 */
		if (bdev_read_only(sb->s_bdev) &&
				!is_set_ckpt_flags(sbi, CP_UMOUNT_FLAG)) {
			err = -EROFS;
			goto free_sysfs;
		}

		if (need_fsck)
			set_sbi_flag(sbi, SBI_NEED_FSCK);

		if (!retry)
			goto skip_recovery;

		err = recover_fsync_data(sbi, false);
		if (err < 0) {
			need_fsck = true;
			f2fs_msg(sb, KERN_ERR,
				"Cannot recover all fsync data errno=%d", err);
			goto free_sysfs;
		}
	} else {
		err = recover_fsync_data(sbi, true);

		if (!f2fs_readonly(sb) && err > 0) {
			err = -EINVAL;
			f2fs_msg(sb, KERN_ERR,
				"Need to recover fsync data");
			goto free_sysfs;
		}
	}
skip_recovery:
	/* recover_fsync_data() cleared this already */
	clear_sbi_flag(sbi, SBI_POR_DOING);

	/*
	 * If filesystem is not mounted as read-only then
	 * do start the gc_thread.
	 */
	if (test_opt(sbi, BG_GC) && !f2fs_readonly(sb)) {
		/* After POR, we can run background GC thread.*/
		err = start_gc_thread(sbi);
		if (err)
			goto free_sysfs;
	}
	kfree(options);

	/* recover broken superblock */
	if (recovery) {
		err = f2fs_commit_super(sbi, true);
		f2fs_msg(sb, KERN_INFO,
			"Try to recover %dth superblock, ret: %d",
			sbi->valid_super_block ? 1 : 2, err);
	}

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
mounted:
#endif
	f2fs_msg(sbi->sb, KERN_NOTICE, "Mounted with checkpoint version = %llx",
				cur_cp_version(F2FS_CKPT(sbi)));
	f2fs_update_time(sbi, CP_TIME);
	f2fs_update_time(sbi, REQ_TIME);
	return 0;

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
free_hidden_stats:
	f2fs_destroy_stats(sbi);
free_hidden_node_inode:
	/* Never joined the global shrinker. Ordinary unpublished ownership
	 * has been consumed by cancellation (or preparation never started).
	 * Drain actual reads before dropping cache and special inode refs. */
	f2fs_wait_bio_lifetime(sbi);
	mutex_lock(&sbi->umount_mutex);
	release_ino_entry(sbi, true);
	f2fs_shrink_extent_tree(sbi, atomic_read(&sbi->total_zombie_tree) +
					atomic_read(&sbi->total_ext_node));
	truncate_inode_pages(NODE_MAPPING(sbi), 0);
	truncate_inode_pages(META_MAPPING(sbi), 0);
	iput(sbi->node_inode);
	sbi->node_inode = NULL;
	make_bad_inode(sbi->meta_inode);
	iput(sbi->meta_inode);
	sbi->meta_inode = NULL;
	mutex_unlock(&sbi->umount_mutex);
	goto free_nm;
#endif
free_sysfs:
	f2fs_sync_inode_meta(sbi);
	f2fs_exit_sysfs(sbi);
free_root_inode:
	dput(sb->s_root);
	sb->s_root = NULL;
free_node_inode:
	truncate_inode_pages(NODE_MAPPING(sbi), 0);
	mutex_lock(&sbi->umount_mutex);
	release_ino_entry(sbi, true);
	f2fs_leave_shrinker(sbi);
	/*
	 * Some dirty meta pages can be produced by recover_orphan_inodes()
	 * failed by EIO. Then, iput(node_inode) can trigger balance_fs_bg()
	 * followed by write_checkpoint() through f2fs_write_node_pages(), which
	 * falls into an infinite loop in sync_meta_pages().
	 */
	truncate_inode_pages(META_MAPPING(sbi), 0);
	iput(sbi->node_inode);
	mutex_unlock(&sbi->umount_mutex);
	f2fs_destroy_stats(sbi);
free_nm:
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	f2fs_wait_bio_lifetime(sbi);
#endif
#if defined(CONFIG_F2FS_FS_ENCRYPTION) || defined(CONFIG_FS_VERITY)
	/* Recovery inodes have been released before disposing managers. */
	f2fs_destroy_post_read_wq(sbi);
#endif
	destroy_node_manager(sbi);
free_sm:
	destroy_segment_manager(sbi);
free_devices:
	destroy_device_list(sbi);
	kfree(sbi->ckpt);
free_meta_inode:
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (!sbi->meta_inode)
		goto free_io_dummy;
	f2fs_wait_bio_lifetime(sbi);
#endif
	make_bad_inode(sbi->meta_inode);
	iput(sbi->meta_inode);
free_io_dummy:
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	f2fs_wait_bio_lifetime(sbi);
#endif
	if (sbi->write_io_dummy)
		mempool_destroy(sbi->write_io_dummy);
free_options:
	for (i = 0; i < NR_PAGE_TYPE; i++)
		kfree(sbi->write_io[i]);
	destroy_percpu_info(sbi);
	kfree(options);
free_sb_buf:
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	f2fs_wait_bio_lifetime(sbi);
#endif
#if defined(CONFIG_F2FS_FS_ENCRYPTION) || defined(CONFIG_FS_VERITY)
	f2fs_destroy_post_read_wq(sbi);
#endif
	kfree(raw_super);
free_sbi:
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	f2fs_wait_bio_lifetime(sbi);
#endif
#if defined(CONFIG_F2FS_FS_ENCRYPTION) || defined(CONFIG_FS_VERITY)
	f2fs_destroy_post_read_wq(sbi);
#endif
	if (sbi->s_chksum_driver)
		crypto_free_shash(sbi->s_chksum_driver);
#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
	if (hidden_attempt)
		sb->s_fs_info = NULL;
#endif
	kfree(sbi);

	/* give only one another chance */
	if (retry) {
		retry = false;
		shrink_dcache_sb(sb);
		goto try_onemore;
	}
	return err;
}

static struct dentry *f2fs_mount(struct file_system_type *fs_type, int flags,
			const char *dev_name, void *data)
{
	return mount_bdev(fs_type, flags, dev_name, data, f2fs_fill_super);
}

static void kill_f2fs_super(struct super_block *sb)
{
	if (sb->s_root) {
		struct f2fs_sb_info *sbi = F2FS_SB(sb);

#ifdef CONFIG_F2FS_HIDDEN_QUOTA_CLEAN
		if (is_sbi_flag_set(sbi, SBI_HIDDEN_QUOTA_CLEAN_SELECTED))
			f2fs_prepare_hidden_final_kill_locked(sbi);
		else
#endif
		{
			set_sbi_flag(sbi, SBI_IS_CLOSE);
			stop_gc_thread(sbi);
			stop_discard_thread(sbi);
		}
	}
	/* Real generic shutdown removes root, syncs and evicts ordinary
	 * inodes before the filesystem put_super owner consumes its pins. */
	kill_block_super(sb);
}

static struct file_system_type f2fs_fs_type = {
	.owner		= THIS_MODULE,
	.name		= "f2fs",
	.mount		= f2fs_mount,
	.kill_sb	= kill_f2fs_super,
	.fs_flags	= FS_REQUIRES_DEV,
};
MODULE_ALIAS_FS("f2fs");

static int __init init_inodecache(void)
{
	f2fs_inode_cachep = f2fs_kmem_cache_create("f2fs_inode_cache",
			sizeof(struct f2fs_inode_info));
	if (!f2fs_inode_cachep)
		return -ENOMEM;
	return 0;
}

static void destroy_inodecache(void)
{
	/*
	 * Make sure all delayed rcu free inodes are flushed before we
	 * destroy cache.
	 */
	rcu_barrier();
	kmem_cache_destroy(f2fs_inode_cachep);
}

static int __init init_f2fs_fs(void)
{
	int err;

	f2fs_build_trace_ios();

	err = init_inodecache();
	if (err)
		goto fail;
	err = create_node_manager_caches();
	if (err)
		goto free_inodecache;
	err = create_segment_manager_caches();
	if (err)
		goto free_node_manager_caches;
	err = create_checkpoint_caches();
	if (err)
		goto free_segment_manager_caches;
	err = create_fsync_entry_cache();
	if (err)
		goto free_checkpoint_caches;
	err = create_extent_cache();
	if (err)
		goto free_fsync_entry_cache;
	err = f2fs_register_sysfs();
	if (err)
		goto free_extent_cache;

#if defined(CONFIG_F2FS_FS_ENCRYPTION) || defined(CONFIG_FS_VERITY)
	err = f2fs_init_post_read_processing();
	if (err)
		goto free_sysfs;
#endif
	register_shrinker(&f2fs_shrinker_info);

	err = f2fs_create_root_stats();
	if (err)
		goto free_shrinker;
	/* Publish the filesystem only after its complete init can succeed. */
	err = register_filesystem(&f2fs_fs_type);
	if (err)
		goto free_root_stats;
	return 0;

free_root_stats:
	f2fs_destroy_root_stats();
free_shrinker:
	unregister_shrinker(&f2fs_shrinker_info);
#if defined(CONFIG_F2FS_FS_ENCRYPTION) || defined(CONFIG_FS_VERITY)
	f2fs_destroy_post_read_processing();
free_sysfs:
#endif
	f2fs_unregister_sysfs();
free_extent_cache:
	destroy_extent_cache();
free_fsync_entry_cache:
	destroy_fsync_entry_cache();
free_checkpoint_caches:
	destroy_checkpoint_caches();
free_segment_manager_caches:
	destroy_segment_manager_caches();
free_node_manager_caches:
	destroy_node_manager_caches();
free_inodecache:
	destroy_inodecache();
fail:
	return err;
}

static void __exit exit_f2fs_fs(void)
{
	unregister_filesystem(&f2fs_fs_type);
	f2fs_destroy_root_stats();
#if defined(CONFIG_F2FS_FS_ENCRYPTION) || defined(CONFIG_FS_VERITY)
	f2fs_destroy_post_read_processing();
#endif
	unregister_shrinker(&f2fs_shrinker_info);
	f2fs_unregister_sysfs();
	destroy_extent_cache();
	destroy_fsync_entry_cache();
	destroy_checkpoint_caches();
	destroy_segment_manager_caches();
	destroy_node_manager_caches();
	destroy_inodecache();
	f2fs_destroy_trace_ios();
}

module_init(init_f2fs_fs)
module_exit(exit_f2fs_fs)

MODULE_AUTHOR("Samsung Electronics's Praesto Team");
MODULE_DESCRIPTION("Flash Friendly File System");
MODULE_LICENSE("GPL");

