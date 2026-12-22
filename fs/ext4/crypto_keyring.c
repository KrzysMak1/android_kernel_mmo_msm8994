/*
 * linux/fs/ext4/crypto_keyring.c
 *
 * Filesystem-level keyring for ext4 encryption: the FS_IOC_ADD_ENCRYPTION_KEY,
 * FS_IOC_REMOVE_ENCRYPTION_KEY and FS_IOC_GET_ENCRYPTION_KEY_STATUS ioctls.
 *
 * Backport of fs/crypto/keyring.c from Linux 5.4 (Eric Biggers, Google) to
 * the ext4 encryption of this tree.  As in later upstream versions the master
 * keys are kept in a plain per-filesystem list, not in the keyrings subsystem.
 *
 * Lock order: s_fskey_add_mutex -> key->sem.  s_fskeys_lock, inodes_lock and
 * i_lock are spinlocks, taken one at a time, except inodes_lock -> i_lock.
 * Inode eviction only takes the spinlocks.
 */

#include <linux/fscrypt.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/writeback.h>

#include "ext4.h"

static void ext4_fskey_wipe(struct ext4_fskey *key)
{
	memzero_explicit(key->raw, sizeof(key->raw));
	key->size = 0;
}

static void ext4_fskey_free(struct ext4_fskey *key)
{
	ext4_fskey_wipe(key);
	kzfree(key);
}

/* Returns the key with a new reference, or NULL. */
static struct ext4_fskey *ext4_fskey_find(struct ext4_sb_info *sbi, u32 type,
					  const u8 *id)
{
	struct ext4_fskey *key;

	spin_lock(&sbi->s_fskeys_lock);
	list_for_each_entry(key, &sbi->s_fskeys, list) {
		if (key->type == type &&
		    !memcmp(key->id, id, sizeof(key->id))) {
			atomic_inc(&key->refcount);
			goto out;
		}
	}
	key = NULL;
out:
	spin_unlock(&sbi->s_fskeys_lock);
	return key;
}

static void ext4_fskey_put(struct ext4_fskey *key)
{
	struct ext4_sb_info *sbi = key->sbi;

	if (!atomic_dec_and_lock(&key->refcount, &sbi->s_fskeys_lock))
		return;
	list_del(&key->list);
	spin_unlock(&sbi->s_fskeys_lock);
	ext4_fskey_free(key);
}

struct ext4_fskey *ext4_fskey_get_read(struct super_block *sb, u32 type,
				       const u8 *id)
{
	struct ext4_fskey *key = ext4_fskey_find(EXT4_SB(sb), type, id);

	if (key)
		down_read(&key->sem);
	return key;
}

void ext4_fskey_put_read(struct ext4_fskey *key)
{
	up_read(&key->sem);
	ext4_fskey_put(key);
}

/* Make ci, not yet installed in the inode, a user of the key. */
void ext4_fskey_attach(struct ext4_fskey *key, struct ext4_crypt_info *ci,
		       struct inode *inode)
{
	atomic_inc(&key->refcount);
	ci->ci_fskey = key;
	ci->ci_inode = inode;
	INIT_LIST_HEAD(&ci->ci_fskey_node);
}

/*
 * List an installed ci, so that a removal of the key evicts its inode.  Only
 * the ci which won the race to be installed may be listed: the others are
 * freed while the inode stays in use, under the feet of the eviction walk.
 * Caller holds key->sem for reading since before ext4_fskey_attach(), so no
 * removal can have walked the list in between.
 */
void ext4_fskey_link(struct ext4_crypt_info *ci)
{
	struct ext4_fskey *key = ci->ci_fskey;

	spin_lock(&key->inodes_lock);
	list_add(&ci->ci_fskey_node, &key->inodes);
	spin_unlock(&key->inodes_lock);
}

void ext4_fskey_detach(struct ext4_crypt_info *ci)
{
	struct ext4_fskey *key = ci->ci_fskey;

	if (!key)
		return;
	spin_lock(&key->inodes_lock);
	list_del_init(&ci->ci_fskey_node);
	spin_unlock(&key->inodes_lock);
	ci->ci_fskey = NULL;
	ext4_fskey_put(key);
}

/*
 * Called with i_lock held on the last iput.  An inode whose key was removed
 * must not stay cached.  It must not be dropped while dirty either: eviction
 * would throw the data away (it was written after the removal's sync).
 */
int ext4_fskey_drop_inode(struct inode *inode)
{
	const struct ext4_crypt_info *ci = EXT4_I(inode)->i_crypt_info;

	if (!ci || !ci->ci_fskey)
		return 0;
	if (inode->i_state & I_DIRTY)
		return 0;
	return !ACCESS_ONCE(ci->ci_fskey->size);
}

void ext4_fskey_init_sb(struct ext4_sb_info *sbi)
{
	INIT_LIST_HEAD(&sbi->s_fskeys);
	spin_lock_init(&sbi->s_fskeys_lock);
	mutex_init(&sbi->s_fskey_add_mutex);
}

/* Unmount: no inode and no ioctl is left. */
void ext4_fskey_destroy_sb(struct ext4_sb_info *sbi)
{
	struct ext4_fskey *key, *tmp;

	list_for_each_entry_safe(key, tmp, &sbi->s_fskeys, list) {
		list_del(&key->list);
		ext4_fskey_wipe(key);
		/* leak rather than free something still referenced */
		if (!WARN_ON(!list_empty(&key->inodes)))
			ext4_fskey_free(key);
	}
}

static int ext4_fskey_spec_valid(const struct fscrypt_key_specifier *spec)
{
	return !spec->__reserved &&
		spec->type == FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR;
}

static int ext4_fskey_add(struct ext4_sb_info *sbi,
			  const struct fscrypt_key_specifier *spec,
			  const u8 *raw, u32 size)
{
	struct ext4_fskey *key;
	int err = 0;

	mutex_lock(&sbi->s_fskey_add_mutex);
	key = ext4_fskey_find(sbi, spec->type, spec->u.descriptor);
	if (!key) {
		key = kzalloc(sizeof(*key), GFP_KERNEL);
		if (!key) {
			err = -ENOMEM;
			goto out;
		}
		key->sbi = sbi;
		atomic_set(&key->refcount, 1);	/* secret present */
		init_rwsem(&key->sem);
		spin_lock_init(&key->inodes_lock);
		INIT_LIST_HEAD(&key->inodes);
		key->type = spec->type;
		memcpy(key->id, spec->u.descriptor, sizeof(key->id));
		memcpy(key->raw, raw, size);
		key->size = size;
		spin_lock(&sbi->s_fskeys_lock);
		list_add(&key->list, &sbi->s_fskeys);
		spin_unlock(&sbi->s_fskeys_lock);
		goto out;
	}

	down_write(&key->sem);
	/* if the secret is present it stays as it is, as upstream does */
	if (!key->size) {
		memcpy(key->raw, raw, size);
		key->size = size;
		atomic_inc(&key->refcount);
	}
	up_write(&key->sem);
	ext4_fskey_put(key);
out:
	mutex_unlock(&sbi->s_fskey_add_mutex);
	return err;
}

int ext4_ioc_add_key(struct file *filp, void __user *uarg)
{
	struct super_block *sb = file_inode(filp)->i_sb;
	struct fscrypt_add_key_arg __user *u = uarg;
	struct fscrypt_add_key_arg arg;
	u8 raw[FSCRYPT_MAX_KEY_SIZE];
	int err;

	BUILD_BUG_ON(sizeof(arg) != 80);
	BUILD_BUG_ON(FSCRYPT_MAX_KEY_SIZE != EXT4_MAX_KEY_SIZE);

	if (!ext4_sb_has_crypto(sb))
		return -EOPNOTSUPP;
	if (copy_from_user(&arg, u, sizeof(arg)))
		return -EFAULT;
	if (!ext4_fskey_spec_valid(&arg.key_spec) ||
	    arg.raw_size < EXT4_AES_128_ECB_KEY_SIZE ||
	    arg.raw_size > FSCRYPT_MAX_KEY_SIZE ||
	    memchr_inv(arg.__reserved, 0, sizeof(arg.__reserved)))
		return -EINVAL;
	/* a descriptor is chosen by the caller: a global privilege */
	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;

	err = -EFAULT;
	if (!copy_from_user(raw, u->raw, arg.raw_size))
		err = ext4_fskey_add(EXT4_SB(sb), &arg.key_spec, raw,
				     arg.raw_size);
	memzero_explicit(raw, sizeof(raw));
	return err;
}

static void ext4_fskey_shrink_inode(struct inode *inode)
{
	struct dentry *dentry;

	/*
	 * Slow symlinks are data-journalled: the commit done by
	 * sync_filesystem() leaves their page dirty again, so write it here.
	 * A dirty inode would otherwise not be evicted.
	 */
	if (inode->i_state & I_DIRTY)
		write_inode_now(inode, 1);

	if (S_ISDIR(inode->i_mode)) {
		dentry = d_find_any_alias(inode);
		if (dentry) {
			shrink_dcache_parent(dentry);
			dput(dentry);
		}
	}
	d_prune_aliases(inode);
}

/*
 * Drop the dentries of all inodes using this key.  The last iput then evicts
 * them, see ext4_fskey_drop_inode().  The reference held on the current inode
 * keeps our place in the list while the lock is dropped.
 */
static void ext4_fskey_evict_inodes(struct ext4_fskey *key)
{
	struct ext4_crypt_info *ci;
	struct inode *inode, *toput = NULL;

	spin_lock(&key->inodes_lock);
	list_for_each_entry(ci, &key->inodes, ci_fskey_node) {
		inode = igrab(ci->ci_inode);
		if (!inode)
			continue;
		spin_unlock(&key->inodes_lock);
		ext4_fskey_shrink_inode(inode);
		iput(toput);
		toput = inode;
		spin_lock(&key->inodes_lock);
	}
	spin_unlock(&key->inodes_lock);
	iput(toput);
}

/* Returns -EBUSY if some files are still in use. */
static int ext4_fskey_lock_files(struct super_block *sb, struct ext4_fskey *key)
{
	int err, busy;

	/* dirty inodes cannot be evicted: write everything out first */
	down_read(&sb->s_umount);
	err = sync_filesystem(sb);
	up_read(&sb->s_umount);
	/* evict as much as possible even if the sync failed */
	ext4_fskey_evict_inodes(key);

	spin_lock(&key->inodes_lock);
	busy = !list_empty(&key->inodes);
	spin_unlock(&key->inodes_lock);
	return err ? err : busy ? -EBUSY : 0;
}

int ext4_ioc_remove_key(struct file *filp, void __user *uarg, bool all_users)
{
	struct super_block *sb = file_inode(filp)->i_sb;
	struct fscrypt_remove_key_arg __user *u = uarg;
	struct fscrypt_remove_key_arg arg;
	struct ext4_fskey *key;
	u32 flags = 0;
	int err;

	BUILD_BUG_ON(sizeof(arg) != 64);

	if (!ext4_sb_has_crypto(sb))
		return -EOPNOTSUPP;
	if (copy_from_user(&arg, u, sizeof(arg)))
		return -EFAULT;
	if (!ext4_fskey_spec_valid(&arg.key_spec) ||
	    memchr_inv(arg.__reserved, 0, sizeof(arg.__reserved)))
		return -EINVAL;
	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;

	key = ext4_fskey_find(EXT4_SB(sb), arg.key_spec.type,
			      arg.key_spec.u.descriptor);
	if (!key)
		return -ENOKEY;

	down_write(&key->sem);
	if (key->size) {
		ext4_fskey_wipe(key);
		atomic_dec(&key->refcount);	/* we still hold one */
	}
	up_write(&key->sem);

	/* also retries an earlier removal that found files busy */
	err = ext4_fskey_lock_files(sb, key);
	if (err == -EBUSY) {
		flags |= FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY;
		err = 0;
	}
	ext4_fskey_put(key);
	if (!err)
		err = put_user(flags, &u->removal_status_flags);
	return err;
}

int ext4_ioc_get_key_status(struct file *filp, void __user *uarg)
{
	struct super_block *sb = file_inode(filp)->i_sb;
	struct fscrypt_get_key_status_arg arg;
	struct ext4_fskey *key;

	BUILD_BUG_ON(sizeof(arg) != 128);

	if (!ext4_sb_has_crypto(sb))
		return -EOPNOTSUPP;
	if (copy_from_user(&arg, uarg, sizeof(arg)))
		return -EFAULT;
	if (!ext4_fskey_spec_valid(&arg.key_spec) ||
	    memchr_inv(arg.__reserved, 0, sizeof(arg.__reserved)))
		return -EINVAL;

	arg.status_flags = 0;
	arg.user_count = 0;
	memset(arg.__out_reserved, 0, sizeof(arg.__out_reserved));
	arg.status = FSCRYPT_KEY_STATUS_ABSENT;

	key = ext4_fskey_get_read(sb, arg.key_spec.type,
				  arg.key_spec.u.descriptor);
	if (key) {
		arg.status = key->size ? FSCRYPT_KEY_STATUS_PRESENT :
			FSCRYPT_KEY_STATUS_INCOMPLETELY_REMOVED;
		ext4_fskey_put_read(key);
	}

	if (copy_to_user(uarg, &arg, sizeof(arg)))
		return -EFAULT;
	return 0;
}
