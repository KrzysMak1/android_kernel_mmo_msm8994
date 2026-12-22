/*
 * linux/fs/ext4/crypto_keyring.c
 *
 * Filesystem-level keyring for ext4 encryption: the FS_IOC_ADD_ENCRYPTION_KEY,
 * FS_IOC_REMOVE_ENCRYPTION_KEY and FS_IOC_GET_ENCRYPTION_KEY_STATUS ioctls.
 *
 * A v2 key is named by an identifier derived from the key itself, so anybody
 * may add one.  Each user who does holds a claim on it, charged to their key
 * quota; the secret goes away with the last claim.  v1 keys are named by a
 * descriptor the caller chooses, so they need CAP_SYS_ADMIN and have no
 * claims.
 *
 * Backport of fs/crypto/keyring.c from Linux 5.4 (Eric Biggers, Google) to
 * the ext4 encryption of this tree.  As in later upstream versions the master
 * keys are kept in a plain per-filesystem list, not in the keyrings subsystem.
 *
 * Lock order: s_fskey_add_mutex -> key->sem.  s_fskeys_lock, inodes_lock and
 * i_lock are spinlocks, taken one at a time, except inodes_lock -> i_lock.
 * Inode eviction only takes the spinlocks.
 */

#include <crypto/hash.h>
#include <linux/cred.h>
#include <linux/fscrypt.h>
#include <linux/key-type.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/writeback.h>

#include "ext4.h"

/* A user's claim on a v2 key.  The struct key only accounts it in the quota. */
struct ext4_fskey_user {
	struct list_head list;
	kuid_t uid;
	struct key *quota;
};

static int ext4_fskey_user_instantiate(struct key *key,
				       struct key_preparsed_payload *prep)
{
	/* charge the largest key, whatever its size is */
	return key_payload_reserve(key, FSCRYPT_MAX_KEY_SIZE);
}

static int ext4_fskey_user_match(const struct key *key, const void *desc)
{
	return !strcmp(key->description, desc);
}

static void ext4_fskey_user_describe(const struct key *key, struct seq_file *m)
{
	seq_puts(m, key->description);
}

/* the leading dot keeps userspace from creating such keys itself */
static struct key_type ext4_fskey_user_type = {
	.name		= ".ext4-fskey-user",
	.instantiate	= ext4_fskey_user_instantiate,
	.match		= ext4_fskey_user_match,
	.describe	= ext4_fskey_user_describe,
};

int ext4_fskey_register(void)
{
	return register_key_type(&ext4_fskey_user_type);
}

void ext4_fskey_unregister(void)
{
	unregister_key_type(&ext4_fskey_user_type);
}

/* Caller holds key->sem. */
static struct ext4_fskey_user *ext4_fskey_find_user(struct ext4_fskey *key)
{
	struct ext4_fskey_user *user;

	list_for_each_entry(user, &key->users, list)
		if (uid_eq(user->uid, current_fsuid()))
			return user;
	return NULL;
}

/* Caller holds key->sem for writing, or has not published the key yet. */
static int ext4_fskey_add_user(struct ext4_fskey *key)
{
	struct ext4_fskey_user *user;
	char desc[64];
	int err;

	user = kmalloc(sizeof(*user), GFP_KERNEL);
	if (!user)
		return -ENOMEM;
	user->uid = current_fsuid();
	snprintf(desc, sizeof(desc), "%*phN.uid.%u", (int)sizeof(key->id),
		 key->id, from_kuid(&init_user_ns, user->uid));
	user->quota = key_alloc(&ext4_fskey_user_type, desc, user->uid,
				current_fsgid(), current_cred(), 0,
				KEY_ALLOC_IN_QUOTA);
	if (IS_ERR(user->quota)) {
		err = PTR_ERR(user->quota);
		goto fail;
	}
	err = key_instantiate_and_link(user->quota, NULL, 0, NULL, NULL);
	if (err) {
		key_put(user->quota);
		goto fail;
	}
	list_add(&user->list, &key->users);
	return 0;
fail:
	kfree(user);
	return err;
}

static void ext4_fskey_drop_user(struct ext4_fskey_user *user)
{
	list_del(&user->list);
	key_put(user->quota);
	kfree(user);
}

static void ext4_fskey_drop_all_users(struct ext4_fskey *key)
{
	struct ext4_fskey_user *user, *tmp;

	list_for_each_entry_safe(user, tmp, &key->users, list)
		ext4_fskey_drop_user(user);
}

static void ext4_fskey_wipe(struct ext4_fskey *key)
{
	memzero_explicit(key->raw, sizeof(key->raw));
	if (key->hkdf) {
		crypto_free_shash(key->hkdf);	/* zeroes the PRK */
		key->hkdf = NULL;
	}
	key->size = 0;
}

static void ext4_fskey_free(struct ext4_fskey *key)
{
	ext4_fskey_drop_all_users(key);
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
		(spec->type == FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR ||
		 spec->type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER);
}

/* The name of a key in the list: 8 or 16 bytes of the union, zero padded. */
static void ext4_fskey_spec_id(const struct fscrypt_key_specifier *spec,
			       u8 id[16])
{
	memset(id, 0, 16);
	if (spec->type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER)
		memcpy(id, spec->u.identifier, FSCRYPT_KEY_IDENTIFIER_SIZE);
	else
		memcpy(id, spec->u.descriptor, FSCRYPT_KEY_DESCRIPTOR_SIZE);
}

/* Give the key its secret.  *hkdf is taken over for a v2 key. */
static void ext4_fskey_set_secret(struct ext4_fskey *key, const u8 *raw,
				  u32 size, struct crypto_shash **hkdf)
{
	if (key->type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER) {
		key->hkdf = *hkdf;
		*hkdf = NULL;
	} else {
		memcpy(key->raw, raw, size);
	}
	key->size = size;
}

static int ext4_fskey_add(struct ext4_sb_info *sbi,
			  const struct fscrypt_key_specifier *spec,
			  const u8 *raw, u32 size, struct crypto_shash **hkdf)
{
	const bool v2 = spec->type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
	struct ext4_fskey *key;
	u8 id[16];
	int err = 0;

	ext4_fskey_spec_id(spec, id);
	mutex_lock(&sbi->s_fskey_add_mutex);
	key = ext4_fskey_find(sbi, spec->type, id);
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
		INIT_LIST_HEAD(&key->users);
		key->type = spec->type;
		memcpy(key->id, id, sizeof(key->id));
		if (v2)
			err = ext4_fskey_add_user(key);
		if (err) {
			ext4_fskey_free(key);
			goto out;
		}
		ext4_fskey_set_secret(key, raw, size, hkdf);
		spin_lock(&sbi->s_fskeys_lock);
		list_add(&key->list, &sbi->s_fskeys);
		spin_unlock(&sbi->s_fskeys_lock);
		goto out;
	}

	down_write(&key->sem);
	if (v2) {
		if (ext4_fskey_find_user(key))
			goto unlock;	/* then the secret is there too */
		err = ext4_fskey_add_user(key);
		if (err)
			goto unlock;
	}
	/* if the secret is present it stays as it is, as upstream does */
	if (!key->size) {
		ext4_fskey_set_secret(key, raw, size, hkdf);
		atomic_inc(&key->refcount);
	}
unlock:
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
	struct crypto_shash *hkdf = NULL;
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
	if (arg.key_spec.type == FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR &&
	    !capable(CAP_SYS_ADMIN))
		return -EACCES;

	err = -EFAULT;
	if (copy_from_user(raw, u->raw, arg.raw_size))
		goto out;

	if (arg.key_spec.type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER) {
		hkdf = ext4_hkdf_init(raw, arg.raw_size);
		if (IS_ERR(hkdf)) {
			err = PTR_ERR(hkdf);
			hkdf = NULL;
			goto out;
		}
		/* the identifier is computed here and given back */
		memset(&arg.key_spec.u, 0, sizeof(arg.key_spec.u));
		err = ext4_hkdf_expand(hkdf, EXT4_HKDF_KEY_IDENTIFIER, NULL, 0,
				       arg.key_spec.u.identifier,
				       FSCRYPT_KEY_IDENTIFIER_SIZE);
		if (err)
			goto out;
		err = -EFAULT;
		if (copy_to_user(u->key_spec.u.identifier,
				 arg.key_spec.u.identifier,
				 FSCRYPT_KEY_IDENTIFIER_SIZE))
			goto out;
	}
	err = ext4_fskey_add(EXT4_SB(sb), &arg.key_spec, raw, arg.raw_size,
			     &hkdf);
out:
	if (hkdf)	/* not taken over: the key was there already */
		crypto_free_shash(hkdf);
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
	struct ext4_fskey_user *user;
	struct ext4_fskey *key;
	u32 flags = 0;
	u8 id[16];
	int err;

	BUILD_BUG_ON(sizeof(arg) != 64);

	if (!ext4_sb_has_crypto(sb))
		return -EOPNOTSUPP;
	if (copy_from_user(&arg, u, sizeof(arg)))
		return -EFAULT;
	if (!ext4_fskey_spec_valid(&arg.key_spec) ||
	    memchr_inv(arg.__reserved, 0, sizeof(arg.__reserved)))
		return -EINVAL;
	if ((all_users ||
	     arg.key_spec.type == FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR) &&
	    !capable(CAP_SYS_ADMIN))
		return -EACCES;

	ext4_fskey_spec_id(&arg.key_spec, id);
	key = ext4_fskey_find(EXT4_SB(sb), arg.key_spec.type, id);
	if (!key)
		return -ENOKEY;

	down_write(&key->sem);
	if (!list_empty(&key->users)) {
		if (all_users) {
			ext4_fskey_drop_all_users(key);
		} else {
			user = ext4_fskey_find_user(key);
			if (!user) {
				up_write(&key->sem);
				ext4_fskey_put(key);
				return -ENOKEY;
			}
			ext4_fskey_drop_user(user);
		}
		if (!list_empty(&key->users)) {
			up_write(&key->sem);
			flags = FSCRYPT_KEY_REMOVAL_STATUS_FLAG_OTHER_USERS;
			err = 0;
			goto out;
		}
	}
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
out:
	ext4_fskey_put(key);
	if (!err)
		err = put_user(flags, &u->removal_status_flags);
	return err;
}

/* -ENOKEY unless the current user has added this v2 key. */
int ext4_fskey_user_added(struct super_block *sb, const u8 *identifier)
{
	struct ext4_fskey *key;
	int err;

	key = ext4_fskey_get_read(sb, FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER,
				  identifier);
	if (!key)
		return -ENOKEY;
	err = ext4_fskey_find_user(key) ? 0 : -ENOKEY;
	ext4_fskey_put_read(key);
	return err;
}

int ext4_ioc_get_key_status(struct file *filp, void __user *uarg)
{
	struct super_block *sb = file_inode(filp)->i_sb;
	struct fscrypt_get_key_status_arg arg;
	struct ext4_fskey_user *user;
	struct ext4_fskey *key;
	u8 id[16];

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

	ext4_fskey_spec_id(&arg.key_spec, id);
	key = ext4_fskey_get_read(sb, arg.key_spec.type, id);
	if (key) {
		arg.status = key->size ? FSCRYPT_KEY_STATUS_PRESENT :
			FSCRYPT_KEY_STATUS_INCOMPLETELY_REMOVED;
		list_for_each_entry(user, &key->users, list)
			arg.user_count++;
		if (ext4_fskey_find_user(key))
			arg.status_flags |=
				FSCRYPT_KEY_STATUS_FLAG_ADDED_BY_SELF;
		ext4_fskey_put_read(key);
	}

	if (copy_to_user(uarg, &arg, sizeof(arg)))
		return -EFAULT;
	return 0;
}
