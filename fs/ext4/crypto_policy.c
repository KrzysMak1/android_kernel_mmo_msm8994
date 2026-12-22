/*
 * linux/fs/ext4/crypto_policy.c
 *
 * Copyright (C) 2015, Google, Inc.
 *
 * This contains encryption policy functions for ext4
 *
 * Written by Michael Halcrow, 2015.
 */

#include <linux/random.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/mount.h>
#include <linux/uaccess.h>
#ifdef CONFIG_TALKMAN_EXT4_FSCRYPT_KEYRING
#include <linux/fscrypt.h>
#endif

#include "ext4_jbd2.h"
#include "ext4.h"
#include "xattr.h"

static int ext4_inode_has_encryption_context(struct inode *inode)
{
	int res = ext4_xattr_get(inode, EXT4_XATTR_INDEX_ENCRYPTION,
				 EXT4_XATTR_NAME_ENCRYPTION_CONTEXT, NULL, 0);
	return (res > 0);
}

/*
 * check whether the policy is consistent with the encryption context
 * for the inode
 */
static int ext4_is_encryption_context_consistent_with_policy(
	struct inode *inode, const struct ext4_encryption_policy *policy)
{
	struct ext4_encryption_context ctx;
	int res = ext4_xattr_get(inode, EXT4_XATTR_INDEX_ENCRYPTION,
				 EXT4_XATTR_NAME_ENCRYPTION_CONTEXT, &ctx,
				 sizeof(ctx));
	if (res != sizeof(ctx))
		return 0;
	return (memcmp(ctx.master_key_descriptor, policy->master_key_descriptor,
			EXT4_KEY_DESCRIPTOR_SIZE) == 0 &&
		(ctx.flags ==
		 policy->flags) &&
		((ctx.contents_encryption_mode ==
		 policy->contents_encryption_mode) || (ctx.contents_encryption_mode == EXT4_ENCRYPTION_MODE_ADIANTUM)) &&
		((ctx.filenames_encryption_mode ==
		 policy->filenames_encryption_mode) || (ctx.filenames_encryption_mode == EXT4_ENCRYPTION_MODE_ADIANTUM)));
}

static int ext4_create_encryption_context_from_policy(
	struct inode *inode, const struct ext4_encryption_policy *policy)
{
	struct ext4_encryption_context ctx;
	handle_t *handle;
	int res, res2;

	res = ext4_convert_inline_data(inode);
	if (res)
		return res;

	ctx.format = EXT4_ENCRYPTION_CONTEXT_FORMAT_V1;
	memcpy(ctx.master_key_descriptor, policy->master_key_descriptor,
	       EXT4_KEY_DESCRIPTOR_SIZE);
	if (!ext4_valid_enc_modes(policy->contents_encryption_mode,
				  policy->filenames_encryption_mode)) {
		printk(KERN_WARNING
		       "%s: Invalid encryption modes (contents %d, filenames %d), falling back to EXT4_ENCRYPTION_MODE_ADIANTUM\n",
		       __func__, policy->contents_encryption_mode,
		       policy->filenames_encryption_mode);
                ctx.contents_encryption_mode = EXT4_ENCRYPTION_MODE_ADIANTUM;
                ctx.filenames_encryption_mode = EXT4_ENCRYPTION_MODE_ADIANTUM;
	} else {
		ctx.contents_encryption_mode = policy->contents_encryption_mode;
		ctx.filenames_encryption_mode = policy->filenames_encryption_mode;
	}
        if (policy->flags & ~EXT4_POLICY_FLAGS_VALID)
                return -EINVAL;
	ctx.flags = policy->flags;
	BUILD_BUG_ON(sizeof(ctx.nonce) != EXT4_KEY_DERIVATION_NONCE_SIZE);
	get_random_bytes(ctx.nonce, EXT4_KEY_DERIVATION_NONCE_SIZE);

	handle = ext4_journal_start(inode, EXT4_HT_MISC,
				    ext4_jbd2_credits_xattr(inode));
	if (IS_ERR(handle))
		return PTR_ERR(handle);
	res = ext4_xattr_set(inode, EXT4_XATTR_INDEX_ENCRYPTION,
			     EXT4_XATTR_NAME_ENCRYPTION_CONTEXT, &ctx,
			     sizeof(ctx), 0);
	if (!res) {
		ext4_set_inode_flag(inode, EXT4_INODE_ENCRYPT);
		res = ext4_mark_inode_dirty(handle, inode);
		if (res)
			EXT4_ERROR_INODE(inode, "Failed to mark inode dirty");
	}
	res2 = ext4_journal_stop(handle);
	if (!res)
		res = res2;
	return res;
}

int ext4_process_policy(const struct ext4_encryption_policy *policy,
			struct inode *inode)
{
	if (!inode_owner_or_capable(inode))
		return -EACCES;

	if (policy->version != 0)
		return -EINVAL;

	if (!ext4_inode_has_encryption_context(inode)) {
		if (!S_ISDIR(inode->i_mode))
			return -EINVAL;
		if (!ext4_empty_dir(inode))
			return -ENOTEMPTY;
		return ext4_create_encryption_context_from_policy(inode,
								  policy);
	}

	if (ext4_is_encryption_context_consistent_with_policy(inode, policy))
		return 0;

	printk(KERN_WARNING "%s: Policy inconsistent with encryption context\n",
	       __func__);
#ifdef CONFIG_TALKMAN_EXT4_FSCRYPT_KEYRING
	return -EEXIST;
#else
	return -EINVAL;
#endif
}

int ext4_get_policy(struct inode *inode, struct ext4_encryption_policy *policy)
{
	struct ext4_encryption_context ctx;

	int res = ext4_xattr_get(inode, EXT4_XATTR_INDEX_ENCRYPTION,
				 EXT4_XATTR_NAME_ENCRYPTION_CONTEXT,
				 &ctx, sizeof(ctx));
	if (res != sizeof(ctx))
		return -ENOENT;
	if (ctx.format != EXT4_ENCRYPTION_CONTEXT_FORMAT_V1)
		return -EINVAL;
	policy->version = 0;
	policy->contents_encryption_mode = ctx.contents_encryption_mode;
	policy->filenames_encryption_mode = ctx.filenames_encryption_mode;
	policy->flags = ctx.flags;
	memcpy(&policy->master_key_descriptor, ctx.master_key_descriptor,
	       EXT4_KEY_DESCRIPTOR_SIZE);
	return 0;
}

#ifdef CONFIG_TALKMAN_EXT4_FSCRYPT_KEYRING
/* What a v2 policy may ask for.  Speck and IV_INO_LBLK are v1-era or newer. */
static bool ext4_v2_policy_supported(u8 contents, u8 names, u8 flags)
{
	if (flags & ~EXT4_POLICY_FLAGS_VALID)
		return false;
	if (contents != EXT4_ENCRYPTION_MODE_AES_256_XTS &&
	    contents != EXT4_ENCRYPTION_MODE_ADIANTUM)
		return false;
	if (!ext4_valid_enc_modes(contents, names))
		return false;
	/* the nonce needs the long IV of Adiantum */
	return !(flags & EXT4_POLICY_FLAG_DIRECT_KEY) ||
		contents == EXT4_ENCRYPTION_MODE_ADIANTUM;
}

/*
 * Read the context of either format into *ctx.  For a v2 context ctx->format
 * is 2, the descriptor is the start of the identifier and identifier[] holds
 * all of it; for v1 identifier[] is zero.  Returns sizeof(*ctx) or an error.
 */
int ext4_get_context(struct inode *inode, struct ext4_encryption_context *ctx,
		     u8 identifier[16])
{
	union {
		struct ext4_encryption_context v1;
		struct ext4_encryption_context_v2 v2;
	} u;
	int res;

	BUILD_BUG_ON(sizeof(u.v1) != 28 || sizeof(u.v2) != 40);
	memset(identifier, 0, 16);
	res = ext4_xattr_get(inode, EXT4_XATTR_INDEX_ENCRYPTION,
			     EXT4_XATTR_NAME_ENCRYPTION_CONTEXT, &u, sizeof(u));
	if (res < 0)
		return res;
	if (res == sizeof(u.v1) &&
	    u.v1.format != EXT4_ENCRYPTION_CONTEXT_FORMAT_V2) {
		*ctx = u.v1;
		return res;
	}
	if (res != sizeof(u.v2) ||
	    u.v2.format != EXT4_ENCRYPTION_CONTEXT_FORMAT_V2 ||
	    memchr_inv(u.v2.__reserved, 0, sizeof(u.v2.__reserved)) ||
	    !ext4_v2_policy_supported(u.v2.contents_encryption_mode,
				      u.v2.filenames_encryption_mode,
				      u.v2.flags))
		return -EINVAL;

	ctx->format = u.v2.format;
	ctx->contents_encryption_mode = u.v2.contents_encryption_mode;
	ctx->filenames_encryption_mode = u.v2.filenames_encryption_mode;
	ctx->flags = u.v2.flags;
	memcpy(ctx->master_key_descriptor, u.v2.master_key_identifier,
	       EXT4_KEY_DESCRIPTOR_SIZE);
	memcpy(ctx->nonce, u.v2.nonce, EXT4_KEY_DERIVATION_NONCE_SIZE);
	memcpy(identifier, u.v2.master_key_identifier, 16);
	return sizeof(*ctx);
}

/* Compare what is on disk; used when a key is missing for one of the two. */
static int ext4_contexts_match(struct inode *parent, struct inode *child)
{
	struct ext4_encryption_context p, c;
	u8 p_id[16], c_id[16];

	if (ext4_get_context(parent, &p, p_id) != sizeof(p) ||
	    ext4_get_context(child, &c, c_id) != sizeof(c))
		return 0;

	return (p.format == EXT4_ENCRYPTION_CONTEXT_FORMAT_V2) ==
	       (c.format == EXT4_ENCRYPTION_CONTEXT_FORMAT_V2) &&
		!memcmp(p_id, c_id, sizeof(p_id)) &&
		!memcmp(p.master_key_descriptor, c.master_key_descriptor,
		       EXT4_KEY_DESCRIPTOR_SIZE) &&
		p.contents_encryption_mode == c.contents_encryption_mode &&
		p.filenames_encryption_mode == c.filenames_encryption_mode &&
		p.flags == c.flags;
}

/* Write a v2 context and mark the inode encrypted. */
static int ext4_create_context_v2(struct inode *inode,
				  const struct fscrypt_policy_v2 *policy)
{
	struct ext4_encryption_context_v2 ctx = {
		.format = EXT4_ENCRYPTION_CONTEXT_FORMAT_V2,
		.contents_encryption_mode = policy->contents_encryption_mode,
		.filenames_encryption_mode = policy->filenames_encryption_mode,
		.flags = policy->flags,
	};
	handle_t *handle;
	int res, res2;

	res = ext4_convert_inline_data(inode);
	if (res)
		return res;
	memcpy(ctx.master_key_identifier, policy->master_key_identifier,
	       sizeof(ctx.master_key_identifier));
	get_random_bytes(ctx.nonce, sizeof(ctx.nonce));

	handle = ext4_journal_start(inode, EXT4_HT_MISC,
				    ext4_jbd2_credits_xattr(inode));
	if (IS_ERR(handle))
		return PTR_ERR(handle);
	res = ext4_xattr_set(inode, EXT4_XATTR_INDEX_ENCRYPTION,
			     EXT4_XATTR_NAME_ENCRYPTION_CONTEXT, &ctx,
			     sizeof(ctx), 0);
	if (!res) {
		ext4_set_inode_flag(inode, EXT4_INODE_ENCRYPT);
		res = ext4_mark_inode_dirty(handle, inode);
		if (res)
			EXT4_ERROR_INODE(inode, "Failed to mark inode dirty");
	}
	res2 = ext4_journal_stop(handle);
	return res ? res : res2;
}

/* Caller holds i_mutex. */
static int ext4_process_policy_v2(const struct fscrypt_policy_v2 *policy,
				  struct inode *inode)
{
	struct ext4_encryption_context ctx;
	u8 identifier[16];
	int res;

	if (ext4_inode_has_encryption_context(inode)) {
		if (ext4_get_context(inode, &ctx, identifier) == sizeof(ctx) &&
		    ctx.format == EXT4_ENCRYPTION_CONTEXT_FORMAT_V2 &&
		    ctx.contents_encryption_mode ==
		    policy->contents_encryption_mode &&
		    ctx.filenames_encryption_mode ==
		    policy->filenames_encryption_mode &&
		    ctx.flags == policy->flags &&
		    !memcmp(identifier, policy->master_key_identifier, 16))
			return 0;
		return -EEXIST;
	}
	if (!S_ISDIR(inode->i_mode))
		return -ENOTDIR;
	if (IS_DEADDIR(inode))
		return -ENOENT;
	if (!ext4_empty_dir(inode))
		return -ENOTEMPTY;
	if (memchr_inv(policy->__reserved, 0, sizeof(policy->__reserved)) ||
	    !ext4_v2_policy_supported(policy->contents_encryption_mode,
				      policy->filenames_encryption_mode,
				      policy->flags))
		return -EINVAL;
	/*
	 * Do not let a user encrypt a directory with a key which they have not
	 * proven to know: somebody else could have added it (5ab7189a31ba).
	 */
	res = ext4_fskey_user_added(inode->i_sb, policy->master_key_identifier);
	if (res == -ENOKEY && capable(CAP_FOWNER))
		res = 0;
	if (res)
		return res;
	return ext4_create_context_v2(inode, policy);
}

int ext4_ioc_set_policy(struct file *filp, const void __user *arg)
{
	struct inode *inode = file_inode(filp);
	union {
		struct ext4_encryption_policy v1;
		struct fscrypt_policy_v2 v2;
	} policy;
	u8 version;
	int err;

	BUILD_BUG_ON(sizeof(policy.v1) != 12 || sizeof(policy.v2) != 24);
	if (get_user(version, (const u8 __user *)arg))
		return -EFAULT;
	if (version == FSCRYPT_POLICY_V1) {
		if (copy_from_user(&policy.v1, arg, sizeof(policy.v1)))
			return -EFAULT;
		policy.v1.version = version;
	} else if (version == FSCRYPT_POLICY_V2) {
		if (!ext4_sb_has_crypto(inode->i_sb))
			return -EOPNOTSUPP;
		if (copy_from_user(&policy.v2, arg, sizeof(policy.v2)))
			return -EFAULT;
		policy.v2.version = version;
		if (!inode_owner_or_capable(inode))
			return -EACCES;
	} else {
		return -EINVAL;
	}

	err = mnt_want_write_file(filp);
	if (err)
		return err;
	/* two setters must not both find the directory unencrypted */
	mutex_lock(&inode->i_mutex);
	if (version == FSCRYPT_POLICY_V1)
		err = ext4_process_policy(&policy.v1, inode);
	else
		err = ext4_process_policy_v2(&policy.v2, inode);
	mutex_unlock(&inode->i_mutex);
	mnt_drop_write_file(filp);
	return err;
}

int ext4_ioc_get_policy(struct file *filp, void __user *arg)
{
	struct inode *inode = file_inode(filp);
	struct ext4_encryption_policy policy;
	struct ext4_encryption_context ctx;
	u8 identifier[16];
	int res;

	if (!ext4_encrypted_inode(inode))
		return -ENODATA;
	res = ext4_get_context(inode, &ctx, identifier);
	if (res < 0)
		return res;
	/* EINVAL also tells userspace: encrypted with a newer policy */
	if (res != sizeof(ctx) ||
	    ctx.format != EXT4_ENCRYPTION_CONTEXT_FORMAT_V1)
		return -EINVAL;
	res = ext4_get_policy(inode, &policy);
	if (res)
		return res;
	if (copy_to_user(arg, &policy, sizeof(policy)))
		return -EFAULT;
	return 0;
}

int ext4_ioc_get_policy_ex(struct file *filp, void __user *uarg)
{
	struct inode *inode = file_inode(filp);
	struct fscrypt_get_policy_ex_arg __user *u = uarg;
	struct fscrypt_get_policy_ex_arg arg;
	struct ext4_encryption_context ctx;
	u8 identifier[16];
	size_t size;
	int res;

	if (!ext4_sb_has_crypto(inode->i_sb))
		return -EOPNOTSUPP;
	if (get_user(arg.policy_size, &u->policy_size))
		return -EFAULT;
	if (!ext4_encrypted_inode(inode))
		return -ENODATA;
	res = ext4_get_context(inode, &ctx, identifier);
	if (res < 0)
		return res;
	if (res != sizeof(ctx))
		return -EINVAL;

	memset(&arg.policy, 0, sizeof(arg.policy));
	if (ctx.format == EXT4_ENCRYPTION_CONTEXT_FORMAT_V2) {
		struct fscrypt_policy_v2 *p = &arg.policy.v2;

		p->version = FSCRYPT_POLICY_V2;
		p->contents_encryption_mode = ctx.contents_encryption_mode;
		p->filenames_encryption_mode = ctx.filenames_encryption_mode;
		p->flags = ctx.flags;
		memcpy(p->master_key_identifier, identifier, 16);
		size = sizeof(*p);
	} else if (ctx.format == EXT4_ENCRYPTION_CONTEXT_FORMAT_V1) {
		struct fscrypt_policy_v1 *p = &arg.policy.v1;

		p->version = FSCRYPT_POLICY_V1;
		p->contents_encryption_mode = ctx.contents_encryption_mode;
		p->filenames_encryption_mode = ctx.filenames_encryption_mode;
		p->flags = ctx.flags;
		memcpy(p->master_key_descriptor, ctx.master_key_descriptor,
		       sizeof(p->master_key_descriptor));
		size = sizeof(*p);
	} else {
		return -EINVAL;
	}
	if (arg.policy_size < size)
		return -EOVERFLOW;
	arg.policy_size = size;
	if (copy_to_user(&u->policy, &arg.policy, size) ||
	    put_user(arg.policy_size, &u->policy_size))
		return -EFAULT;
	return 0;
}
#endif

int ext4_is_child_context_consistent_with_parent(struct inode *parent,
						 struct inode *child)
{
	struct ext4_crypt_info *parent_ci, *child_ci;
	int res;

	if ((parent == NULL) || (child == NULL)) {
		pr_err("parent %p child %p\n", parent, child);
		WARN_ON(1);	/* Should never happen */
		return 0;
	}

	/* No restrictions on file types which are never encrypted */
	if (!S_ISREG(child->i_mode) && !S_ISDIR(child->i_mode) &&
	    !S_ISLNK(child->i_mode))
		return 1;

	/* no restrictions if the parent directory is not encrypted */
	if (!ext4_encrypted_inode(parent))
		return 1;
	/* if the child directory is not encrypted, this is always a problem */
	if (!ext4_encrypted_inode(child))
		return 0;
	res = ext4_get_encryption_info(parent);
	if (res)
		return 0;
	res = ext4_get_encryption_info(child);
	if (res)
		return 0;
	parent_ci = EXT4_I(parent)->i_crypt_info;
	child_ci = EXT4_I(child)->i_crypt_info;
#ifdef CONFIG_TALKMAN_EXT4_FSCRYPT_KEYRING
	/*
	 * After a key removal an inode that is in use keeps its key while
	 * others lose theirs, so a missing key says nothing about the policy.
	 */
	if ((!parent_ci || !child_ci) &&
	    !DUMMY_ENCRYPTION_ENABLED(EXT4_SB(parent->i_sb)))
		return ext4_contexts_match(parent, child);
#endif
	if (!parent_ci && !child_ci)
		return 1;
	if (!parent_ci || !child_ci)
		return 0;

	return (memcmp(parent_ci->ci_master_key_descriptor,
		       child_ci->ci_master_key_descriptor,
		       EXT4_KEY_DESCRIPTOR_SIZE) == 0 &&
		(parent_ci->ci_data_mode == child_ci->ci_data_mode) &&
		(parent_ci->ci_filename_mode == child_ci->ci_filename_mode) &&
		(parent_ci->ci_flags == child_ci->ci_flags)
#ifdef CONFIG_TALKMAN_EXT4_FSCRYPT_KEYRING
		&& parent_ci->ci_version == child_ci->ci_version &&
		!memcmp(parent_ci->ci_identifier, child_ci->ci_identifier,
			sizeof(parent_ci->ci_identifier))
#endif
		);
}

/**
 * ext4_inherit_context() - Sets a child context from its parent
 * @parent: Parent inode from which the context is inherited.
 * @child:  Child inode that inherits the context from @parent.
 *
 * Return: Zero on success, non-zero otherwise
 */
int ext4_inherit_context(struct inode *parent, struct inode *child)
{
	struct ext4_encryption_context ctx;
	struct ext4_crypt_info *ci;
	int res;

	res = ext4_get_encryption_info(parent);
	if (res < 0)
		return res;
	ci = EXT4_I(parent)->i_crypt_info;
	if (ci == NULL)
		return -ENOKEY;

	ctx.format = EXT4_ENCRYPTION_CONTEXT_FORMAT_V1;
	if (DUMMY_ENCRYPTION_ENABLED(EXT4_SB(parent->i_sb))) {
		ctx.contents_encryption_mode = EXT4_ENCRYPTION_MODE_AES_256_XTS;
		ctx.filenames_encryption_mode =
			EXT4_ENCRYPTION_MODE_AES_256_CTS;
		ctx.flags = 0;
		memset(ctx.master_key_descriptor, 0x42,
		       EXT4_KEY_DESCRIPTOR_SIZE);
		res = 0;
	} else {
		ctx.contents_encryption_mode = ci->ci_data_mode;
		ctx.filenames_encryption_mode = ci->ci_filename_mode;
		ctx.flags = ci->ci_flags;
		memcpy(ctx.master_key_descriptor, ci->ci_master_key_descriptor,
		       EXT4_KEY_DESCRIPTOR_SIZE);
	}
	get_random_bytes(ctx.nonce, EXT4_KEY_DERIVATION_NONCE_SIZE);
#ifdef CONFIG_TALKMAN_EXT4_FSCRYPT_KEYRING
	if (ci->ci_version == EXT4_ENCRYPTION_CONTEXT_FORMAT_V2) {
		struct ext4_encryption_context_v2 v2 = {
			.format = EXT4_ENCRYPTION_CONTEXT_FORMAT_V2,
			.contents_encryption_mode = ci->ci_data_mode,
			.filenames_encryption_mode = ci->ci_filename_mode,
			.flags = ci->ci_flags,
		};

		memcpy(v2.master_key_identifier, ci->ci_identifier,
		       sizeof(v2.master_key_identifier));
		memcpy(v2.nonce, ctx.nonce, sizeof(v2.nonce));
		res = ext4_xattr_set(child, EXT4_XATTR_INDEX_ENCRYPTION,
				     EXT4_XATTR_NAME_ENCRYPTION_CONTEXT, &v2,
				     sizeof(v2), 0);
	} else
#endif
	res = ext4_xattr_set(child, EXT4_XATTR_INDEX_ENCRYPTION,
			     EXT4_XATTR_NAME_ENCRYPTION_CONTEXT, &ctx,
			     sizeof(ctx), 0);
	if (!res) {
		ext4_set_inode_flag(child, EXT4_INODE_ENCRYPT);
		ext4_clear_inode_state(child, EXT4_STATE_MAY_INLINE_DATA);
		res = ext4_get_encryption_info(child);
#ifdef CONFIG_TALKMAN_EXT4_FSCRYPT_KEYRING
		/* the key of a busy directory has been removed */
		if (!res && ci->ci_fskey && !EXT4_I(child)->i_crypt_info)
			res = -ENOKEY;
#endif
	}
	return res;
}
