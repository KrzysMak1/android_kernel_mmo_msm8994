// SPDX-License-Identifier: GPL-2.0
/*
 * Dormant V2 policy/context layout conversion for the default per-file KDF.
 * Based on Linux fscrypt policy and context (Copyright 2019 Google LLC)
 * as maintained in Android common android12-5.10.
 *
 * Private counted context I/O only; no policy ioctl, mutation or provider
 * selection in this file.
 */
#include <linux/capability.h>
#include <linux/fscrypt.h>
#include <linux/kernel.h>
#include <linux/mount.h>
#include <linux/random.h>
#include <linux/string.h>
#include "fscrypt_private.h"
#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
#include "local_owner.h"
#endif

static void fscrypt_v2_check_layout(void)
{
	BUILD_BUG_ON(FSCRYPT_V2_IDENTIFIER_SIZE != FSCRYPT_KEY_IDENTIFIER_SIZE);
	BUILD_BUG_ON(FS_KEY_DERIVATION_NONCE_SIZE != 16);
	BUILD_BUG_ON(sizeof(struct fscrypt_v2_policy) != 24);
	BUILD_BUG_ON(sizeof(struct fscrypt_v2_context) != 40);
	BUILD_BUG_ON(offsetof(struct fscrypt_v2_policy, master_key_identifier) != 8);
	BUILD_BUG_ON(offsetof(struct fscrypt_v2_context, master_key_identifier) != 8);
	BUILD_BUG_ON(offsetof(struct fscrypt_v2_context, nonce) != 24);
}

bool fscrypt_v2_default_policy_valid(const struct fscrypt_v2_policy *policy)
{
	fscrypt_v2_check_layout();
	if (policy->version != FSCRYPT_V2_POLICY_VERSION ||
	    (policy->flags & ~FSCRYPT_V2_PAD_MASK) ||
	    memchr_inv(policy->__reserved, 0, sizeof(policy->__reserved)))
		return false;

	/* Only modes for which the default V2 KDF lower exists. */
	return (policy->contents_encryption_mode == FS_ENCRYPTION_MODE_AES_256_XTS &&
		policy->filenames_encryption_mode == FS_ENCRYPTION_MODE_AES_256_CTS) ||
	       (policy->contents_encryption_mode == FS_ENCRYPTION_MODE_AES_128_CBC &&
		policy->filenames_encryption_mode == FS_ENCRYPTION_MODE_AES_128_CTS);
}

/*
 * The future inode policy owner supplies its independently generated nonce.
 * This only constructs bytes in caller-owned storage, never writes xattrs.
 */
int fscrypt_v2_context_from_policy(const struct fscrypt_v2_policy *policy,
				  const u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE],
				  struct fscrypt_v2_context *ctx)
{
	struct fscrypt_v2_context result = { };

	if (!fscrypt_v2_default_policy_valid(policy))
		return -EINVAL;
	result.version = FSCRYPT_V2_CONTEXT_VERSION;
	result.contents_encryption_mode = policy->contents_encryption_mode;
	result.filenames_encryption_mode = policy->filenames_encryption_mode;
	result.flags = policy->flags;
	memcpy(result.master_key_identifier, policy->master_key_identifier,
	       sizeof(result.master_key_identifier));
	memcpy(result.nonce, nonce, sizeof(result.nonce));
	*ctx = result;
	return 0;
}

/*
 * The raw context is counted independently from its version. Validate the
 * complete supported subset before committing either of the outputs.
 */
int fscrypt_v2_policy_from_context(const void *raw, size_t raw_size,
				  struct fscrypt_v2_policy *policy,
				  u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE])
{
	struct fscrypt_v2_context ctx;
	struct fscrypt_v2_policy result = { };

	fscrypt_v2_check_layout();
	if (raw_size != sizeof(ctx))
		return -EINVAL;
	memcpy(&ctx, raw, sizeof(ctx));
	if (ctx.version != FSCRYPT_V2_CONTEXT_VERSION)
		return -EINVAL;
	result.version = FSCRYPT_V2_POLICY_VERSION;
	result.contents_encryption_mode = ctx.contents_encryption_mode;
	result.filenames_encryption_mode = ctx.filenames_encryption_mode;
	result.flags = ctx.flags;
	memcpy(result.__reserved, ctx.__reserved, sizeof(result.__reserved));
	memcpy(result.master_key_identifier, ctx.master_key_identifier,
	       sizeof(result.master_key_identifier));
	if (!fscrypt_v2_default_policy_valid(&result))
		return -EINVAL;
	*policy = result;
	memcpy(nonce, ctx.nonce, sizeof(ctx.nonce));
	return 0;
}


/*
 * Dormant counted V2 xattr reader. Caller pins the inode and active
 * superblock and retains the actual ordinary filesystem authorization
 * contract. Do not rely on an unlocked cached ci: the target can detach
 * it early. The existing fscrypt_ops callback owns the counted read.
 * No xattr write, policy admission, or provider selection.
 */
int fscrypt_v2_read_inode_context(struct inode *inode,
				 struct fscrypt_v2_context *context,
				 struct fscrypt_v2_policy *policy)
{
	const struct fscrypt_operations *cops = inode->i_sb->s_cop;
	struct fscrypt_v2_context raw;
	struct fscrypt_v2_policy decoded;
	u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE];
	int ret;

	if (!cops || !cops->get_context || !cops->is_encrypted)
		return -EOPNOTSUPP;
	if (!cops->is_encrypted(inode))
		return -ENODATA;
	ret = cops->get_context(inode, &raw, sizeof(raw));
	if (ret < 0)
		return ret == -ERANGE ? -EINVAL : ret;
	ret = fscrypt_v2_policy_from_context(&raw, ret, &decoded, nonce);
	if (ret)
		return ret;
	*context = raw;
	*policy = decoded;
	return 0;
}

#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
/*
 * Private policy placement preparation/same-policy witness only.
 * Caller owns an ordinary authorized file reference; the temporary
 * mount writer and inode lock follow the current SET path. Neither
 * branch writes context or authorizes a later unlocked mutation.
 */
int fscrypt_v2_prepare_policy_placement(struct file *filp,
				       const struct fscrypt_v2_policy *policy,
				       struct fscrypt_v2_policy_placement *placement)
{
	struct inode *inode = file_inode(filp);
	const struct fscrypt_operations *cops = inode->i_sb->s_cop;
	struct fscrypt_v2_policy_placement result = { };
	struct fscrypt_v2_policy existing;
	u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE];
	int ret;

	if (!capable(CAP_SYS_ADMIN) || !inode_owner_or_capable(inode))
		return -EACCES;
	if (!fscrypt_v2_default_policy_valid(policy))
		return -EINVAL;
	if (!cops || !cops->get_context || !cops->set_context ||
	    !cops->empty_dir || !cops->is_encrypted)
		return -EOPNOTSUPP;
	ret = mnt_want_write_file(filp);
	if (ret)
		return ret;
	inode_lock(inode);
	ret = fscrypt_local_verify_v2_policy_owner(inode, policy);
	if (ret)
		goto out;

	/*
	 * Like the current target SET path, inspect the actual counted
	 * xattr directly for existing-policy detection. No cached ci.
	 */
	ret = cops->get_context(inode, &result.context, sizeof(result.context));
	if (ret == -ENODATA) {
		if (cops->is_encrypted(inode)) {
			ret = -EINVAL;
			goto out;
		}
		if (!cops->empty_dir(inode)) {
			ret = -ENOTEMPTY;
			goto out;
		}
		get_random_bytes(nonce, sizeof(nonce));
		ret = fscrypt_v2_context_from_policy(policy, nonce, &result.context);
	} else if (ret >= 0) {
		if (!cops->is_encrypted(inode) ||
		    fscrypt_v2_policy_from_context(&result.context, ret,
					   &existing, nonce) ||
		    !fscrypt_v2_default_policies_equal(policy, &existing)) {
			ret = -EEXIST;
		} else {
			result.existing = true;
			ret = 0;
		}
	} else if (ret == -ERANGE) {
		ret = -EEXIST;
	}
	if (!ret)
		*placement = result;
out:
	inode_unlock(inode);
	mnt_drop_write_file(filp);
	return ret;
}

/*
 * Dormant, narrower privileged inheritance preparation only. Caller
 * pins the active SB, parent and unexposed new child; parent inode_lock
 * is held, and the normal VFS/LSM creation contract is still required.
 * No xattr, flags, cipher, ci or provider state is changed here.
 */
int fscrypt_v2_prepare_inherited_context(struct inode *parent,
					struct inode *child,
					struct fscrypt_v2_context *context)
{
	struct fscrypt_v2_context parent_context;
	struct fscrypt_v2_policy policy;
	u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE];
	int err;

	lockdep_assert_held(&parent->i_mutex);
	if (!capable(CAP_SYS_ADMIN) || !inode_owner_or_capable(parent))
		return -EACCES;
	if (parent == child || parent->i_sb != child->i_sb)
		return -EINVAL;
	if (!S_ISDIR(parent->i_mode) || IS_DEADDIR(parent) ||
	    !(READ_ONCE(child->i_state) & I_NEW))
		return -EINVAL;
	if (!S_ISREG(child->i_mode) && !S_ISDIR(child->i_mode) &&
	    !S_ISLNK(child->i_mode))
		return -EINVAL;
	err = fscrypt_v2_read_inode_context(parent, &parent_context, &policy);
	if (err)
		return err;
	/* Reuse the current strict actual own-policy authority snapshot. */
	err = fscrypt_local_verify_v2_policy_owner(parent, &policy);
	if (err)
		return err;

	/* Only the complete parent policy is inherited, never its nonce. */
	get_random_bytes(nonce, sizeof(nonce));
	return fscrypt_v2_context_from_policy(&policy, nonce, context);
}
#endif

/* Return a counted policy identity result, not a VFS authorization. */
int fscrypt_v2_inode_policy_matches(struct inode *inode,
				  const struct fscrypt_v2_policy *policy,
				  bool *matches)
{
	struct fscrypt_v2_context context;
	struct fscrypt_v2_policy decoded;
	int ret;

	if (!fscrypt_v2_default_policy_valid(policy))
		return -EINVAL;
	ret = fscrypt_v2_read_inode_context(inode, &context, &decoded);
	if (ret)
		return ret;
	*matches = fscrypt_v2_default_policies_equal(policy, &decoded);
	return 0;
}

/*
 * Canonical fscrypt policy equality compares the complete policy, not the
 * per-file nonce. Both operands must first be in the supported V2 subset.
 * These helpers do not change the existing V1 permitted-context path.
 */
bool fscrypt_v2_default_policies_equal(const struct fscrypt_v2_policy *left,
				       const struct fscrypt_v2_policy *right)
{
	if (!fscrypt_v2_default_policy_valid(left) ||
	    !fscrypt_v2_default_policy_valid(right))
		return false;
	return !memcmp(left, right, sizeof(*left));
}

bool fscrypt_v2_policy_matches_context(const struct fscrypt_v2_policy *policy,
				       const void *raw, size_t raw_size)
{
	struct fscrypt_v2_policy decoded;
	u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE];

	if (fscrypt_v2_policy_from_context(raw, raw_size, &decoded, nonce))
		return false;
	return fscrypt_v2_default_policies_equal(policy, &decoded);
}

bool fscrypt_v2_default_contexts_equal(const void *left, size_t left_size,
				       const void *right, size_t right_size)
{
	struct fscrypt_v2_policy left_policy, right_policy;
	u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE];

	if (fscrypt_v2_policy_from_context(left, left_size, &left_policy, nonce) ||
	    fscrypt_v2_policy_from_context(right, right_size, &right_policy, nonce))
		return false;
	return fscrypt_v2_default_policies_equal(&left_policy, &right_policy);
}


/*
 * The future V2 inode constructor owns the private ci exclusively and
 * supplies its counted on-disk context, without yet publishing the ci.
 */
int fscrypt_v2_init_inode_identity(struct fscrypt_info *ci,
				   const void *raw, size_t raw_size)
{
	struct fscrypt_v2_policy policy;
	u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE];
	int err;

	err = fscrypt_v2_policy_from_context(raw, raw_size, &policy, nonce);
	if (err)
		return err;

	ci->ci_v2_policy = policy;
	memcpy(ci->ci_v2_nonce, nonce, sizeof(ci->ci_v2_nonce));
	ci->ci_data_mode = policy.contents_encryption_mode;
	ci->ci_filename_mode = policy.filenames_encryption_mode;
	ci->ci_flags = policy.flags;
	memset(ci->ci_master_key, 0, sizeof(ci->ci_master_key));
	ci->ci_context_format = FSCRYPT_V2_CONTEXT_VERSION;
	return 0;
}

static bool local_v2_identity_valid(const struct fscrypt_info *ci)
{
	const struct fscrypt_v2_policy *policy = &ci->ci_v2_policy;

	return ci->ci_context_format == FSCRYPT_V2_CONTEXT_VERSION &&
	       ci->ci_data_mode == policy->contents_encryption_mode &&
	       ci->ci_filename_mode == policy->filenames_encryption_mode &&
	       ci->ci_flags == policy->flags &&
	       fscrypt_v2_default_policy_valid(policy);
}

bool fscrypt_v2_inode_identities_equal(const struct fscrypt_info *left,
				       const struct fscrypt_info *right)
{
	return local_v2_identity_valid(left) &&
	       local_v2_identity_valid(right) &&
	       fscrypt_v2_default_policies_equal(&left->ci_v2_policy,
						 &right->ci_v2_policy);
}

bool fscrypt_v2_inode_identity_matches_context(const struct fscrypt_info *ci,
					       const void *raw, size_t raw_size)
{
	return local_v2_identity_valid(ci) &&
	       fscrypt_v2_policy_matches_context(&ci->ci_v2_policy, raw, raw_size);
}
