// SPDX-License-Identifier: GPL-2.0
/*
 * Internal v1 key management ABI wrappers, adapted from Linux v5.10
 * filesystem-level key management (Copyright 2019 Google LLC) and
 * the Android 12L key management UAPI.
 *
 * Not connected to any filesystem ioctl dispatch. No user activation.
 */
#include <linux/capability.h>
#include <linux/fscrypt.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "fscrypt_private.h"

static inline void fscrypt_v1_check_abi(void)
{
	BUILD_BUG_ON(FS_KEY_DESCRIPTOR_SIZE != FSCRYPT_KEY_DESCRIPTOR_SIZE);
	BUILD_BUG_ON(FS_MAX_KEY_SIZE != FSCRYPT_MAX_KEY_SIZE);
	BUILD_BUG_ON(sizeof(struct fscrypt_key_specifier) != 40);
	BUILD_BUG_ON(sizeof(struct fscrypt_provisioning_key_payload) != 8);
	BUILD_BUG_ON(sizeof(struct fscrypt_add_key_arg) != 80);
	BUILD_BUG_ON(offsetof(struct fscrypt_add_key_arg, key_id) != 44);
	BUILD_BUG_ON(offsetof(struct fscrypt_add_key_arg, __flags) != 76);
	BUILD_BUG_ON(offsetof(struct fscrypt_add_key_arg, raw) != 80);
	BUILD_BUG_ON(sizeof(struct fscrypt_remove_key_arg) != 64);
	BUILD_BUG_ON(sizeof(struct fscrypt_get_key_status_arg) != 128);
}

static int fscrypt_v1_key_spec(const struct fscrypt_key_specifier *spec)
{
	if (spec->__reserved)
		return -EINVAL;
	if (spec->type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER)
		return -EOPNOTSUPP;
	return spec->type == FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR ? 0 : -EINVAL;
}

int fscrypt_ioctl_add_key_v1(struct file *filp, void __user *_uarg)
{
	struct super_block *sb = file_inode(filp)->i_sb;
	struct fscrypt_add_key_arg __user *uarg = _uarg;
	struct fscrypt_add_key_arg arg;
	struct fscrypt_key secret = { };
	int err;

	fscrypt_v1_check_abi();
	if (!sb->s_cop)
		return -EOPNOTSUPP;
	if (copy_from_user(&arg, uarg, sizeof(arg)))
		return -EFAULT;
	err = fscrypt_v1_key_spec(&arg.key_spec);
	if (err)
		return err;
	if (memchr_inv(arg.__reserved, 0, sizeof(arg.__reserved)) ||
	    (arg.__flags & ~__FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED))
		return -EINVAL;
	if (arg.__flags & __FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED)
		return -EOPNOTSUPP;
	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;

	if (arg.key_id) {
		if (arg.raw_size)
			return -EINVAL;
		err = fscrypt_add_master_key_v1_by_id(sb,
				arg.key_spec.u.descriptor, arg.key_id);
	} else {
		if (arg.raw_size < FS_CRYPTO_BLOCK_SIZE ||
		    arg.raw_size > FS_MAX_KEY_SIZE ||
		    arg.raw_size % FS_CRYPTO_BLOCK_SIZE)
			return -EINVAL;
		secret.size = arg.raw_size;
		err = -EFAULT;
		if (copy_from_user(secret.raw, uarg->raw, secret.size))
			goto out;
		err = fscrypt_add_master_key_v1(sb, arg.key_spec.u.descriptor,
					       &secret);
	}
out:
	memzero_explicit(&secret, sizeof(secret));
	return err;
}

int fscrypt_ioctl_remove_key_v1(struct file *filp, void __user *_uarg)
{
	struct super_block *sb = file_inode(filp)->i_sb;
	struct fscrypt_remove_key_arg __user *uarg = _uarg;
	struct fscrypt_remove_key_arg arg;
	bool busy;
	int err;

	fscrypt_v1_check_abi();
	if (!sb->s_cop)
		return -EOPNOTSUPP;
	if (copy_from_user(&arg, uarg, sizeof(arg)))
		return -EFAULT;
	err = fscrypt_v1_key_spec(&arg.key_spec);
	if (err)
		return err;
	if (memchr_inv(arg.__reserved, 0, sizeof(arg.__reserved)))
		return -EINVAL;
	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	err = fscrypt_remove_master_key_v1(sb, arg.key_spec.u.descriptor, &busy);
	if (!err)
		err = put_user(busy ? FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY : 0,
			       &uarg->removal_status_flags);
	return err;
}

/* V1 has a single privileged owner, not v2's per-user claims. */
int fscrypt_ioctl_remove_key_all_users_v1(struct file *filp, void __user *uarg)
{
	return fscrypt_ioctl_remove_key_v1(filp, uarg);
}

int fscrypt_ioctl_get_key_status_v1(struct file *filp, void __user *uarg)
{
	struct super_block *sb = file_inode(filp)->i_sb;
	struct fscrypt_get_key_status_arg arg;
	enum fscrypt_v1_key_status status;
	int err;

	fscrypt_v1_check_abi();
	if (!sb->s_cop)
		return -EOPNOTSUPP;
	if (copy_from_user(&arg, uarg, sizeof(arg)))
		return -EFAULT;
	err = fscrypt_v1_key_spec(&arg.key_spec);
	if (err)
		return err;
	if (memchr_inv(arg.__reserved, 0, sizeof(arg.__reserved)))
		return -EINVAL;
	err = fscrypt_get_master_key_status_v1(sb, arg.key_spec.u.descriptor,
					      &status);
	if (err)
		return err;
	switch (status) {
	case FSCRYPT_V1_KEY_ABSENT:
		arg.status = FSCRYPT_KEY_STATUS_ABSENT;
		break;
	case FSCRYPT_V1_KEY_PRESENT:
		arg.status = FSCRYPT_KEY_STATUS_PRESENT;
		break;
	case FSCRYPT_V1_KEY_INCOMPLETELY_REMOVED:
		arg.status = FSCRYPT_KEY_STATUS_INCOMPLETELY_REMOVED;
		break;
	default:
		return -EINVAL;
	}
	/* V1 keys have no per-user claim status. */
	arg.status_flags = 0;
	arg.user_count = 0;
	memset(arg.__out_reserved, 0, sizeof(arg.__out_reserved));
	return copy_to_user(uarg, &arg, sizeof(arg)) ? -EFAULT : 0;
}
