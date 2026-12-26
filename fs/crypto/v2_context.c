// SPDX-License-Identifier: GPL-2.0
/*
 * Dormant V2 policy/context layout conversion for the default per-file KDF.
 * Based on Linux fscrypt policy and context (Copyright 2019 Google LLC)
 * as maintained in Android common android12-5.10.
 *
 * No policy ioctl, inode context I/O or provider selection in this file.
 */
#include <linux/fscrypt.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include "fscrypt_private.h"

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
