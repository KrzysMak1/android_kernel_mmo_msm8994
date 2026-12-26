// SPDX-License-Identifier: GPL-2.0
/*
 * Raw V2 fscrypt master-key identifier and default per-file KDF lower.
 * Based on Linux fscrypt keyring/key setup (Copyright 2019 Google LLC)
 * as maintained in Android common android12-5.10.
 *
 * Not connected to policy, inode, key ownership or user key management.
 */
#include <linux/fscrypt.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include "fscrypt_private.h"

int fscrypt_init_v2_secret(struct fscrypt_v2_secret *secret,
			  struct fscrypt_key *raw)
{
	unsigned int size = raw->size;
	int err = -EINVAL;

	BUILD_BUG_ON(FSCRYPT_V2_IDENTIFIER_SIZE != FSCRYPT_KEY_IDENTIFIER_SIZE);
	BUILD_BUG_ON(FS_MAX_KEY_SIZE != FSCRYPT_MAX_KEY_SIZE);
	if (WARN_ON(secret->hkdf.hmac_tfm || secret->size))
		goto out_wipe;
	if (size < FSCRYPT_V2_MIN_RAW_KEY_SIZE || size > FS_MAX_KEY_SIZE)
		goto out_wipe;

	err = fscrypt_init_hkdf(&secret->hkdf, raw->raw, size);
	if (err)
		goto out_wipe;
	/* The raw master key is no longer needed after HKDF Extract. */
	memzero_explicit(raw, sizeof(*raw));
	err = fscrypt_hkdf_expand(&secret->hkdf, HKDF_CONTEXT_KEY_IDENTIFIER,
				 NULL, 0, secret->identifier,
				 sizeof(secret->identifier));
	if (err) {
		fscrypt_destroy_hkdf(&secret->hkdf);
		memzero_explicit(secret->identifier, sizeof(secret->identifier));
		return err;
	}
	secret->size = size;
	return 0;

out_wipe:
	memzero_explicit(raw, sizeof(*raw));
	return err;
}

void fscrypt_destroy_v2_secret(struct fscrypt_v2_secret *secret)
{
	fscrypt_destroy_hkdf(&secret->hkdf);
	WRITE_ONCE(secret->size, 0);
	memzero_explicit(secret->identifier, sizeof(secret->identifier));
}

/*
 * This is only the ordinary V2 per-file branch (HKDF context 2, nonce).
 * The target already has these four cipher modes in its V1 implementation;
 * do not pretend to support V2 direct-key, IV_INO_LBLK, dirhash, wrapped
 * keys or other modes here. V2 enforces minimum master-key security
 * strength rather than the V1 requirement of the derived key length.
 */
int fscrypt_derive_v2_per_file_key(const struct fscrypt_v2_secret *secret,
				  u8 mode,
				  const u8 nonce[FS_KEY_DERIVATION_NONCE_SIZE],
				  struct fscrypt_v2_derived_key *derived)
{
	u8 expanded[FS_MAX_KEY_SIZE] __aligned(8);
	unsigned int keysize, strength;
	int err = -EINVAL;

	memzero_explicit(derived, sizeof(*derived));
	if (!secret->hkdf.hmac_tfm)
		return err;

	switch (mode) {
	case FS_ENCRYPTION_MODE_AES_256_XTS:
		keysize = FS_AES_256_XTS_KEY_SIZE;
		strength = 32;
		break;
	case FS_ENCRYPTION_MODE_AES_256_CTS:
		keysize = FS_AES_256_CTS_KEY_SIZE;
		strength = 32;
		break;
	case FS_ENCRYPTION_MODE_AES_128_CBC:
		keysize = FS_AES_128_CBC_KEY_SIZE;
		strength = 16;
		break;
	case FS_ENCRYPTION_MODE_AES_128_CTS:
		keysize = FS_AES_128_CTS_KEY_SIZE;
		strength = 16;
		break;
	default:
		return -EOPNOTSUPP;
	}
	if (secret->size < strength)
		return -ENOKEY;
	err = fscrypt_hkdf_expand(&secret->hkdf,
				 HKDF_CONTEXT_PER_FILE_ENC_KEY,
				 nonce, FS_KEY_DERIVATION_NONCE_SIZE,
				 expanded, keysize);
	if (!err) {
		memcpy(derived->raw, expanded, keysize);
		derived->size = keysize;
	}
	memzero_explicit(expanded, sizeof(expanded));
	return err;
}
