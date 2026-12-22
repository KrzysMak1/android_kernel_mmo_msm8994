/*
 * linux/fs/ext4/crypto_hkdf.c
 *
 * HKDF-SHA512 (RFC 5869) as fscrypt uses it for v2 encryption policies: no
 * salt, and info = "fscrypt\0" || context byte || caller data.
 *
 * Backport of fs/crypto/hkdf.c (Eric Biggers, Google), upstream c1144c9b8ad9.
 */

#include <crypto/hash.h>
#include <crypto/sha.h>
#include <linux/err.h>

#include "ext4.h"

/* Extract: returns an HMAC-SHA512 transform keyed with the PRK. */
struct crypto_shash *ext4_hkdf_init(const u8 *master_key, unsigned int size)
{
	static const u8 salt[SHA512_DIGEST_SIZE];
	u8 prk[SHA512_DIGEST_SIZE];
	struct crypto_shash *tfm;
	int err;

	tfm = crypto_alloc_shash("hmac(sha512)", 0, 0);
	if (IS_ERR(tfm))
		return tfm;
	if (crypto_shash_digestsize(tfm) != sizeof(prk)) {
		err = -EINVAL;
		goto fail;
	}
	err = crypto_shash_setkey(tfm, salt, sizeof(salt));
	if (err)
		goto fail;
	{
		SHASH_DESC_ON_STACK(desc, tfm);

		desc->tfm = tfm;
		desc->flags = 0;
		err = crypto_shash_digest(desc, master_key, size, prk);
		memzero_explicit(desc, sizeof(*desc) +
				 crypto_shash_descsize(tfm));
	}
	if (!err)
		err = crypto_shash_setkey(tfm, prk, sizeof(prk));
	memzero_explicit(prk, sizeof(prk));
	if (!err)
		return tfm;
fail:
	crypto_free_shash(tfm);
	return ERR_PTR(err);
}

/* Expand: T(n) = HMAC(PRK, T(n-1) || "fscrypt\0" || context || info || n) */
int ext4_hkdf_expand(struct crypto_shash *tfm, u8 context,
		     const u8 *info, unsigned int infolen,
		     u8 *okm, unsigned int okmlen)
{
	u8 prefix[9] = { 'f', 's', 'c', 'r', 'y', 'p', 't', '\0', context };
	u8 t[SHA512_DIGEST_SIZE];
	SHASH_DESC_ON_STACK(desc, tfm);
	unsigned int done = 0, n;
	u8 counter = 1;
	int err = 0;

	if (WARN_ON(okmlen > 255 * sizeof(t)))
		return -EINVAL;

	desc->tfm = tfm;
	desc->flags = 0;

	while (done < okmlen) {
		err = crypto_shash_init(desc);
		if (!err && done)
			err = crypto_shash_update(desc, t, sizeof(t));
		if (!err)
			err = crypto_shash_update(desc, prefix, sizeof(prefix));
		if (!err && infolen)
			err = crypto_shash_update(desc, info, infolen);
		if (!err)
			err = crypto_shash_update(desc, &counter, 1);
		if (!err)
			err = crypto_shash_final(desc, t);
		if (err)
			break;
		n = min_t(unsigned int, okmlen - done, sizeof(t));
		memcpy(okm + done, t, n);
		done += n;
		counter++;
	}
	if (err)
		memzero_explicit(okm, okmlen);
	memzero_explicit(t, sizeof(t));
	memzero_explicit(desc, sizeof(*desc) + crypto_shash_descsize(tfm));
	return err;
}
