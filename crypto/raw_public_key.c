// SPDX-License-Identifier: GPL-2.0
/*
 * Compatibility adapter for raw RSA signatures through the typed SIG API.
 * Keep the legacy MPI public-key subtype and signature API independent.
 */
#include <linux/err.h>
#include <linux/module.h>
#include <crypto/public_key_raw.h>
#include <crypto/sig.h>

int public_key_verify_rsa_pkcs1_raw(const void *key, unsigned int keylen,
				    const struct public_key_raw_signature *sig)
{
	struct crypto_sig *tfm;
	const char *alg;
	int ret;

	if (!key || !keylen || !sig || !sig->s || !sig->s_size ||
	    !sig->digest || !sig->digest_size)
		return -EINVAL;

	switch (sig->hash_algo) {
	case PKEY_HASH_SHA1:
		alg = "pkcs1(rsa,sha1)";
		break;
	case PKEY_HASH_SHA224:
		alg = "pkcs1(rsa,sha224)";
		break;
	case PKEY_HASH_SHA256:
		alg = "pkcs1(rsa,sha256)";
		break;
	case PKEY_HASH_SHA384:
		alg = "pkcs1(rsa,sha384)";
		break;
	case PKEY_HASH_SHA512:
		alg = "pkcs1(rsa,sha512)";
		break;
	default:
		return -ENOPKG;
	}

	tfm = crypto_alloc_sig(alg, 0, 0);
	if (IS_ERR(tfm))
		return PTR_ERR(tfm);

	ret = crypto_sig_set_pubkey(tfm, key, keylen);
	if (!ret)
		ret = crypto_sig_verify(tfm, sig->s, sig->s_size,
					sig->digest, sig->digest_size);
	crypto_free_sig(tfm);
	return ret;
}
EXPORT_SYMBOL_GPL(public_key_verify_rsa_pkcs1_raw);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Raw RSA PKCS#1 signature verification adapter");
