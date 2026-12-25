// SPDX-License-Identifier: GPL-2.0
/*
 * Raw RSA verification of an embedded X.509 certificate.
 * This is not a certificate-chain or trusted-keyring decision.
 */
#include <linux/err.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <crypto/hash.h>
#include <crypto/sha.h>
#include <crypto/public_key_raw.h>
#include "x509_parser.h"

int x509_verify_signature_raw(const struct x509_certificate *issuer,
			      const struct x509_certificate *cert)
{
	struct public_key_raw_signature sig;
	struct crypto_shash *tfm;
	struct shash_desc *desc;
	u8 digest[HASH_MAX_DIGESTSIZE];
	const char *hash_name;
	unsigned int digest_size;
	int ret;

	if (!issuer || !cert || !issuer->raw_key || !issuer->raw_key_size ||
	    !cert->tbs || !cert->tbs_size || !cert->sig ||
	    cert->sig_size <= 1)
		return -EINVAL;
	if (issuer->pkey_algo != PKEY_ALGO_RSA ||
	    cert->sig_pkey_algo != PKEY_ALGO_RSA)
		return -ENOPKG;
	if (cert->tbs_size > UINT_MAX || cert->sig_size - 1 > UINT_MAX)
		return -EOVERFLOW;

	/* The legacy parser retains the BIT STRING unused-bits byte. */
	if (*(const u8 *)cert->sig != 0)
		return -EBADMSG;

	/* Only the RSA SIG combinations covered by the current manager. */
	switch (cert->sig_hash_algo) {
	case PKEY_HASH_SHA256:
		hash_name = "sha256";
		digest_size = SHA256_DIGEST_SIZE;
		break;
	case PKEY_HASH_SHA512:
		hash_name = "sha512";
		digest_size = SHA512_DIGEST_SIZE;
		break;
	default:
		return -ENOPKG;
	}

	tfm = crypto_alloc_shash(hash_name, 0, 0);
	if (IS_ERR(tfm))
		return PTR_ERR(tfm);
	if (crypto_shash_digestsize(tfm) != digest_size) {
		ret = -EINVAL;
		goto out_tfm;
	}

	desc = kmalloc(sizeof(*desc) + crypto_shash_descsize(tfm), GFP_KERNEL);
	if (!desc) {
		ret = -ENOMEM;
		goto out_tfm;
	}
	desc->tfm = tfm;
	desc->flags = CRYPTO_TFM_REQ_MAY_SLEEP;
	ret = crypto_shash_digest(desc, cert->tbs, cert->tbs_size, digest);
	kzfree(desc);
	if (ret)
		goto out_tfm;

	sig.s = (const u8 *)cert->sig + 1;
	sig.s_size = cert->sig_size - 1;
	sig.digest = digest;
	sig.digest_size = digest_size;
	sig.hash_algo = cert->sig_hash_algo;
	ret = public_key_verify_rsa_pkcs1_raw(issuer->raw_key,
					      issuer->raw_key_size, &sig);
out_tfm:
	crypto_free_shash(tfm);
	return ret;
}
EXPORT_SYMBOL_GPL(x509_verify_signature_raw);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Raw RSA verification of an embedded X.509 certificate");
