// SPDX-License-Identifier: GPL-2.0
/* Compare signatures using an already-held raw X.509 key reference. */
#include <linux/err.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <crypto/hash.h>
#include <crypto/sha.h>
#include <crypto/public_key_raw.h>
#include <keys/asymmetric-raw-key.h>
#include "x509_parser.h"

int x509_raw_key_verify_signature(const struct x509_raw_key_view *view,
				  const struct public_key_raw_signature *sig)
{
	struct x509_raw_key_view fresh = { 0 };
	int ret;

	if (!view || !view->key_ref || !sig)
		return -EINVAL;
	if (sig->hash_algo != PKEY_HASH_SHA256 &&
	    sig->hash_algo != PKEY_HASH_SHA512)
		return -ENOPKG;

	/* Revalidate the held ref and borrow the actual immutable payload. */
	ret = x509_raw_key_get(view->key_ref, &fresh);
	if (ret)
		return ret;
	ret = public_key_verify_rsa_pkcs1_raw(fresh.rsa_der,
					      fresh.rsa_der_size, sig);
	x509_raw_key_put(&fresh);
	return ret;
}
EXPORT_SYMBOL_GPL(x509_raw_key_verify_signature);

int x509_raw_key_verify_sealed_direct(key_ref_t keyring,
			     enum x509_raw_key_id_type type,
			     const struct asymmetric_key_id *id,
			     const struct public_key_raw_signature *sig)
{
	struct x509_raw_key_view first = { 0 }, last = { 0 };
	int ret;

	ret = x509_raw_key_lookup_sealed_direct(keyring, type, id, &first);
	if (ret)
		return ret;
	ret = x509_raw_key_verify_signature(&first, sig);
	if (!ret) {
		/* Membership may be removed while the crypto operation sleeps.
		 * Lookup again with the same ring and identity; keep the first
		 * key pinned to require the very same held member. */
		ret = x509_raw_key_lookup_sealed_direct(keyring, type, id, &last);
		if (!ret && first.key_ref != last.key_ref)
			ret = -EKEYREJECTED;
	}
	x509_raw_key_put(&last);
	x509_raw_key_put(&first);
	return ret;
}
EXPORT_SYMBOL_GPL(x509_raw_key_verify_sealed_direct);


/*
 * Compare a parsed certificate against a direct member of the explicitly
 * supplied ring, not an internally selected trust source.
 */
int x509_raw_verify_sealed_issuer(key_ref_t keyring,
				  const struct x509_certificate *cert)
{
	struct x509_raw_key_view first = { 0 }, last = { 0 };
	struct public_key_raw_signature sig;
	const struct asymmetric_key_id *id;
	enum x509_raw_key_id_type type;
	struct crypto_shash *tfm;
	struct shash_desc *desc;
	u8 digest[HASH_MAX_DIGESTSIZE];
	const char *hash_name;
	unsigned int digest_size;
	int ret;

	if (!cert || !cert->raw_issuer_name || !cert->raw_issuer_name_size ||
	    !cert->tbs || !cert->tbs_size || !cert->sig || cert->sig_size <= 1)
		return -EINVAL;
	if (cert->sig_pkey_algo != PKEY_ALGO_RSA)
		return -ENOPKG;
	if (cert->tbs_size > UINT_MAX || cert->sig_size - 1 > UINT_MAX)
		return -EOVERFLOW;
	if (*(const u8 *)cert->sig != 0)
		return -EBADMSG;

	/* All represented AKIDs must match.  Pick one exact lookup identity;
	 * never retry using another identity if that lookup fails. */
	if (cert->raw_auth_id) {
		id = cert->raw_auth_id;
		type = X509_RAW_KEY_ISSUER_SERIAL;
	} else if (cert->raw_auth_skid) {
		id = cert->raw_auth_skid;
		type = X509_RAW_KEY_SKID;
	} else {
		return -ENOKEY;
	}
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

	ret = x509_raw_key_lookup_sealed_direct(keyring, type, id, &first);
	if (ret)
		return ret;
	ret = -EKEYREJECTED;
	if (!first.subject_name ||
	    first.subject_name_size != cert->raw_issuer_name_size ||
	    memcmp(first.subject_name, cert->raw_issuer_name,
		   first.subject_name_size) ||
	    (cert->raw_auth_id &&
	     !asymmetric_key_id_same(cert->raw_auth_id, first.id)) ||
	    (cert->raw_auth_skid &&
	     !asymmetric_key_id_same(cert->raw_auth_skid, first.skid)))
		goto out_first;

	tfm = crypto_alloc_shash(hash_name, 0, 0);
	if (IS_ERR(tfm)) {
		ret = PTR_ERR(tfm);
		goto out_first;
	}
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
	ret = x509_raw_key_verify_signature(&first, &sig);
	if (!ret) {
		/* The immutable identity is pinned with first across crypto.
		 * Reacquire the same direct member before returning success. */
		ret = x509_raw_key_lookup_sealed_direct(keyring, type, id, &last);
		if (!ret && first.key_ref != last.key_ref)
			ret = -EKEYREJECTED;
	}
	x509_raw_key_put(&last);
out_tfm:
	crypto_free_shash(tfm);
out_first:
	x509_raw_key_put(&first);
	return ret;
}
EXPORT_SYMBOL_GPL(x509_raw_verify_sealed_issuer);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Raw RSA signature comparison with a held X.509 key");
