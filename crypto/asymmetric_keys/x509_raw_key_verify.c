// SPDX-License-Identifier: GPL-2.0
/* Compare signatures using an already-held raw X.509 key reference. */
#include <linux/err.h>
#include <linux/module.h>
#include <crypto/public_key_raw.h>
#include <keys/asymmetric-raw-key.h>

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


MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Raw RSA signature comparison with a held X.509 key");
