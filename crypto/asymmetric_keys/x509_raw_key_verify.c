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

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Raw RSA signature comparison with a held X.509 key");
