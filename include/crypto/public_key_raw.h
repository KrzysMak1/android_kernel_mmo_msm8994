/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _CRYPTO_PUBLIC_KEY_RAW_H
#define _CRYPTO_PUBLIC_KEY_RAW_H

#include <linux/types.h>
#include <crypto/public_key.h>

/*
 * Raw, fixed-width RSA signature and precomputed digest.  Unlike the legacy
 * MPI signature object, the caller owns these byte buffers.  They must stay
 * valid and unchanged until the synchronous verification call returns.
 */
struct public_key_raw_signature {
	const u8 *s;
	const u8 *digest;
	unsigned int s_size;
	unsigned int digest_size;
	enum pkey_hash_algo hash_algo;
};

/*
 * Verify PKCS#1 v1.5 using a DER RSAPublicKey (modulus and exponent).
 * Key bytes are also borrowed for the duration of the call; no trust,
 * certificate-chain, key identity or content-hash policy is established here.
 * Lengths must be representable as unsigned int before calling.
 */
int public_key_verify_rsa_pkcs1_raw(const void *key, unsigned int keylen,
				    const struct public_key_raw_signature *sig);

#endif /* _CRYPTO_PUBLIC_KEY_RAW_H */
