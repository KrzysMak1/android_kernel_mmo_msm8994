/*
 * Raw detached CMS signature comparison, adapted from the digest and
 * certificate-identity operations in Linux v4.14 PKCS#7 verification.
 *
 * Copyright (C) 2012 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public Licence
 * as published by the Free Software Foundation; either version
 * 2 of the Licence, or (at your option) any later version.
 */
#include <linux/kernel.h>
#include <linux/err.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/asn1.h>
#include <crypto/algapi.h>
#include <crypto/hash.h>
#include <crypto/sha.h>
#include <crypto/public_key_raw.h>
#include <keys/asymmetric-type.h>
#include "pkcs7_raw_parser.h"

/*
 * Select exactly one embedded certificate by the signer's binary identity.
 * This is only the input key for signature comparison: no chain, policy,
 * validity, revocation, keyring lookup, or fallback is performed here.
 */
static const struct x509_certificate *
pkcs7_raw_find_signer(const struct pkcs7_raw_message *msg,
		     const struct pkcs7_raw_signed_info *sinfo)
{
	const struct x509_certificate *cert, *match = NULL;
	const struct asymmetric_key_id *id;

	if (!sinfo->id || (sinfo->version != 1 && sinfo->version != 3))
		return ERR_PTR(-EINVAL);

	for (cert = msg->certs; cert; cert = cert->next) {
		id = sinfo->version == 1 ? cert->raw_id : cert->raw_skid;
		if (!asymmetric_key_id_same(id, sinfo->id))
			continue;
		if (match)
			return ERR_PTR(-EKEYREJECTED);
		match = cert;
	}

	if (!match)
		return ERR_PTR(-ENOKEY);
	if (match->pkey_algo != PKEY_ALGO_RSA ||
	    sinfo->pkey_algo != OID_rsaEncryption)
		return ERR_PTR(-ENOPKG);
	if (!match->raw_key || !match->raw_key_size)
		return ERR_PTR(-ENOKEY);
	return match;
}

static int pkcs7_raw_compare_signature(const struct pkcs7_raw_signed_info *sinfo,
				       const struct x509_certificate *cert,
				       const void *data, size_t datalen)
{
	struct public_key_raw_signature sig;
	struct crypto_shash *tfm;
	struct shash_desc *desc;
	u8 digest[HASH_MAX_DIGESTSIZE];
	const char *hash_name;
	unsigned int digest_size;
	u8 tag = ASN1_CONS_BIT | ASN1_SET;
	int ret;

	if (!sinfo->signature || !sinfo->signature_size)
		return -EINVAL;
	if (datalen > UINT_MAX || sinfo->signature_size > UINT_MAX ||
	    sinfo->authattrs_len > UINT_MAX)
		return -EOVERFLOW;

	switch (sinfo->digest_algo) {
	case OID_sha256:
		hash_name = "sha256";
		digest_size = SHA256_DIGEST_SIZE;
		sig.hash_algo = PKEY_HASH_SHA256;
		break;
	case OID_sha512:
		hash_name = "sha512";
		digest_size = SHA512_DIGEST_SIZE;
		sig.hash_algo = PKEY_HASH_SHA512;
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

	/* Always digest the exact detached content supplied by the caller. */
	ret = crypto_shash_digest(desc, data ?: "", datalen, digest);
	if (ret)
		goto out_desc;

	if (sinfo->authattrs) {
		/* Bind the signed messageDigest attribute to the content before
		 * digesting authenticatedAttributes, as required by CMS.
		 */
		if (!sinfo->msgdigest || sinfo->msgdigest_len != digest_size ||
		    !sinfo->authattrs_len) {
			ret = -EBADMSG;
			goto out_desc;
		}
		if (crypto_memneq(digest, sinfo->msgdigest, digest_size)) {
			ret = -EKEYREJECTED;
			goto out_desc;
		}

		/* The parser retained the original encoded length and value
		 * without the CONT.0 tag. Feed the universal SET OF tag first;
		 * never alter the original borrowed message.
		 */
		ret = crypto_shash_init(desc);
		if (ret)
			goto out_desc;
		ret = crypto_shash_update(desc, &tag, 1);
		if (ret)
			goto out_desc;
		ret = crypto_shash_finup(desc, sinfo->authattrs,
					 sinfo->authattrs_len, digest);
		if (ret)
			goto out_desc;
	}

	sig.s = sinfo->signature;
	sig.s_size = sinfo->signature_size;
	sig.digest = digest;
	sig.digest_size = digest_size;
	ret = public_key_verify_rsa_pkcs1_raw(cert->raw_key,
					      cert->raw_key_size, &sig);
out_desc:
	kzfree(desc);
out_tfm:
	crypto_free_shash(tfm);
	return ret;
}

/*
 * All signerInfos must compare successfully, each against its own uniquely
 * identified embedded RSA key. No signer cache or message mutation.
 * Successful comparison is deliberately not certificate or key trust.
 */
int pkcs7_raw_verify_detached_signatures(const struct pkcs7_raw_message *msg,
				       const void *data, size_t datalen)
{
	const struct pkcs7_raw_signed_info *sinfo;
	const struct x509_certificate *cert;
	int ret;

	if (!msg || !msg->signed_infos || msg->data ||
	    msg->data_len || msg->data_hdrlen || msg->data_type != OID_data ||
	    (!data && datalen))
		return -EINVAL;
	for (sinfo = msg->signed_infos; sinfo; sinfo = sinfo->next) {
		if (!!sinfo->authattrs != msg->have_authattrs ||
		    sinfo->version != msg->version)
			return -EINVAL;
		if (!sinfo->authattrs && (sinfo->authattrs_len ||
					 sinfo->msgdigest || sinfo->msgdigest_len))
			return -EINVAL;
		cert = pkcs7_raw_find_signer(msg, sinfo);
		if (IS_ERR(cert))
			return PTR_ERR(cert);
		ret = pkcs7_raw_compare_signature(sinfo, cert, data, datalen);
		if (ret)
			return ret;
	}

	return 0;
}
EXPORT_SYMBOL_GPL(pkcs7_raw_verify_detached_signatures);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Raw detached CMS signature comparison without key trust");
