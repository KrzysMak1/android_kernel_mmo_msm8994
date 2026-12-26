/* Verify the signature on a PKCS#7 message.
 *
 * Copyright (C) 2012 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public Licence
 * as published by the Free Software Foundation; either version
 * 2 of the Licence, or (at your option) any later version.
 */

#define pr_fmt(fmt) "PKCS7: "fmt
#include <linux/kernel.h>
#include <linux/export.h>
#include <linux/slab.h>
#include <linux/err.h>
#include <linux/asn1.h>
#include <crypto/hash.h>
#include <crypto/public_key.h>
#include <crypto/public_key_raw.h>
#include <keys/asymmetric-type.h>
#include <keys/asymmetric-raw-key.h>
#include <crypto/pkcs7_owned.h>
#include "pkcs7_parser.h"

/*
 * Digest the relevant parts of the PKCS#7 data
 */
int pkcs7_digest_signed_info(struct pkcs7_message *pkcs7,
			struct pkcs7_signed_info *sinfo)
{
	struct pkcs7_signature *sig = sinfo->sig;
	struct crypto_shash *tfm;
	struct shash_desc *desc;
	size_t desc_size;
	int ret;

	kenter(",%u,%s", sinfo->index, sinfo->sig->hash_algo);

	if (!sinfo->sig->hash_algo)
		return -ENOPKG;
	if (!pkcs7->data || pkcs7->data_len > UINT_MAX)
		return -EINVAL;
	if (sig->digest)
		return -EINVAL;

	/* Allocate the hashing algorithm we're going to need and find out how
	 * big the hash operational data will be.
	 */
	tfm = crypto_alloc_shash(sinfo->sig->hash_algo, 0, 0);
	if (IS_ERR(tfm))
		return (PTR_ERR(tfm) == -ENOENT) ? -ENOPKG : PTR_ERR(tfm);

	if (crypto_shash_digestsize(tfm) > U8_MAX ||
	    crypto_shash_descsize(tfm) > SIZE_MAX - sizeof(*desc)) {
		ret = -EOVERFLOW;
		goto error_no_desc;
	}
	desc_size = crypto_shash_descsize(tfm) + sizeof(*desc);
	sig->digest_size = crypto_shash_digestsize(tfm);

	ret = -ENOMEM;
	sig->digest = kmalloc(sig->digest_size, GFP_KERNEL);
	if (!sig->digest)
		goto error_no_desc;

	desc = kzalloc(desc_size, GFP_KERNEL);
	if (!desc)
		goto error_no_desc;

	desc->tfm   = tfm;
	desc->flags = CRYPTO_TFM_REQ_MAY_SLEEP;

	/* Digest the message [RFC2315 9.3] */
	ret = crypto_shash_init(desc);
	if (ret < 0)
		goto error;
	ret = crypto_shash_finup(desc, pkcs7->data, pkcs7->data_len,
				 sig->digest);
	if (ret < 0)
		goto error;
	pr_devel("MsgDigest = [%*ph]\n", 8, sig->digest);

	/* However, if there are authenticated attributes, there must be a
	 * message digest attribute amongst them which corresponds to the
	 * digest we just calculated.
	 */
	if (sinfo->authattrs) {
		u8 tag;

		if (!sinfo->msgdigest) {
			pr_warn("Sig %u: No messageDigest\n", sinfo->index);
			ret = -EKEYREJECTED;
			goto error;
		}

		if (sinfo->msgdigest_len != sig->digest_size) {
			pr_debug("Sig %u: Invalid digest size (%u)\n",
				 sinfo->index, sinfo->msgdigest_len);
			ret = -EBADMSG;
			goto error;
		}

		if (memcmp(sig->digest, sinfo->msgdigest,
			   sinfo->msgdigest_len) != 0) {
			pr_debug("Sig %u: Message digest doesn't match\n",
				 sinfo->index);
			ret = -EKEYREJECTED;
			goto error;
		}

		/* We then calculate anew, using the authenticated attributes
		 * as the contents of the digest instead.  Note that we need to
		 * convert the attributes from a CONT.0 into a SET before we
		 * hash it.
		 */
		memset(sig->digest, 0, sig->digest_size);

		ret = crypto_shash_init(desc);
		if (ret < 0)
			goto error;
		tag = ASN1_CONS_BIT | ASN1_SET;
		ret = crypto_shash_update(desc, &tag, 1);
		if (ret < 0)
			goto error;
		ret = crypto_shash_finup(desc, sinfo->authattrs,
					 sinfo->authattrs_len, sig->digest);
		if (ret < 0)
			goto error;
		pr_devel("AADigest = [%*ph]\n", 8, sig->digest);
	}

error:
	kfree(desc);
error_no_desc:
	if (ret) {
		kfree(sig->digest);
		sig->digest = NULL;
		sig->digest_size = 0;
	}
	crypto_free_shash(tfm);
	kleave(" = %d", ret);
	return ret;
}

/* Canonical content/attribute policy. This is not a trust decision. */
int pkcs7_validate_usage(const struct pkcs7_message *pkcs7,
			 enum key_being_used_for usage)
{
	switch (usage) {
	case VERIFYING_MODULE_SIGNATURE:
		if (pkcs7->data_type != OID_data) {
			pr_warn("Invalid module sig (not pkcs7-data)\n");
			return -EKEYREJECTED;
		}
		if (pkcs7->have_authattrs) {
			pr_warn("Invalid module sig (has authattrs)\n");
			return -EKEYREJECTED;
		}
		break;
	case VERIFYING_FIRMWARE_SIGNATURE:
		if (pkcs7->data_type != OID_data) {
			pr_warn("Invalid firmware sig (not pkcs7-data)\n");
			return -EKEYREJECTED;
		}
		if (!pkcs7->have_authattrs) {
			pr_warn("Invalid firmware sig (missing authattrs)\n");
			return -EKEYREJECTED;
		}
		break;
	case VERIFYING_KEXEC_PE_SIGNATURE:
		if (pkcs7->data_type != OID_msIndirectData) {
			pr_warn("Invalid kexec sig (not Authenticode)\n");
			return -EKEYREJECTED;
		}
		/* Authattr presence checked in parser */
		break;
	case VERIFYING_UNSPECIFIED_SIGNATURE:
		if (pkcs7->data_type != OID_data) {
			pr_warn("Invalid unspecified sig (not pkcs7-data)\n");
			return -EKEYREJECTED;
		}
		break;
	default:
		return -EINVAL;
	}

	return 0;
}

/*
 * Canonical internal certificate matching and mathematical chain walk,
 * adapted to the old MPI/X509 payload ABI. This deliberately does not
 * establish trust, check policy or authorize any content.
 */
int pkcs7_compare_embedded_signer(struct pkcs7_message *pkcs7,
				  struct pkcs7_signed_info *sinfo)
{
	struct pkcs7_x509 *p, *x509 = NULL;
	struct x509_certificate *cert;
	struct public_key_raw_signature sig;
	int ret;

	if (!sinfo->sig->digest || !sinfo->sig->auth_ids[0])
		return -EINVAL;
	for (p = pkcs7->certs; p; p = p->next) {
		const struct asymmetric_key_id *id;

		id = sinfo->version == 3 ? p->cert->raw_skid : p->cert->raw_id;
		if (!asymmetric_key_id_same(id, sinfo->sig->auth_ids[0]))
			continue;
		if (x509)
			return -EKEYREJECTED;
		x509 = p;
	}
	if (!x509)
		return -ENOKEY; /* Caller must find genuine trusted signer. */
	sinfo->signer = x509; /* identity only; not a verified signature */
	cert = x509->cert;
	if (cert->pkey_algo != PKEY_ALGO_RSA ||
	    strcmp(sinfo->sig->pkey_algo, "rsa"))
		return -ENOPKG;
	if (!strcmp(sinfo->sig->hash_algo, "sha256"))
		sig.hash_algo = PKEY_HASH_SHA256;
	else if (!strcmp(sinfo->sig->hash_algo, "sha512"))
		sig.hash_algo = PKEY_HASH_SHA512;
	else
		return -ENOPKG;
	if (test_bit(sinfo_has_signing_time, &sinfo->aa_set) &&
	    (cert->raw_usage.validity != X509_RAW_EXTENSION_PARSED ||
	     sinfo->signing_time < cert->raw_usage.not_before ||
	     sinfo->signing_time > cert->raw_usage.not_after))
		return -EKEYREJECTED;
	sig.s = sinfo->sig->s;
	sig.s_size = sinfo->sig->s_size;
	sig.digest = sinfo->sig->digest;
	sig.digest_size = sinfo->sig->digest_size;
	ret = public_key_verify_rsa_pkcs1_raw(cert->raw_key,
					      cert->raw_key_size, &sig);
	return ret;
}

/* Return only an internally compared path; external trust is still required. */
int pkcs7_compare_embedded_chain(struct pkcs7_message *pkcs7,
				 struct pkcs7_signed_info *sinfo)
{
	struct pkcs7_x509 *x509 = sinfo->signer, *p, *issuer;
	const struct x509_certificate *cert;
	int ret;

	if (!x509)
		return -ENOKEY;
	for (p = pkcs7->certs; p; p = p->next) {
		p->seen = false;
	}
	for (;;) {
		cert = x509->cert;
		x509->seen = true;
		x509->signer = NULL;
		if (x509->blacklisted) {
			sinfo->blacklisted = true;
			return 0;
		}
		issuer = NULL;
		for (p = pkcs7->certs; p; p = p->next) {
			const struct x509_certificate *candidate = p->cert;

			if (cert->raw_auth_id) {
				if (!asymmetric_key_id_same(cert->raw_auth_id,
							    candidate->raw_id))
					continue;
			} else if (cert->raw_auth_skid) {
				if (!asymmetric_key_id_same(cert->raw_auth_skid,
							    candidate->raw_skid))
					continue;
			} else {
				/* No AKID: only verify self-issued certificate math;
				 * leave all other issuer selection to actual trust. */
				if (p != x509 || !cert->raw_subject_name ||
				    cert->raw_subject_name_size != cert->raw_issuer_name_size ||
				    !cert->raw_issuer_name ||
				    memcmp(cert->raw_subject_name, cert->raw_issuer_name,
					   cert->raw_subject_name_size))
					continue;
			}
			if (issuer)
				return -EKEYREJECTED;
			issuer = p;
		}
		if (!issuer)
			return 0; /* chain may continue in explicit trusted ring */
		if (issuer != x509 && issuer->seen)
			return -EKEYREJECTED;
		if (!cert->raw_auth_id && !cert->raw_auth_skid)
			ret = x509_verify_signature_raw(cert, cert);
		else
			ret = x509_raw_verify_issuer(issuer->cert, cert);
		if (ret)
			return ret;
		x509->signer = issuer;
		if (x509 == issuer)
			return 0; /* self signature is not an anchor */
		x509 = issuer;
		might_sleep();
	}
}

/*
 * Canonical internal verification orchestration. This does not select trust,
 * and is never a successful public signature verification by itself.
 */
int pkcs7_verify_internal(struct pkcs7_message *pkcs7,
			 enum key_being_used_for usage)
{
	struct pkcs7_signed_info *sinfo;
	struct pkcs7_x509 *cert;
	int actual_ret = -ENOPKG;
	int ret;

	ret = pkcs7_validate_usage(pkcs7, usage);
	if (ret)
		return ret;

	/* Actual donor certificate TBS denylist. Do not trust a parsed
	 * certificate or allow a fallback when policy cannot be established. */
	for (cert = pkcs7->certs; cert; cert = cert->next) {
		ret = x509_check_tbs_blacklist(cert->cert);
		if (ret == -EKEYREJECTED)
			cert->blacklisted = true;
		else if (ret)
			return ret;
	}

	for (sinfo = pkcs7->signed_infos; sinfo; sinfo = sinfo->next) {
		ret = pkcs7_digest_signed_info(pkcs7, sinfo);
		if (!ret) {
			ret = pkcs7_compare_embedded_signer(pkcs7, sinfo);
			if (ret == -ENOKEY && !sinfo->signer)
				ret = 0; /* Omitted certificate: genuine external trust needed. */
			else if (!ret)
				ret = pkcs7_compare_embedded_chain(pkcs7, sinfo);
		}
		if (sinfo->blacklisted) {
			if (actual_ret == -ENOPKG)
				actual_ret = -EKEYREJECTED;
			continue;
		}
		if (ret == -ENOPKG) {
			sinfo->unsupported_crypto = true;
			continue;
		}
		if (ret)
			return ret;
		actual_ret = 0;
	}
	return actual_ret;
}

/**
 * pkcs7_supply_detached_data - Supply the data needed to verify a PKCS#7 message
 * @pkcs7: The PKCS#7 message
 * @data: The data to be verified
 * @datalen: The amount of data
 *
 * Supply the detached data needed to verify a PKCS#7 message.  Note that no
 * attempt to retain/pin the data is made.  That is left to the caller.  The
 * data will not be modified by pkcs7_verify() and will not be freed when the
 * PKCS#7 message is freed.
 *
 * Returns -EINVAL if data is already supplied in the message, 0 otherwise.
 */
int pkcs7_supply_detached_data(struct pkcs7_message *pkcs7,
			       const void *data, size_t datalen)
{
	if (pkcs7->data || !data) {
		pr_debug("Data already supplied\n");
		return -EINVAL;
	}
	pkcs7->data = data;
	pkcs7->data_len = datalen;
	return 0;
}
