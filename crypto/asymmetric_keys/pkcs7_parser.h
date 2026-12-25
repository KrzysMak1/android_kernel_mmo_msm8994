/* PKCS#7 crypto data parser internal definitions
 *
 * Copyright (C) 2012 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public Licence
 * as published by the Free Software Foundation; either version
 * 2 of the Licence, or (at your option) any later version.
 */

#include <linux/oid_registry.h>
#include <crypto/pkcs7.h>
#include "x509_parser.h"

#define kenter(FMT, ...) \
	pr_devel("==> %s("FMT")\n", __func__, ##__VA_ARGS__)
#define kleave(FMT, ...) \
	pr_devel("<== %s()"FMT"\n", __func__, ##__VA_ARGS__)

/*
 * Canonical signature ownership for PKCS#7 only. The shipping MPI
 * public_key_signature ABI remains unchanged.
 */
struct pkcs7_signature {
	struct asymmetric_key_id *auth_ids[2];
	u8 *s;
	unsigned int s_size;
	u8 *digest;
	u8 digest_size;
	const char *pkey_algo;
	const char *hash_algo;
};

/* Canonical per-message chain state must not modify legacy certificates. */
struct pkcs7_x509 {
	struct pkcs7_x509 *next;
	struct pkcs7_x509 *signer;
	struct x509_certificate *cert;
	unsigned int index;
	bool unsupported_key;
	bool unsupported_sig;
	bool blacklisted;
	bool self_signed;
	bool seen;
	bool verified;
};

struct pkcs7_signed_info {
	struct pkcs7_signed_info *next;
	struct pkcs7_x509 *signer; /* Signing certificate (in msg->certs) */
	unsigned	index;
	unsigned int version;
	bool		unsupported_crypto;	/* T if not usable due to missing crypto */
	bool		blacklisted;

	/* Message digest - the digest of the Content Data (or NULL) */
	const void	*msgdigest;
	unsigned	msgdigest_len;

	/* Authenticated Attribute data (or NULL) */
	unsigned	authattrs_len;
	const void	*authattrs;
	unsigned long	aa_set;
#define	sinfo_has_content_type		0
#define	sinfo_has_signing_time		1
#define	sinfo_has_message_digest	2
#define sinfo_has_smime_caps		3
#define	sinfo_has_ms_opus_info		4
#define	sinfo_has_ms_statement_type	5
	u64		signing_time; /* checked calendar scalar */

	/* Message signature.
	 *
	 * This contains the generated digest of _either_ the Content Data or
	 * the Authenticated Attributes [RFC2315 9.3].  If the latter, one of
	 * the attributes contains the digest of the the Content Data within
	 * it.
	 *
	 * THis also contains the issuing cert serial number and issuer's name
	 * [PKCS#7 or CMS ver 1] or issuing cert's SKID [CMS ver 3].
	 */
	struct pkcs7_signature *sig;
};

struct pkcs7_message {
	struct pkcs7_x509 *certs;	/* Certificate list */
	struct pkcs7_x509 *crl;	/* Revocation list */
	struct pkcs7_signed_info *signed_infos;
	u8		version;	/* Version of cert (1 -> PKCS#7 or CMS; 3 -> CMS) */
	bool		have_authattrs;	/* T if have authattrs */

	/* Content Data (or NULL) */
	enum OID	data_type;	/* Type of Data */
	size_t		data_len;	/* Length of Data */
	size_t		data_hdrlen;	/* Length of Data ASN.1 header */
	const void	*data;		/* Content Data (or 0) */
};

/* Internal canonical digest stage only, never establishes trust. */
int pkcs7_digest_signed_info(struct pkcs7_message *pkcs7,
			     struct pkcs7_signed_info *sinfo);
int pkcs7_compare_embedded_signer(struct pkcs7_message *pkcs7,
				  struct pkcs7_signed_info *sinfo);
int pkcs7_compare_embedded_chain(struct pkcs7_message *pkcs7,
				 struct pkcs7_signed_info *sinfo);
int pkcs7_validate_usage(const struct pkcs7_message *pkcs7,
			 enum key_being_used_for usage);
struct x509_raw_key_view;
int pkcs7_compare_held_signature(const struct x509_raw_key_view *view,
				 const struct pkcs7_signature *signature);
int pkcs7_compare_held_certificate(const struct x509_raw_key_view *view,
				    const struct x509_certificate *cert);
