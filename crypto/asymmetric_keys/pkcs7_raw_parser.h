/*
 * Raw PKCS#7/CMS parser internal data, based on the Linux v4.14
 * PKCS#7 parser by David Howells.
 *
 * Copyright (C) 2012 Red Hat, Inc. All Rights Reserved.
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public Licence
 * as published by the Free Software Foundation; either version
 * 2 of the Licence, or (at your option) any later version.
 */
#ifndef _PKCS7_RAW_PARSER_H
#define _PKCS7_RAW_PARSER_H

#include <linux/oid_registry.h>
#include "x509_parser.h"

struct pkcs7_raw_signed_info {
	struct pkcs7_raw_signed_info *next;
	unsigned int version;
	enum OID digest_algo;
	enum OID pkey_algo;
	struct asymmetric_key_id *id;	/* Owned, no matching or trust */
	u8 *signature;			/* Owned signature octets */
	size_t signature_size;

	/* All pointers below borrow the original encoded message.
	 * authattrs excludes the original CONT 0 tag, but includes the
	 * encoded length, as in the canonical PKCS#7 parser.
	 */
	const void *authattrs;
	size_t authattrs_len;
	const void *msgdigest;
	size_t msgdigest_len;
	const void *signing_time;
	size_t signing_time_len;
	unsigned char signing_time_tag;
	unsigned int aa_set;
};

struct pkcs7_raw_message {
	struct x509_certificate *certs;	/* Owned records, borrowed TBS/sig */
	struct pkcs7_raw_signed_info *signed_infos;
	unsigned int version;
	enum OID data_type;
	bool have_authattrs;
	const void *data;		/* Borrowed, NULL for detached */
	size_t data_len;
	size_t data_hdrlen;
};

/*
 * Parse the ordinary detached RSA/SHA256/SHA512 CMS Data profile without verifying.
 * The caller must retain input while any borrowed fields are used.
 * This API supplies neither signer selection nor verification or key trust.
 */
struct pkcs7_raw_message *pkcs7_raw_parse_message(const void *data, size_t datalen);
void pkcs7_raw_free_message(struct pkcs7_raw_message *msg);

/*
 * Compare every signature with its uniquely identified embedded RSA key,
 * over the caller supplied detached content.  The caller must retain the
 * original encoded message and detached content unchanged until return.
 * A zero result is a cryptographic comparison only: never a trust decision.
 */
int pkcs7_raw_verify_detached_signatures(const struct pkcs7_raw_message *msg,
				       const void *data, size_t datalen);

#endif
