/* X.509 certificate parser internal definitions
 *
 * Copyright (C) 2012 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public Licence
 * as published by the Free Software Foundation; either version
 * 2 of the Licence, or (at your option) any later version.
 */

#include <crypto/public_key.h>
#include <keys/x509-raw-usage.h>

struct asymmetric_key_id;
int x509_decode_time_scalar(u64 *time, unsigned char tag,
			     const void *value, size_t vlen);

struct x509_certificate {
	struct x509_certificate *next;
	struct public_key *pub;			/* Public key details */
	char		*issuer;		/* Name of certificate issuer */
	char		*subject;		/* Name of certificate subject */
	char		*fingerprint;		/* Key fingerprint as hex */
	char		*authority;		/* Authority key fingerprint as hex */
	struct tm	valid_from;
	struct tm	valid_to;
	enum pkey_algo	pkey_algo : 8;		/* Public key algorithm */
	enum pkey_algo	sig_pkey_algo : 8;	/* Signature public key algorithm */
	enum pkey_hash_algo sig_hash_algo : 8;	/* Signature hash algorithm */
	const void	*tbs;			/* Signed data */
	size_t		tbs_size;		/* Size of signed data */
	const void	*sig;			/* Signature data */
	size_t		sig_size;		/* Size of sigature */
	u8		*raw_key;		/* Owned RSAPublicKey DER, optional */
	unsigned int	raw_key_size;
	struct asymmetric_key_id *raw_id;	/* Owned issuer/serial ID */
	struct asymmetric_key_id *raw_skid;	/* Owned optional SKID */
	struct asymmetric_key_id *raw_auth_id;	/* Owned optional AKID issuer/serial */
	struct asymmetric_key_id *raw_auth_skid; /* Owned optional AKID key ID */
	const void *raw_issuer_name;	/* Borrowed Name value */
	size_t raw_issuer_name_size;
	const void *raw_subject_name;	/* Borrowed Name value */
	size_t raw_subject_name_size;
	struct x509_raw_usage_evidence raw_usage;
};

/*
 * x509_cert_parser.c
 */
extern void x509_free_certificate(struct x509_certificate *cert);
extern struct x509_certificate *x509_cert_parse(const void *data, size_t datalen);
/*
 * The raw DER copy and binary identities belong to the certificate until
 * x509_free_certificate().  Authority IDs describe the optional AKID,
 * not certificate or key trust.  No authority ID is synthesized if absent.
 * TBS, signature and raw Name pointers borrow the original input; keep it alive
 * for as long as those pointers are used.
 */
extern struct x509_certificate *x509_cert_parse_with_raw(const void *data,
							size_t datalen);

/*
 * Verify the signature of a successfully parsed certificate against the
 * supplied issuer's owned RSA DER. Keep the cert's original TBS/signature
 * input alive until return. This does not establish certificate or key trust.
 */
int x509_verify_signature_raw(const struct x509_certificate *issuer,
			      const struct x509_certificate *cert);

/*
 * Check one explicitly supplied issuer relationship: exact encoded Name
 * values, every supplied binary AKID, and the actual certificate signature.
 * This is a conservative structural/cryptographic edge only.  It does not
 * select trust, validate a path or enforce CA/usage/validity policy.
 * Both original certificate inputs must remain alive through this call.
 */
int x509_raw_verify_issuer(const struct x509_certificate *issuer,
			   const struct x509_certificate *cert);
