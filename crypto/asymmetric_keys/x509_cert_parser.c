/* X.509 certificate parser
 *
 * Copyright (C) 2012 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public Licence
 * as published by the Free Software Foundation; either version
 * 2 of the Licence, or (at your option) any later version.
 */

#define pr_fmt(fmt) "X.509: "fmt
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/oid_registry.h>
#include <keys/asymmetric-type.h>
#include "public_key.h"
#include "x509_parser.h"
#include "x509-asn1.h"
#include "x509_rsakey-asn1.h"
#include "x509_akid-asn1.h"

struct x509_parse_context {
	struct x509_certificate	*cert;		/* Certificate being constructed */
	unsigned long	data;			/* Start of data */
	const void	*cert_start;		/* Start of cert content */
	const void	*key;			/* Key data */
	size_t		key_size;		/* Size of key data */
	bool		retain_raw;
	bool		extension_critical;
	bool		raw_akid_kid_seen;
	bool		raw_akid_names_seen;
	bool		raw_akid_name_seen;
	bool		raw_akid_serial_seen;
	bool		raw_akid_unrepresented;
	const void	*raw_serial;
	size_t		raw_serial_size;
	const void	*raw_issuer;
	size_t		raw_issuer_size;
	const void	*raw_skid;
	size_t		raw_skid_size;
	const void *raw_akid;
	size_t raw_akid_size;
	const void *akid_raw_issuer;
	size_t akid_raw_issuer_size;
	enum OID	last_oid;		/* Last OID encountered */
	enum OID	algo_oid;		/* Algorithm OID */
	unsigned char	nr_mpi;			/* Number of MPIs stored */
	u8		o_size;			/* Size of organizationName (O) */
	u8		cn_size;		/* Size of commonName (CN) */
	u8		email_size;		/* Size of emailAddress */
	u16		o_offset;		/* Offset of organizationName (O) */
	u16		cn_offset;		/* Offset of commonName (CN) */
	u16		email_offset;		/* Offset of emailAddress */
};

/*
 * Free an X.509 certificate
 */
void x509_free_certificate(struct x509_certificate *cert)
{
	if (cert) {
		public_key_destroy(cert->pub);
		kfree(cert->issuer);
		kfree(cert->subject);
		kfree(cert->fingerprint);
		kfree(cert->authority);
		kfree(cert->raw_id);
		kfree(cert->raw_skid);
		kfree(cert->raw_auth_id);
		kfree(cert->raw_auth_skid);
		kfree(cert->raw_key);
		kfree(cert);
	}
}
EXPORT_SYMBOL_GPL(x509_free_certificate);

/*
 * Parse an X.509 certificate, optionally retaining owned raw RSA key bytes.
 */
static struct x509_certificate *x509_cert_parse_common(const void *data,
					       size_t datalen, bool retain_raw)
{
	struct x509_certificate *cert;
	struct x509_parse_context *ctx;
	struct asymmetric_key_id *kid;
	long ret;

	ret = -ENOMEM;
	cert = kzalloc(sizeof(struct x509_certificate), GFP_KERNEL);
	if (!cert)
		goto error_no_cert;
	cert->pub = kzalloc(sizeof(struct public_key), GFP_KERNEL);
	if (!cert->pub)
		goto error_no_ctx;
	ctx = kzalloc(sizeof(struct x509_parse_context), GFP_KERNEL);
	if (!ctx)
		goto error_no_ctx;

	ctx->cert = cert;
	ctx->retain_raw = retain_raw;
	if (retain_raw) {
		cert->raw_usage.critical_extensions = X509_RAW_CRITICAL_REPRESENTED;
		cert->raw_usage.all_extensions = X509_RAW_EXTENSION_PARSED;
	}
	ctx->data = (unsigned long)data;

	/* Attempt to decode the certificate */
	ret = asn1_ber_decoder_exact(&x509_decoder, ctx, data, datalen);
	if (ret < 0)
		goto error_decode;

	/* Decode the public key */
	ret = asn1_ber_decoder_exact(&x509_rsakey_decoder, ctx,
			       ctx->key, ctx->key_size);
	if (ret < 0)
		goto error_decode;

	if (retain_raw) {
		if (ctx->raw_akid) {
			ret = asn1_ber_decoder_exact(&x509_akid_decoder, ctx,
					       ctx->raw_akid, ctx->raw_akid_size);
			if (ret < 0)
				goto error_decode;
		}
		/* Do not claim that a partially represented AKID is complete.
		 * This records the actual narrow represented identity forms only. */
		if (ctx->raw_akid) {
			if (ctx->raw_akid_unrepresented ||
			    ctx->raw_akid_names_seen != ctx->raw_akid_name_seen ||
			    ctx->raw_akid_names_seen != ctx->raw_akid_serial_seen ||
			    (!ctx->raw_akid_kid_seen && !ctx->raw_akid_names_seen) ||
			    (ctx->raw_akid_kid_seen && !cert->raw_auth_skid) ||
			    (ctx->raw_akid_names_seen && !cert->raw_auth_id)) {
				cert->raw_usage.authority_ids =
					X509_RAW_EXTENSION_UNREPRESENTED;
				cert->raw_usage.all_extensions =
					X509_RAW_EXTENSION_UNREPRESENTED;
			} else {
				cert->raw_usage.authority_ids =
					X509_RAW_EXTENSION_PARSED;
			}
		}
		if (cert->raw_usage.critical_extensions !=
		    X509_RAW_CRITICAL_REPRESENTED)
			cert->raw_usage.all_extensions =
				X509_RAW_EXTENSION_UNREPRESENTED;

		/* Both actual time callbacks must supply represented UTC scalars. */
		if (cert->raw_usage.not_before && cert->raw_usage.not_after &&
		    cert->raw_usage.not_before <= cert->raw_usage.not_after) {
			cert->raw_usage.validity = X509_RAW_EXTENSION_PARSED;
		} else {
			cert->raw_usage.validity = X509_RAW_EXTENSION_UNREPRESENTED;
			cert->raw_usage.not_before = 0;
			cert->raw_usage.not_after = 0;
		}
		if (ctx->key_size > UINT_MAX) {
			ret = -EOVERFLOW;
			goto error_decode;
		}
		cert->raw_key = kmemdup(ctx->key, ctx->key_size, GFP_KERNEL);
		if (!cert->raw_key) {
			ret = -ENOMEM;
			goto error_decode;
		}
		cert->raw_key_size = ctx->key_size;

		/* Match the canonical PKCS#7 issuerAndSerialNumber ID:
		 * INTEGER value followed by Name value, without ASN.1 headers.
		 */
		kid = asymmetric_key_generate_id(ctx->raw_serial,
						 ctx->raw_serial_size,
						 ctx->raw_issuer,
						 ctx->raw_issuer_size);
		if (IS_ERR(kid)) {
			ret = PTR_ERR(kid);
			goto error_decode;
		}
		cert->raw_id = kid;
		if (ctx->raw_skid) {
			kid = asymmetric_key_generate_id(ctx->raw_skid,
							 ctx->raw_skid_size, "", 0);
			if (IS_ERR(kid)) {
				ret = PTR_ERR(kid);
				goto error_decode;
			}
			cert->raw_skid = kid;
		}
	}

	kfree(ctx);
	return cert;

error_decode:
	kfree(ctx);
error_no_ctx:
	x509_free_certificate(cert);
error_no_cert:
	return ERR_PTR(ret);
}

struct x509_certificate *x509_cert_parse(const void *data, size_t datalen)
{
	return x509_cert_parse_common(data, datalen, false);
}

struct x509_certificate *x509_cert_parse_with_raw(const void *data,
						 size_t datalen)
{
	return x509_cert_parse_common(data, datalen, true);
}
EXPORT_SYMBOL_GPL(x509_cert_parse_with_raw);

/*
 * Note an OID when we find one for later processing when we know how
 * to interpret it.
 */
int x509_note_OID(void *context, size_t hdrlen,
	     unsigned char tag,
	     const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;

	ctx->last_oid = look_up_OID(value, vlen);
	if (ctx->last_oid == OID__NR) {
		char buffer[50];
		sprint_oid(value, vlen, buffer, sizeof(buffer));
		pr_debug("Unknown OID: [%lu] %s\n",
			 (unsigned long)value - ctx->data, buffer);
	}
	return 0;
}

/* Each Extension starts with its OID; DEFAULT critical is false. */
int x509_note_extension_oid(void *context, size_t hdrlen, unsigned char tag,
			    const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;

	ctx->extension_critical = false;
	return x509_note_OID(context, hdrlen, tag, value, vlen);
}

/* This callback runs only when the optional BOOLEAN is present. */
int x509_note_extension_critical(void *context, size_t hdrlen,
				 unsigned char tag,
				 const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;

	if (!ctx->retain_raw)
		return 0;
	/* DER omits the DEFAULT FALSE and represents TRUE as 0xff.
	 * A nonrepresented form is not a usable policy representation;
	 * retaining evidence must not change existing parser admission. */
	if (vlen != 1 || *(const u8 *)value != 0xff) {
		ctx->cert->raw_usage.critical_extensions =
			X509_RAW_CRITICAL_UNREPRESENTED;
		return 0;
	}
	ctx->extension_critical = true;
	return 0;
}

/*
 * Save the position of the TBS data so that we can check the signature over it
 * later.
 */
int x509_note_tbs_certificate(void *context, size_t hdrlen,
			      unsigned char tag,
			      const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;

	pr_debug("x509_note_tbs_certificate(,%zu,%02x,%ld,%zu)!\n",
		 hdrlen, tag, (unsigned long)value - ctx->data, vlen);

	ctx->cert->tbs = value - hdrlen;
	ctx->cert->tbs_size = vlen + hdrlen;
	return 0;
}

/*
 * Record the public key algorithm
 */
int x509_note_pkey_algo(void *context, size_t hdrlen,
			unsigned char tag,
			const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;

	pr_debug("PubKey Algo: %u\n", ctx->last_oid);

	switch (ctx->last_oid) {
	case OID_md2WithRSAEncryption:
	case OID_md3WithRSAEncryption:
	default:
		return -ENOPKG; /* Unsupported combination */

	case OID_md4WithRSAEncryption:
		ctx->cert->sig_hash_algo = PKEY_HASH_MD5;
		ctx->cert->sig_pkey_algo = PKEY_ALGO_RSA;
		break;

	case OID_sha1WithRSAEncryption:
		ctx->cert->sig_hash_algo = PKEY_HASH_SHA1;
		ctx->cert->sig_pkey_algo = PKEY_ALGO_RSA;
		break;

	case OID_sha256WithRSAEncryption:
		ctx->cert->sig_hash_algo = PKEY_HASH_SHA256;
		ctx->cert->sig_pkey_algo = PKEY_ALGO_RSA;
		break;

	case OID_sha384WithRSAEncryption:
		ctx->cert->sig_hash_algo = PKEY_HASH_SHA384;
		ctx->cert->sig_pkey_algo = PKEY_ALGO_RSA;
		break;

	case OID_sha512WithRSAEncryption:
		ctx->cert->sig_hash_algo = PKEY_HASH_SHA512;
		ctx->cert->sig_pkey_algo = PKEY_ALGO_RSA;
		break;

	case OID_sha224WithRSAEncryption:
		ctx->cert->sig_hash_algo = PKEY_HASH_SHA224;
		ctx->cert->sig_pkey_algo = PKEY_ALGO_RSA;
		break;
	}

	ctx->algo_oid = ctx->last_oid;
	return 0;
}

/*
 * Note the whereabouts and type of the signature.
 */
int x509_note_signature(void *context, size_t hdrlen,
			unsigned char tag,
			const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;

	pr_debug("Signature type: %u size %zu\n", ctx->last_oid, vlen);

	if (ctx->last_oid != ctx->algo_oid) {
		pr_warn("Got cert with pkey (%u) and sig (%u) algorithm OIDs\n",
			ctx->algo_oid, ctx->last_oid);
		return -EINVAL;
	}

	/* Retain the RSA BIT STRING representation used by both verify paths. */
	if (vlen < 1 || *(const u8 *)value != 0)
		return -EBADMSG;

	ctx->cert->sig = value;
	ctx->cert->sig_size = vlen;
	return 0;
}

/*
 * Note some of the name segments from which we'll fabricate a name.
 */
int x509_extract_name_segment(void *context, size_t hdrlen,
			      unsigned char tag,
			      const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;

	switch (ctx->last_oid) {
	case OID_commonName:
		ctx->cn_size = vlen;
		ctx->cn_offset = (unsigned long)value - ctx->data;
		break;
	case OID_organizationName:
		ctx->o_size = vlen;
		ctx->o_offset = (unsigned long)value - ctx->data;
		break;
	case OID_email_address:
		ctx->email_size = vlen;
		ctx->email_offset = (unsigned long)value - ctx->data;
		break;
	default:
		break;
	}

	return 0;
}

/*
 * Fabricate and save the issuer and subject names
 */
static int x509_fabricate_name(struct x509_parse_context *ctx, size_t hdrlen,
			       unsigned char tag,
			       char **_name, size_t vlen)
{
	const void *name, *data = (const void *)ctx->data;
	size_t namesize;
	char *buffer;

	if (*_name)
		return -EINVAL;

	/* Empty name string if no material */
	if (!ctx->cn_size && !ctx->o_size && !ctx->email_size) {
		buffer = kmalloc(1, GFP_KERNEL);
		if (!buffer)
			return -ENOMEM;
		buffer[0] = 0;
		goto done;
	}

	if (ctx->cn_size && ctx->o_size) {
		/* Consider combining O and CN, but use only the CN if it is
		 * prefixed by the O, or a significant portion thereof.
		 */
		namesize = ctx->cn_size;
		name = data + ctx->cn_offset;
		if (ctx->cn_size >= ctx->o_size &&
		    memcmp(data + ctx->cn_offset, data + ctx->o_offset,
			   ctx->o_size) == 0)
			goto single_component;
		if (ctx->cn_size >= 7 &&
		    ctx->o_size >= 7 &&
		    memcmp(data + ctx->cn_offset, data + ctx->o_offset, 7) == 0)
			goto single_component;

		buffer = kmalloc(ctx->o_size + 2 + ctx->cn_size + 1,
				 GFP_KERNEL);
		if (!buffer)
			return -ENOMEM;

		memcpy(buffer,
		       data + ctx->o_offset, ctx->o_size);
		buffer[ctx->o_size + 0] = ':';
		buffer[ctx->o_size + 1] = ' ';
		memcpy(buffer + ctx->o_size + 2,
		       data + ctx->cn_offset, ctx->cn_size);
		buffer[ctx->o_size + 2 + ctx->cn_size] = 0;
		goto done;

	} else if (ctx->cn_size) {
		namesize = ctx->cn_size;
		name = data + ctx->cn_offset;
	} else if (ctx->o_size) {
		namesize = ctx->o_size;
		name = data + ctx->o_offset;
	} else {
		namesize = ctx->email_size;
		name = data + ctx->email_offset;
	}

single_component:
	buffer = kmalloc(namesize + 1, GFP_KERNEL);
	if (!buffer)
		return -ENOMEM;
	memcpy(buffer, name, namesize);
	buffer[namesize] = 0;

done:
	*_name = buffer;
	ctx->cn_size = 0;
	ctx->o_size = 0;
	ctx->email_size = 0;
	return 0;
}

/* Save the serial INTEGER value for the optional binary identity. */
int x509_note_serial(void *context, size_t hdrlen,
		     unsigned char tag,
		     const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;

	if (ctx->retain_raw) {
		ctx->raw_serial = value;
		ctx->raw_serial_size = vlen;
	}
	return 0;
}

int x509_note_issuer(void *context, size_t hdrlen,
		     unsigned char tag,
		     const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;
	if (ctx->retain_raw) {
		ctx->raw_issuer = value;
		ctx->raw_issuer_size = vlen;
		ctx->cert->raw_issuer_name = value;
		ctx->cert->raw_issuer_name_size = vlen;
	}
	return x509_fabricate_name(ctx, hdrlen, tag, &ctx->cert->issuer, vlen);
}

int x509_note_subject(void *context, size_t hdrlen,
		      unsigned char tag,
		      const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;
	if (ctx->retain_raw) {
		ctx->cert->raw_subject_name = value;
		ctx->cert->raw_subject_name_size = vlen;
	}
	return x509_fabricate_name(ctx, hdrlen, tag, &ctx->cert->subject, vlen);
}

/*
 * Extract the data for the public key algorithm
 */
int x509_extract_key_data(void *context, size_t hdrlen,
			  unsigned char tag,
			  const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;

	if (ctx->last_oid != OID_rsaEncryption)
		return -ENOPKG;

	/* Discard the octet-aligned RSA BIT STRING metadata. */
	if (vlen < 1 || *(const u8 *)value != 0)
		return -EBADMSG;
	ctx->cert->pkey_algo = PKEY_ALGO_RSA;
	ctx->key = value + 1;
	ctx->key_size = vlen - 1;
	return 0;
}

/*
 * Extract a RSA public key value
 */
int rsa_extract_mpi(void *context, size_t hdrlen,
		    unsigned char tag,
		    const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;
	MPI mpi;

	if (ctx->nr_mpi >= ARRAY_SIZE(ctx->cert->pub->mpi)) {
		pr_err("Too many public key MPIs in certificate\n");
		return -EBADMSG;
	}

	mpi = mpi_read_raw_data(value, vlen);
	if (!mpi)
		return -ENOMEM;

	ctx->cert->pub->mpi[ctx->nr_mpi++] = mpi;
	return 0;
}

/* The keyIdentifier in AuthorityKeyIdentifier SEQUENCE is tag(CONT,PRIM,0) */
#define SEQ_TAG_KEYID (ASN1_CONT << 6)


/*
 * Retain a bounded DER BasicConstraints representation.  The common
 * encoding uses a short SEQUENCE with omitted DEFAULT FALSE or canonical
 * TRUE, followed by an optional nonnegative INTEGER.  Anything outside the
 * represented forms remains explicitly unavailable; do not change raw or
 * legacy admission merely to retain evidence.
 */
static void x509_raw_note_constraints(struct x509_raw_usage_evidence *e,
				      const u8 *v, size_t len)
{
	u8 previous = e->basic_constraints;
	u32 pathlen = 0;
	size_t n, i;

	e->basic_constraints = X509_RAW_EXTENSION_UNREPRESENTED;
	e->ca = false;
	e->pathlen_present = false;
	e->pathlen = 0;
	if (previous != X509_RAW_EXTENSION_ABSENT || len < 2 ||
	    v[0] != (ASN1_SEQ | (ASN1_CONS << 5)) || v[1] >= 128 ||
	    v[1] != len - 2)
		return;
	if (len == 2) {
		e->basic_constraints = X509_RAW_EXTENSION_PARSED;
		return;
	}
	if (len < 5 || v[2] != ASN1_BOOL || v[3] != 1 || v[4] != 0xff)
		return;
	if (len > 5) {
		if (len < 8 || v[5] != ASN1_INT)
			return;
		n = v[6];
		if (!n || n > 5 || n != len - 7 || (v[7] & 0x80) ||
		    (n > 1 && !v[7] && !(v[8] & 0x80)))
			return;
		for (i = 0; i < n; i++) {
			if (pathlen > (UINT_MAX >> 8))
				return;
			pathlen = (pathlen << 8) | v[7 + i];
		}
	}
	e->ca = true;
	e->pathlen_present = len > 5;
	e->pathlen = pathlen;
	e->basic_constraints = X509_RAW_EXTENSION_PARSED;
}

/* DER named BIT STRING for RFC 5280 KeyUsage, up to bit 8. */
static void x509_raw_note_key_usage(struct x509_raw_usage_evidence *e,
				    const u8 *v, size_t len)
{
	u8 previous = e->key_usage;
	unsigned int i, bits;
	u16 usage = 0;

	e->key_usage = X509_RAW_EXTENSION_UNREPRESENTED;
	e->key_usage_bits = 0;
	if (previous != X509_RAW_EXTENSION_ABSENT ||
	    (len != 4 && len != 5) || v[0] != ASN1_BTS ||
	    v[1] != len - 2 || v[2] >= 8)
		return;
	bits = (len - 3) * 8 - v[2];
	if (bits > 9 || !(v[len - 1] & (1U << v[2])) ||
	    (v[len - 1] & ((1U << v[2]) - 1)))
		return;
	for (i = 0; i < bits; i++)
		if (v[3 + i / 8] & (0x80 >> (i % 8)))
			usage |= 1U << i;
	e->key_usage_bits = usage;
	e->key_usage = X509_RAW_EXTENSION_PARSED;
}

/*
 * Process certificate extensions that are used to qualify the certificate.
 */
int x509_process_extension(void *context, size_t hdrlen,
			   unsigned char tag,
			   const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;
	const unsigned char *v = value;
	char *f;
	int i;

	pr_debug("Extension: %u\n", ctx->last_oid);

	if (ctx->retain_raw) {
		struct x509_raw_usage_evidence *e = &ctx->cert->raw_usage;

		if (ctx->last_oid == OID_basicConstraints) {
			e->basic_constraints_critical |= ctx->extension_critical;
			x509_raw_note_constraints(e, v, vlen);
			if (e->basic_constraints != X509_RAW_EXTENSION_PARSED) {
				e->all_extensions =
					X509_RAW_EXTENSION_UNREPRESENTED;
				if (e->basic_constraints_critical)
					e->critical_extensions =
						X509_RAW_CRITICAL_UNREPRESENTED;
			}
			return 0;
		}
		if (ctx->last_oid == OID_keyUsage) {
			e->key_usage_critical |= ctx->extension_critical;
			x509_raw_note_key_usage(e, v, vlen);
			if (e->key_usage != X509_RAW_EXTENSION_PARSED) {
				e->all_extensions =
					X509_RAW_EXTENSION_UNREPRESENTED;
				if (e->key_usage_critical)
					e->critical_extensions =
						X509_RAW_CRITICAL_UNREPRESENTED;
			}
			return 0;
		}
		/* Other critical extensions do not have a represented policy
		 * value here, including an unknown OID.  This is sticky. */
		if (ctx->extension_critical)
			e->critical_extensions = X509_RAW_CRITICAL_UNREPRESENTED;
		/* A conservative future path consumer must not ignore an
		 * extension whose policy meaning is not represented here,
		 * even when that extension is noncritical. */
		if (ctx->last_oid != OID_subjectKeyIdentifier &&
		    ctx->last_oid != OID_authorityKeyIdentifier)
			e->all_extensions = X509_RAW_EXTENSION_UNREPRESENTED;
	}

	if (ctx->last_oid == OID_subjectKeyIdentifier) {
		/* Get hold of the key fingerprint */
		if (vlen < 3 || (ctx->retain_raw && ctx->raw_skid))
			return -EBADMSG;
		if (v[0] != ASN1_OTS || v[1] != vlen - 2)
			return -EBADMSG;
		v += 2;
		vlen -= 2;
		if (ctx->retain_raw) {
			ctx->raw_skid = v;
			ctx->raw_skid_size = vlen;
		}

		f = kmalloc(vlen * 2 + 1, GFP_KERNEL);
		if (!f)
			return -ENOMEM;
		for (i = 0; i < vlen; i++)
			sprintf(f + i * 2, "%02x", v[i]);
		pr_debug("fingerprint %s\n", f);
		ctx->cert->fingerprint = f;
		return 0;
	}

	if (ctx->last_oid == OID_authorityKeyIdentifier) {
		size_t key_len;

		if (ctx->retain_raw) {
			if (ctx->raw_akid)
				return -EBADMSG;
			ctx->raw_akid = value;
			ctx->raw_akid_size = vlen;
			return 0;
		}

		/* Get hold of the CA key fingerprint */
		if (vlen < 5)
			return -EBADMSG;

		/* Authority Key Identifier must be a Constructed SEQUENCE */
		if (v[0] != (ASN1_SEQ | (ASN1_CONS << 5)))
			return -EBADMSG;

		/* Authority Key Identifier is not indefinite length */
		if (unlikely(vlen == ASN1_INDEFINITE_LENGTH))
			return -EBADMSG;

		if (vlen < ASN1_INDEFINITE_LENGTH) {
			/* Short Form length */
			if (v[1] != vlen - 2 ||
			    v[2] != SEQ_TAG_KEYID ||
			    v[3] > vlen - 4)
				return -EBADMSG;

			key_len = v[3];
			v += 4;
		} else {
			/* Long Form length */
			size_t seq_len = 0;
			size_t sub = v[1] - ASN1_INDEFINITE_LENGTH;

			if (sub > 2)
				return -EBADMSG;

			/* calculate the length from subsequent octets */
			v += 2;
			for (i = 0; i < sub; i++) {
				seq_len <<= 8;
				seq_len |= v[i];
			}

			if (seq_len != vlen - 2 - sub ||
			    v[sub] != SEQ_TAG_KEYID ||
			    v[sub + 1] > vlen - 4 - sub)
				return -EBADMSG;

			key_len = v[sub + 1];
			v += (sub + 2);
		}

		f = kmalloc(key_len * 2 + 1, GFP_KERNEL);
		if (!f)
			return -ENOMEM;
		for (i = 0; i < key_len; i++)
			sprintf(f + i * 2, "%02x", v[i]);
		pr_debug("authority   %s\n", f);
		ctx->cert->authority = f;
		return 0;
	}

	return 0;
}

/*
 * The raw parser retains the canonical authority identities separately
 * from the legacy printable key fingerprint.  No trust decision is made.
 */
int x509_akid_note_kid(void *context, size_t hdrlen, unsigned char tag,
		       const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;
	struct asymmetric_key_id *kid;
	const u8 *v = value;
	char *f;
	size_t i;

	if (ctx->raw_akid_kid_seen || !vlen)
		ctx->raw_akid_unrepresented = true;
	ctx->raw_akid_kid_seen = true;
	if (ctx->cert->raw_auth_skid)
		return 0;
	kid = asymmetric_key_generate_id(value, vlen, "", 0);
	if (IS_ERR(kid))
		return PTR_ERR(kid);
	ctx->cert->raw_auth_skid = kid;

	/* Preserve the legacy printable key-ID consumer on the raw path. */
	f = kmalloc(vlen * 2 + 1, GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	for (i = 0; i < vlen; i++)
		sprintf(f + i * 2, "%02x", v[i]);
	f[vlen * 2] = 0;
	ctx->cert->authority = f;
	return 0;
}

int x509_akid_note_name(void *context, size_t hdrlen, unsigned char tag,
			 const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;

	if (ctx->raw_akid_name_seen || !vlen)
		ctx->raw_akid_unrepresented = true;
	ctx->raw_akid_name_seen = true;
	ctx->akid_raw_issuer = value;
	ctx->akid_raw_issuer_size = vlen;
	return 0;
}

int x509_akid_note_serial(void *context, size_t hdrlen, unsigned char tag,
			   const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;
	struct asymmetric_key_id *kid;

	if (ctx->raw_akid_serial_seen || !vlen)
		ctx->raw_akid_unrepresented = true;
	ctx->raw_akid_serial_seen = true;
	if (!ctx->akid_raw_issuer || ctx->cert->raw_auth_id)
		return 0;
	kid = asymmetric_key_generate_id(value, vlen,
					 ctx->akid_raw_issuer,
					 ctx->akid_raw_issuer_size);
	if (IS_ERR(kid))
		return PTR_ERR(kid);
	ctx->cert->raw_auth_id = kid;
	return 0;
}


int x509_akid_note_names(void *context, size_t hdrlen, unsigned char tag,
			 const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;

	if (ctx->raw_akid_names_seen || !vlen)
		ctx->raw_akid_unrepresented = true;
	ctx->raw_akid_names_seen = true;
	return 0;
}

int x509_akid_note_other_name(void *context, size_t hdrlen, unsigned char tag,
			      const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;

	ctx->raw_akid_unrepresented = true;
	return 0;
}

/* Validate the actual raw DER UTC/GeneralizedTime before retaining a
 * bounded calendar scalar.  This is independent of the legacy struct tm,
 * and does not change legacy or current raw parser admission.
 */
static u64 x509_raw_time_value(unsigned char tag, const u8 *v, size_t len)
{
	static const u8 months[] = { 31, 28, 31, 30, 31, 30,
				     31, 31, 30, 31, 30, 31 };
	unsigned int year, month, day, hour, minute, second, i, mdays;
	u64 result;

	if ((tag == ASN1_UNITIM && len != 13) ||
	    (tag == ASN1_GENTIM && len != 15) ||
	    (tag != ASN1_UNITIM && tag != ASN1_GENTIM))
		return 0;
	if (v[len - 1] != 'Z')
		return 0;
	for (i = 0; i < len - 1; i++)
		if (v[i] < '0' || v[i] > '9')
			return 0;
#define TAKE_PAIR(p) ({ unsigned int n = ((p)[0] - '0') * 10 + \
				       (p)[1] - '0'; (p) += 2; n; })
	if (tag == ASN1_UNITIM) {
		year = TAKE_PAIR(v);
		year += year >= 50 ? 1900 : 2000;
	} else {
		year = TAKE_PAIR(v) * 100;
		year += TAKE_PAIR(v);
	}
	month = TAKE_PAIR(v);
	day = TAKE_PAIR(v);
	hour = TAKE_PAIR(v);
	minute = TAKE_PAIR(v);
	second = TAKE_PAIR(v);
#undef TAKE_PAIR
	if (year < 1970 || (tag == ASN1_GENTIM && year < 2050) ||
	    month < 1 || month > 12 || !day || hour > 23 ||
	    minute > 59 || second > 59)
		return 0;
	mdays = months[month - 1];
	if (month == 2 && !(year % 4) &&
	    ((year % 100) || !(year % 400)))
		mdays++;
	if (day > mdays)
		return 0;

	result = year;
	result = result * 100 + month;
	result = result * 100 + day;
	result = result * 100 + hour;
	result = result * 100 + minute;
	return result * 100 + second;
}

/* The canonical CMS parser needs the same checked calendar ordering
 * as the retained X.509 validity bounds. Keep the legacy struct tm path.
 */
int x509_decode_time_scalar(u64 *time, unsigned char tag,
			     const void *value, size_t vlen)
{
	u64 t = x509_raw_time_value(tag, value, vlen);

	if (!t)
		return -EBADMSG;
	*time = t;
	return 0;
}
EXPORT_SYMBOL_GPL(x509_decode_time_scalar);

/*
 * Record a certificate time.
 */
static int x509_note_time(struct tm *tm,  size_t hdrlen,
			  unsigned char tag,
			  const unsigned char *value, size_t vlen)
{
	const unsigned char *p = value;

#define dec2bin(X) ((X) - '0')
#define DD2bin(P) ({ unsigned x = dec2bin(P[0]) * 10 + dec2bin(P[1]); P += 2; x; })

	if (tag == ASN1_UNITIM) {
		/* UTCTime: YYMMDDHHMMSSZ */
		if (vlen != 13)
			goto unsupported_time;
		tm->tm_year = DD2bin(p);
		if (tm->tm_year >= 50)
			tm->tm_year += 1900;
		else
			tm->tm_year += 2000;
	} else if (tag == ASN1_GENTIM) {
		/* GenTime: YYYYMMDDHHMMSSZ */
		if (vlen != 15)
			goto unsupported_time;
		tm->tm_year = DD2bin(p) * 100 + DD2bin(p);
	} else {
		goto unsupported_time;
	}

	tm->tm_year -= 1900;
	tm->tm_mon  = DD2bin(p) - 1;
	tm->tm_mday = DD2bin(p);
	tm->tm_hour = DD2bin(p);
	tm->tm_min  = DD2bin(p);
	tm->tm_sec  = DD2bin(p);

	if (*p != 'Z')
		goto unsupported_time;

	return 0;

unsupported_time:
	pr_debug("Got unsupported time [tag %02x]: '%*.*s'\n",
		 tag, (int)vlen, (int)vlen, value);
	return -EBADMSG;
}

int x509_note_not_before(void *context, size_t hdrlen,
			 unsigned char tag,
			 const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;
	if (ctx->retain_raw)
		ctx->cert->raw_usage.not_before =
			x509_raw_time_value(tag, value, vlen);
	return x509_note_time(&ctx->cert->valid_from, hdrlen, tag, value, vlen);
}

int x509_note_not_after(void *context, size_t hdrlen,
			unsigned char tag,
			const void *value, size_t vlen)
{
	struct x509_parse_context *ctx = context;
	if (ctx->retain_raw)
		ctx->cert->raw_usage.not_after =
			x509_raw_time_value(tag, value, vlen);
	return x509_note_time(&ctx->cert->valid_to, hdrlen, tag, value, vlen);
}
