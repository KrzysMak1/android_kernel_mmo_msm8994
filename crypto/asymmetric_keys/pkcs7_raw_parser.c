/* PKCS#7 parser, raw data profile adapted from Linux v4.14.
 *
 * Copyright (C) 2012 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public Licence
 * as published by the Free Software Foundation; either version
 * 2 of the Licence, or (at your option) any later version.
 */

#define pr_fmt(fmt) "PKCS7 raw: "fmt
#include <linux/kernel.h>
#include <linux/export.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/err.h>
#include <linux/oid_registry.h>
#include <keys/asymmetric-type.h>
#include "pkcs7_raw_parser.h"
#include "pkcs7_raw-asn1.h"

#define AA_CONTENT_TYPE		1
#define AA_MESSAGE_DIGEST	2
#define AA_SIGNING_TIME		4
#define DIGEST_SHA256		1
#define DIGEST_SHA512		2

struct pkcs7_raw_parse_context {
	struct pkcs7_raw_message *msg;
	struct pkcs7_raw_signed_info *sinfo;
	struct pkcs7_raw_signed_info **ppsinfo;
	struct x509_certificate **ppcert;
	enum OID last_oid;
	unsigned int digest_set;
	const void *raw_serial;
	size_t raw_serial_size;
	const void *raw_issuer;
	size_t raw_issuer_size;
	const void *raw_skid;
	size_t raw_skid_size;
	bool expect_skid;
};

static unsigned int pkcs7_raw_digest_bit(enum OID oid)
{
	switch (oid) {
	case OID_sha256:
		return DIGEST_SHA256;
	case OID_sha512:
		return DIGEST_SHA512;
	default:
		return 0;
	}
}

static void pkcs7_raw_free_signed_info(struct pkcs7_raw_signed_info *sinfo)
{
	if (sinfo) {
		kfree(sinfo->signature);
		kfree(sinfo->id);
		kfree(sinfo);
	}
}

void pkcs7_raw_free_message(struct pkcs7_raw_message *msg)
{
	struct x509_certificate *cert;
	struct pkcs7_raw_signed_info *sinfo;

	if (!msg)
		return;
	while (msg->certs) {
		cert = msg->certs;
		msg->certs = cert->next;
		x509_free_certificate(cert);
	}
	while (msg->signed_infos) {
		sinfo = msg->signed_infos;
		msg->signed_infos = sinfo->next;
		pkcs7_raw_free_signed_info(sinfo);
	}
	kfree(msg);
}
EXPORT_SYMBOL_GPL(pkcs7_raw_free_message);

/* As in the canonical parser, all signerInfos must use attrs consistently. */
static int pkcs7_raw_check_authattrs(struct pkcs7_raw_message *msg)
{
	struct pkcs7_raw_signed_info *sinfo = msg->signed_infos;

	if (!sinfo)
		return -EINVAL;
	msg->have_authattrs = !!sinfo->authattrs;
	for (sinfo = sinfo->next; sinfo; sinfo = sinfo->next)
		if (!!sinfo->authattrs != msg->have_authattrs)
			return -EINVAL;
	return 0;
}

struct pkcs7_raw_message *pkcs7_raw_parse_message(const void *data, size_t datalen)
{
	struct pkcs7_raw_parse_context *ctx;
	struct pkcs7_raw_message *msg = ERR_PTR(-ENOMEM);
	int ret;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return msg;
	ctx->msg = kzalloc(sizeof(*ctx->msg), GFP_KERNEL);
	if (!ctx->msg)
		goto out;
	ctx->sinfo = kzalloc(sizeof(*ctx->sinfo), GFP_KERNEL);
	if (!ctx->sinfo)
		goto out;
	ctx->ppcert = &ctx->msg->certs;
	ctx->ppsinfo = &ctx->msg->signed_infos;

	ret = asn1_ber_decoder_exact(&pkcs7_raw_decoder, ctx, data, datalen);
	if (ret < 0) {
		msg = ERR_PTR(ret);
		goto out;
	}
	/* This source stage handles detached CMS only.  The shared grammar
	 * still records the content span explicitly; never accept it here.
	 */
	if (ctx->msg->data) {
		msg = ERR_PTR(-EINVAL);
		goto out;
	}
	ret = pkcs7_raw_check_authattrs(ctx->msg);
	if (ret < 0) {
		msg = ERR_PTR(ret);
		goto out;
	}
	msg = ctx->msg;
	ctx->msg = NULL;
out:
	pkcs7_raw_free_signed_info(ctx->sinfo);
	pkcs7_raw_free_message(ctx->msg);
	kfree(ctx);
	return msg;
}
EXPORT_SYMBOL_GPL(pkcs7_raw_parse_message);

int pkcs7_raw_note_OID(void *context, size_t hdrlen, unsigned char tag,
		      const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;

	ctx->last_oid = look_up_OID(value, vlen);
	return 0;
}

int pkcs7_raw_check_content_type(void *context, size_t hdrlen,
				unsigned char tag, const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;

	return ctx->last_oid == OID_signed_data ? 0 : -EINVAL;
}

int pkcs7_raw_note_signeddata_version(void *context, size_t hdrlen,
				     unsigned char tag, const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;
	unsigned int version;

	if (vlen != 1)
		return -EINVAL;
	version = *(const u8 *)value;
	if (version != 1 && version != 3)
		return -EINVAL;
	ctx->msg->version = version;
	return 0;
}

int pkcs7_raw_note_signerinfo_version(void *context, size_t hdrlen,
				     unsigned char tag, const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;
	unsigned int version;

	if (vlen != 1)
		return -EINVAL;
	version = *(const u8 *)value;
	/* Preserve the canonical v1/v3 signer SID profile. */
	if (version != 1 && version != 3)
		return -EINVAL;
	if (version != ctx->msg->version)
		return -EBADMSG;
	ctx->sinfo->version = version;
	ctx->expect_skid = version == 3;
	/* Reset borrowed SID fragments for each new signer. */
	ctx->raw_serial = NULL;
	ctx->raw_serial_size = 0;
	ctx->raw_issuer = NULL;
	ctx->raw_issuer_size = 0;
	ctx->raw_skid = NULL;
	ctx->raw_skid_size = 0;
	return 0;
}

/* The scoped RSA/SHA AlgorithmIdentifiers permit absent or NULL params. */
int pkcs7_raw_note_null_params(void *context, size_t hdrlen, unsigned char tag,
			      const void *value, size_t vlen)
{
	return tag == ASN1_NULL && !vlen ? 0 : -EBADMSG;
}

int pkcs7_raw_note_digest_set_entry(void *context, size_t hdrlen,
				   unsigned char tag, const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;
	unsigned int bit = pkcs7_raw_digest_bit(ctx->last_oid);

	if (!bit)
		return -ENOPKG;
	ctx->digest_set |= bit;
	return 0;
}

int pkcs7_raw_sig_note_digest_algo(void *context, size_t hdrlen,
				  unsigned char tag, const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;
	unsigned int bit = pkcs7_raw_digest_bit(ctx->last_oid);

	if (!bit)
		return -ENOPKG;
	if (!(ctx->digest_set & bit))
		return -EBADMSG;
	ctx->sinfo->digest_algo = ctx->last_oid;
	return 0;
}

int pkcs7_raw_sig_note_pkey_algo(void *context, size_t hdrlen,
				unsigned char tag, const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;

	if (ctx->last_oid != OID_rsaEncryption)
		return -ENOPKG;
	ctx->sinfo->pkey_algo = ctx->last_oid;
	return 0;
}

int pkcs7_raw_extract_cert(void *context, size_t hdrlen, unsigned char tag,
			  const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;
	struct x509_certificate *cert;
	const u8 *start = value - hdrlen;

	if (tag != ((ASN1_UNIV << 6) | ASN1_CONS_BIT | ASN1_SEQ))
		return -EBADMSG;
	/* The embedded X.509 certificate is DER. Include its complete header. */
	if (start[1] == ASN1_INDEFINITE_LENGTH)
		return -EBADMSG;
	cert = x509_cert_parse_with_raw(start, vlen + hdrlen);
	if (IS_ERR(cert))
		return PTR_ERR(cert);
	*ctx->ppcert = cert;
	ctx->ppcert = &cert->next;
	return 0;
}

int pkcs7_raw_note_content(void *context, size_t hdrlen, unsigned char tag,
			  const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;

	if (ctx->last_oid != OID_data)
		return -EINVAL;
	ctx->msg->data_type = ctx->last_oid;
	return 0;
}

int pkcs7_raw_note_data(void *context, size_t hdrlen, unsigned char tag,
		       const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;

	if (tag != ASN1_OTS)
		return -EBADMSG;
	ctx->msg->data = value;
	ctx->msg->data_len = vlen;
	ctx->msg->data_hdrlen = hdrlen;
	return 0;
}

int pkcs7_raw_sig_note_authenticated_attr(void *context, size_t hdrlen,
					 unsigned char tag, const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;
	struct pkcs7_raw_signed_info *sinfo = ctx->sinfo;
	unsigned int bit;

	switch (ctx->last_oid) {
	case OID_content_type:
		bit = AA_CONTENT_TYPE;
		if (tag != ASN1_OID || look_up_OID(value, vlen) != ctx->msg->data_type)
			return -EBADMSG;
		break;
	case OID_messageDigest:
		bit = AA_MESSAGE_DIGEST;
		if (tag != ASN1_OTS)
			return -EBADMSG;
		sinfo->msgdigest = value;
		sinfo->msgdigest_len = vlen;
		break;
	case OID_signingTime:
		bit = AA_SIGNING_TIME;
		if (tag != ASN1_UNITIM && tag != ASN1_GENTIM)
			return -EBADMSG;
		/* Preserve the encoded time; interpretation is not part of parsing. */
		sinfo->signing_time = value;
		sinfo->signing_time_len = vlen;
		sinfo->signing_time_tag = tag;
		break;
	case OID_smimeCapabilites:
		/* The canonical kernel parser disallows this on ordinary Data. */
		return -EKEYREJECTED;
	default:
		/* Retained in the complete borrowed authenticated-attributes span. */
		return 0;
	}
	if (sinfo->aa_set & bit)
		return -EKEYREJECTED;
	sinfo->aa_set |= bit;
	return 0;
}

int pkcs7_raw_sig_note_set_of_authattrs(void *context, size_t hdrlen,
				       unsigned char tag, const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;
	struct pkcs7_raw_signed_info *sinfo = ctx->sinfo;

	if ((sinfo->aa_set & (AA_CONTENT_TYPE | AA_MESSAGE_DIGEST)) !=
	    (AA_CONTENT_TYPE | AA_MESSAGE_DIGEST))
		return -EBADMSG;
	/* Preserve canonical length + value, never mutate the original tag. */
	sinfo->authattrs = value - (hdrlen - 1);
	sinfo->authattrs_len = vlen + (hdrlen - 1);
	return 0;
}

int pkcs7_raw_sig_note_serial(void *context, size_t hdrlen, unsigned char tag,
			     const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;

	ctx->raw_serial = value;
	ctx->raw_serial_size = vlen;
	return 0;
}

int pkcs7_raw_sig_note_issuer(void *context, size_t hdrlen, unsigned char tag,
			     const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;

	ctx->raw_issuer = value;
	ctx->raw_issuer_size = vlen;
	return 0;
}

int pkcs7_raw_sig_note_skid(void *context, size_t hdrlen, unsigned char tag,
			   const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;

	ctx->raw_skid = value;
	ctx->raw_skid_size = vlen;
	return 0;
}

int pkcs7_raw_sig_note_signature(void *context, size_t hdrlen, unsigned char tag,
				const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;
	struct pkcs7_raw_signed_info *sinfo = ctx->sinfo;

	if (tag != ASN1_OTS || !vlen)
		return -EBADMSG;
	sinfo->signature = kmemdup(value, vlen, GFP_KERNEL);
	if (!sinfo->signature)
		return -ENOMEM;
	sinfo->signature_size = vlen;
	return 0;
}

int pkcs7_raw_note_signed_info(void *context, size_t hdrlen, unsigned char tag,
			      const void *value, size_t vlen)
{
	struct pkcs7_raw_parse_context *ctx = context;
	struct pkcs7_raw_signed_info *sinfo = ctx->sinfo;
	struct asymmetric_key_id *kid;

	/* The canonical issuer+serial or SKID identity is owned by signerInfo;
	 * it is not compared with any certificate or trusted key here.
	 */
	if (ctx->expect_skid) {
		if (!ctx->raw_skid || !ctx->raw_skid_size)
			return -EBADMSG;
		kid = asymmetric_key_generate_id(ctx->raw_skid, ctx->raw_skid_size,
						 "", 0);
	} else {
		if (!ctx->raw_serial || !ctx->raw_serial_size || !ctx->raw_issuer)
			return -EBADMSG;
		kid = asymmetric_key_generate_id(ctx->raw_serial, ctx->raw_serial_size,
						 ctx->raw_issuer, ctx->raw_issuer_size);
	}
	if (IS_ERR(kid))
		return PTR_ERR(kid);
	sinfo->id = kid;
	*ctx->ppsinfo = sinfo;
	ctx->ppsinfo = &sinfo->next;
	ctx->sinfo = kzalloc(sizeof(*ctx->sinfo), GFP_KERNEL);
	if (!ctx->sinfo)
		return -ENOMEM;
	return 0;
}

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Raw detached CMS parser without signature verification");
