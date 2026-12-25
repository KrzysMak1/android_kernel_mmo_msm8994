/* Instantiate a public key crypto key from an X.509 Certificate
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
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/err.h>
#include <linux/mpi.h>
#include <linux/asn1_decoder.h>
#include <keys/asymmetric-subtype.h>
#include <keys/asymmetric-parser.h>
#ifdef CONFIG_X509_RAW_KEY_PAYLOAD
#include <keys/asymmetric-raw-key.h>
#endif
#include <crypto/hash.h>
#include "asymmetric_keys.h"
#include "public_key.h"
#include "x509_parser.h"

static const
struct public_key_algorithm *x509_public_key_algorithms[PKEY_ALGO__LAST] = {
	[PKEY_ALGO_DSA]		= NULL,
#if defined(CONFIG_PUBLIC_KEY_ALGO_RSA) || \
	defined(CONFIG_PUBLIC_KEY_ALGO_RSA_MODULE)
	[PKEY_ALGO_RSA]		= &RSA_public_key_algorithm,
#endif
};

/*
 * Check the signature on a certificate using the provided public key
 */
static int x509_check_signature(const struct public_key *pub,
				const struct x509_certificate *cert)
{
	struct public_key_signature *sig;
	struct crypto_shash *tfm;
	struct shash_desc *desc;
	size_t digest_size, desc_size;
	int ret;

	pr_devel("==>%s()\n", __func__);
	
	/* Allocate the hashing algorithm we're going to need and find out how
	 * big the hash operational data will be.
	 */
	tfm = crypto_alloc_shash(pkey_hash_algo[cert->sig_hash_algo], 0, 0);
	if (IS_ERR(tfm))
		return (PTR_ERR(tfm) == -ENOENT) ? -ENOPKG : PTR_ERR(tfm);

	desc_size = crypto_shash_descsize(tfm) + sizeof(*desc);
	digest_size = crypto_shash_digestsize(tfm);

	/* We allocate the hash operational data storage on the end of our
	 * context data.
	 */
	ret = -ENOMEM;
	sig = kzalloc(sizeof(*sig) + desc_size + digest_size, GFP_KERNEL);
	if (!sig)
		goto error_no_sig;

	sig->pkey_hash_algo	= cert->sig_hash_algo;
	sig->digest		= (u8 *)sig + sizeof(*sig) + desc_size;
	sig->digest_size	= digest_size;

	desc = (void *)sig + sizeof(*sig);
	desc->tfm	= tfm;
	desc->flags	= CRYPTO_TFM_REQ_MAY_SLEEP;

	ret = crypto_shash_init(desc);
	if (ret < 0)
		goto error;

	ret = -ENOMEM;
	sig->rsa.s = mpi_read_raw_data(cert->sig, cert->sig_size);
	if (!sig->rsa.s)
		goto error;

	ret = crypto_shash_finup(desc, cert->tbs, cert->tbs_size, sig->digest);
	if (ret < 0)
		goto error_mpi;

	ret = pub->algo->verify_signature(pub, sig);

	pr_debug("Cert Verification: %d\n", ret);

error_mpi:
	mpi_free(sig->rsa.s);
error:
	kfree(sig);
error_no_sig:
	crypto_free_shash(tfm);

	pr_devel("<==%s() = %d\n", __func__, ret);
	return ret;
}

#ifdef CONFIG_X509_RAW_KEY_PAYLOAD
/*
 * Keep the legacy payload at offset zero.  Its existing subtype callbacks
 * still receive the actual key, and public_key_destroy() frees this base.
 * Raw DER and IDs are owned metadata only; no raw verification fallback.
 */
struct x509_raw_key_payload {
	struct public_key legacy;
	u8 *raw_key;
	unsigned int raw_key_size;
	struct asymmetric_key_id *raw_id;
	struct asymmetric_key_id *raw_skid;
	u8 *raw_subject_name;
	unsigned int raw_subject_name_size;
	struct x509_raw_usage_evidence raw_usage;
};

static void x509_raw_key_describe(const struct key *key, struct seq_file *m)
{
	public_key_subtype.describe(key, m);
}

static int x509_raw_key_verify(const struct key *key,
			       const struct public_key_signature *sig)
{
	return public_key_subtype.verify_signature(key, sig);
}

static void x509_raw_key_destroy(void *data)
{
	struct x509_raw_key_payload *payload = data;

	if (!payload)
		return;
	kfree(payload->raw_key);
	kfree(payload->raw_id);
	kfree(payload->raw_skid);
	kfree(payload->raw_subject_name);
	public_key_destroy(&payload->legacy);
}

/* The existing public_key subtype has name_len zero; keep matching unchanged. */
static struct asymmetric_key_subtype x509_raw_key_subtype = {
	.owner = THIS_MODULE,
	.name = "public_key",
	.name_len = 0,
	.describe = x509_raw_key_describe,
	.destroy = x509_raw_key_destroy,
	.verify_signature = x509_raw_key_verify,
};

/* The existing asymmetric key payload is immutable after instantiation. */
static const struct x509_raw_key_payload *
x509_raw_key_payload(const struct key *key)
{
	if (key->type != &key_type_asymmetric || !key_is_instantiated(key) ||
	    asymmetric_key_subtype(key) != &x509_raw_key_subtype)
		return NULL;
	return key->payload.data;
}

int x509_raw_key_get(key_ref_t key_ref, struct x509_raw_key_view *view)
{
	const struct x509_raw_key_payload *payload;
	struct key *key;
	int ret;

	if (!view || view->key_ref)
		return -EINVAL;
	ret = key_ref_validate_search(key_ref);
	if (ret)
		return ret;
	key = key_ref_to_ptr(key_ref);
	payload = x509_raw_key_payload(key);
	if (!payload || !payload->raw_key || !payload->raw_key_size ||
	    !payload->raw_id || !payload->raw_skid)
		return -ENOPKG;

	/* Pin the actual payload; preserve the caller's possession tag. */
	key_get(key);
	view->key_ref = key_ref;
	view->rsa_der = payload->raw_key;
	view->rsa_der_size = payload->raw_key_size;
	view->id = payload->raw_id;
	view->skid = payload->raw_skid;
	view->subject_name = payload->raw_subject_name;
	view->subject_name_size = payload->raw_subject_name_size;
	view->usage = payload->raw_usage;
	return 0;
}
EXPORT_SYMBOL_GPL(x509_raw_key_get);

void x509_raw_key_put(struct x509_raw_key_view *view)
{
	key_ref_t ref;

	if (!view || !view->key_ref)
		return;
	ref = view->key_ref;
	memset(view, 0, sizeof(*view));
	key_ref_put(ref);
}
EXPORT_SYMBOL_GPL(x509_raw_key_put);

struct x509_raw_key_match {
	enum x509_raw_key_id_type type;
	const struct asymmetric_key_id *id;
};

static int x509_raw_key_match(const struct key *key, const void *description)
{
	const struct x509_raw_key_match *match = description;
	const struct x509_raw_key_payload *payload;

	/* RCU search may call match before its negative-key check. */
	payload = x509_raw_key_payload(key);
	if (!payload)
		return 0;
	if (match->type == X509_RAW_KEY_ISSUER_SERIAL)
		return asymmetric_key_id_same(payload->raw_id, match->id);
	return asymmetric_key_id_same(payload->raw_skid, match->id);
}

int x509_raw_key_lookup(key_ref_t keyring, enum x509_raw_key_id_type type,
			const struct asymmetric_key_id *id,
			struct x509_raw_key_view *view)
{
	struct x509_raw_key_match match = { .type = type, .id = id };
	key_ref_t ref;
	int ret;

	if (!view || view->key_ref || !id || !id->len ||
	    (type != X509_RAW_KEY_ISSUER_SERIAL && type != X509_RAW_KEY_SKID))
		return -EINVAL;
	ref = keyring_search_asymmetric_match(keyring, &key_type_asymmetric,
					      &match, x509_raw_key_match);
	if (IS_ERR(ref))
		return PTR_ERR(ref);
	ret = x509_raw_key_get(ref, view);
	key_ref_put(ref);
	return ret;
}
EXPORT_SYMBOL_GPL(x509_raw_key_lookup);

/* The supplied ring must be chosen by the trusted caller, not by a message. */
int x509_raw_key_lookup_sealed_direct(key_ref_t keyring,
				     enum x509_raw_key_id_type type,
				     const struct asymmetric_key_id *id,
				     struct x509_raw_key_view *view)
{
	struct x509_raw_key_match match = { .type = type, .id = id };
	key_ref_t ref;
	int ret;

	if (!view || view->key_ref || !id || !id->len ||
	    (type != X509_RAW_KEY_ISSUER_SERIAL && type != X509_RAW_KEY_SKID))
		return -EINVAL;
	ref = keyring_search_sealed_asymmetric_direct(keyring, &key_type_asymmetric,
						      &match, x509_raw_key_match);
	if (IS_ERR(ref))
		return PTR_ERR(ref);
	ret = x509_raw_key_get(ref, view);
	key_ref_put(ref);
	return ret;
}
EXPORT_SYMBOL_GPL(x509_raw_key_lookup_sealed_direct);


static int x509_raw_charge_add(size_t *charge, size_t amount)
{
	if (amount > USHRT_MAX - *charge)
		return -EOVERFLOW;
	*charge += amount;
	return 0;
}

static int x509_prepare_raw_payload(struct key_preparsed_payload *prep,
				    struct x509_certificate *cert, char *desc)
{
	struct x509_raw_key_payload *payload;
	size_t charge = 100;
	int ret;

	BUILD_BUG_ON(offsetof(struct x509_raw_key_payload, legacy) != 0);
	if (!cert->raw_key || !cert->raw_key_size || !cert->raw_id ||
	    !cert->raw_skid)
		return -ENOPKG;

	/* Retain the old MPI charge and account for every added allocation. */
	ret = x509_raw_charge_add(&charge, sizeof(*payload) -
					 sizeof(payload->legacy));
	if (ret)
		return ret;
	ret = x509_raw_charge_add(&charge, cert->raw_key_size);
	if (ret)
		return ret;
	ret = x509_raw_charge_add(&charge, sizeof(*cert->raw_id) +
					 cert->raw_id->len);
	if (ret)
		return ret;
	ret = x509_raw_charge_add(&charge, sizeof(*cert->raw_skid) +
					 cert->raw_skid->len);
	if (ret)
		return ret;

	/* Copy the original Name value while the certificate input is alive.
	 * An empty subject is retained as absent for later issuer checks. */
	if (cert->raw_subject_name_size && !cert->raw_subject_name)
		return -EINVAL;
	ret = x509_raw_charge_add(&charge, cert->raw_subject_name_size);
	if (ret)
		return ret;

	payload = kzalloc(sizeof(*payload), GFP_KERNEL);
	if (!payload)
		return -ENOMEM;

	if (cert->raw_subject_name_size) {
		payload->raw_subject_name = kmemdup(cert->raw_subject_name,
						  cert->raw_subject_name_size,
						  GFP_KERNEL);
		if (!payload->raw_subject_name) {
			kfree(payload);
			return -ENOMEM;
		}
		payload->raw_subject_name_size = cert->raw_subject_name_size;
	}

	/* Pin the parser module itself; its linkage pins the legacy subtype. */
	if (!try_module_get(THIS_MODULE)) {
		kfree(payload->raw_subject_name);
		kfree(payload);
		return -ENODEV;
	}

	/* No failure is possible after transferring these owned allocations. */
	payload->legacy = *cert->pub;
	payload->raw_usage = cert->raw_usage;
	kfree(cert->pub);
	cert->pub = NULL;
	payload->raw_key = cert->raw_key;
	payload->raw_key_size = cert->raw_key_size;
	payload->raw_id = cert->raw_id;
	payload->raw_skid = cert->raw_skid;
	cert->raw_key = NULL;
	cert->raw_key_size = 0;
	cert->raw_id = NULL;
	cert->raw_skid = NULL;

	prep->type_data[0] = &x509_raw_key_subtype;
	prep->type_data[1] = cert->fingerprint;
	prep->payload = payload;
	prep->description = desc;
	prep->quotalen = charge;
	cert->fingerprint = NULL;
	return 0;
}
#endif

/*
 * Attempt to parse a data blob for a key as an X509 certificate.
 */
static int x509_key_preparse(struct key_preparsed_payload *prep)
{
	struct x509_certificate *cert;
	size_t srlen, sulen;
	char *desc = NULL;
	int ret;

#ifdef CONFIG_X509_RAW_KEY_PAYLOAD
	cert = x509_cert_parse_with_raw(prep->data, prep->datalen);
#else
	cert = x509_cert_parse(prep->data, prep->datalen);
#endif
	if (IS_ERR(cert))
		return PTR_ERR(cert);

	pr_devel("Cert Issuer: %s\n", cert->issuer);
	pr_devel("Cert Subject: %s\n", cert->subject);
	pr_devel("Cert Key Algo: %s\n", pkey_algo[cert->pkey_algo]);
	pr_devel("Cert Valid From: %04ld-%02d-%02d %02d:%02d:%02d\n",
		 cert->valid_from.tm_year + 1900, cert->valid_from.tm_mon + 1,
		 cert->valid_from.tm_mday, cert->valid_from.tm_hour,
		 cert->valid_from.tm_min,  cert->valid_from.tm_sec);
	pr_devel("Cert Valid To: %04ld-%02d-%02d %02d:%02d:%02d\n",
		 cert->valid_to.tm_year + 1900, cert->valid_to.tm_mon + 1,
		 cert->valid_to.tm_mday, cert->valid_to.tm_hour,
		 cert->valid_to.tm_min,  cert->valid_to.tm_sec);
	pr_devel("Cert Signature: %s + %s\n",
		 pkey_algo[cert->sig_pkey_algo],
		 pkey_hash_algo[cert->sig_hash_algo]);

	if (!cert->fingerprint || !cert->authority) {
		pr_warn("Cert for '%s' must have SubjKeyId and AuthKeyId extensions\n",
			cert->subject);
		ret = -EKEYREJECTED;
		goto error_free_cert;
	}

	cert->pub->algo = x509_public_key_algorithms[cert->pkey_algo];
	cert->pub->id_type = PKEY_ID_X509;

	/* Check the signature on the key */
	if (strcmp(cert->fingerprint, cert->authority) == 0) {
		ret = x509_check_signature(cert->pub, cert);
		if (ret < 0)
			goto error_free_cert;
	}

	/* Propose a description */
	sulen = strlen(cert->subject);
	srlen = strlen(cert->fingerprint);
	ret = -ENOMEM;
	desc = kmalloc(sulen + 2 + srlen + 1, GFP_KERNEL);
	if (!desc)
		goto error_free_cert;
	memcpy(desc, cert->subject, sulen);
	desc[sulen] = ':';
	desc[sulen + 1] = ' ';
	memcpy(desc + sulen + 2, cert->fingerprint, srlen);
	desc[sulen + 2 + srlen] = 0;

#ifdef CONFIG_X509_RAW_KEY_PAYLOAD
	ret = x509_prepare_raw_payload(prep, cert, desc);
	if (ret) {
		kfree(desc);
		goto error_free_cert;
	}
#else
	/* We're pinning the module by being linked against it */
	__module_get(public_key_subtype.owner);
	prep->type_data[0] = &public_key_subtype;
	prep->type_data[1] = cert->fingerprint;
	prep->payload = cert->pub;
	prep->description = desc;
	prep->quotalen = 100;
#endif

	/* We've finished with the certificate */
	cert->pub = NULL;
	cert->fingerprint = NULL;
	desc = NULL;
	ret = 0;

error_free_cert:
	x509_free_certificate(cert);
	return ret;
}

static struct asymmetric_key_parser x509_key_parser = {
	.owner	= THIS_MODULE,
	.name	= "x509",
	.parse	= x509_key_preparse,
};

/*
 * Module stuff
 */
static int __init x509_key_init(void)
{
	return register_asymmetric_key_parser(&x509_key_parser);
}

static void __exit x509_key_exit(void)
{
	unregister_asymmetric_key_parser(&x509_key_parser);
}

module_init(x509_key_init);
module_exit(x509_key_exit);
