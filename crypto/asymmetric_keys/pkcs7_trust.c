/* Canonical PKCS#7 trusted-key signature adapters for the legacy raw key ABI.
 *
 * The caller must own a legitimate immutable raw key view from the actual
 * chosen ring. These functions compare mathematics only: they neither select
 * trust nor perform keyring membership/revocation decisions.
 */
#include <linux/kernel.h>
#include <linux/err.h>
#include <linux/slab.h>
#include <crypto/hash.h>
#include <crypto/sha.h>
#include <crypto/public_key_raw.h>
#include <keys/asymmetric-raw-key.h>
#include <crypto/pkcs7_owned.h>
#include "pkcs7_parser.h"

int pkcs7_compare_held_signature(const struct x509_raw_key_view *view,
				  const struct pkcs7_signature *signature)
{
	struct public_key_raw_signature sig;

	if (!signature || !signature->digest || !signature->s ||
	    !signature->hash_algo || !signature->pkey_algo ||
	    strcmp(signature->pkey_algo, "rsa"))
		return -EINVAL;
	if (!strcmp(signature->hash_algo, "sha256"))
		sig.hash_algo = PKEY_HASH_SHA256;
	else if (!strcmp(signature->hash_algo, "sha512"))
		sig.hash_algo = PKEY_HASH_SHA512;
	else
		return -ENOPKG;
	sig.s = signature->s;
	sig.s_size = signature->s_size;
	sig.digest = signature->digest;
	sig.digest_size = signature->digest_size;
	return x509_raw_key_verify_signature(view, &sig);
}

/* Exact issuer relationship + certificate signature under an already-held
 * key. Current certificate and view remain owned by caller.
 */
int pkcs7_compare_held_certificate(const struct x509_raw_key_view *view,
				    const struct x509_certificate *cert)
{
	struct public_key_raw_signature sig;
	struct crypto_shash *tfm;
	struct shash_desc *desc;
	u8 digest[HASH_MAX_DIGESTSIZE];
	const char *name;
	unsigned int size;
	int ret;

	if (!view || !cert || !cert->raw_issuer_name ||
	    !cert->raw_issuer_name_size || !cert->tbs || !cert->tbs_size ||
	    !cert->sig || cert->sig_size <= 1)
		return -EINVAL;
	if (cert->sig_pkey_algo != PKEY_ALGO_RSA)
		return -ENOPKG;
	if (cert->tbs_size > UINT_MAX || cert->sig_size - 1 > UINT_MAX)
		return -EOVERFLOW;
	if (*(const u8 *)cert->sig != 0)
		return -EBADMSG;
	if (!view->subject_name ||
	    view->subject_name_size != cert->raw_issuer_name_size ||
	    memcmp(view->subject_name, cert->raw_issuer_name,
		   view->subject_name_size) ||
	    (cert->raw_auth_id &&
	     !asymmetric_key_id_same(cert->raw_auth_id, view->id)) ||
	    (cert->raw_auth_skid &&
	     !asymmetric_key_id_same(cert->raw_auth_skid, view->skid)))
		return -EKEYREJECTED;
	if (cert->sig_hash_algo == PKEY_HASH_SHA256) {
		name = "sha256";
		size = SHA256_DIGEST_SIZE;
	} else if (cert->sig_hash_algo == PKEY_HASH_SHA512) {
		name = "sha512";
		size = SHA512_DIGEST_SIZE;
	} else {
		return -ENOPKG;
	}
	tfm = crypto_alloc_shash(name, 0, 0);
	if (IS_ERR(tfm))
		return PTR_ERR(tfm);
	if (crypto_shash_digestsize(tfm) != size ||
	    crypto_shash_descsize(tfm) > SIZE_MAX - sizeof(*desc)) {
		ret = -EINVAL;
		goto out;
	}
	desc = kmalloc(sizeof(*desc) + crypto_shash_descsize(tfm), GFP_KERNEL);
	if (!desc) {
		ret = -ENOMEM;
		goto out;
	}
	desc->tfm = tfm;
	desc->flags = CRYPTO_TFM_REQ_MAY_SLEEP;
	ret = crypto_shash_digest(desc, cert->tbs, cert->tbs_size, digest);
	kzfree(desc);
	if (ret)
		goto out;
	sig.s = (const u8 *)cert->sig + 1;
	sig.s_size = cert->sig_size - 1;
	sig.digest = digest;
	sig.digest_size = size;
	sig.hash_algo = cert->sig_hash_algo;
	ret = x509_raw_key_verify_signature(view, &sig);
out:
	crypto_free_shash(tfm);
	return ret;
}

/*
 * This private integration draft is called only after canonical internal CMS
 * verification AND real revocation checks. The enclosing subsystem must own
 * the supplied ring reference/possession context. No generic caller-held
 * unsealed ring is elevated to a trust authority here.
 *
 * The typed lookup API is supplied by the actual keyring owner stage.
 */
static int pkcs7_match_trusted_member(key_ref_t ring,
			 const struct asymmetric_key_id *id,
			 const struct asymmetric_key_id *skid,
			 const struct pkcs7_signature *signature,
			 const struct x509_certificate *descendant)
{
	struct x509_raw_key_view first = { 0 }, second = { 0 };
	int ret;

	if (!id && !skid)
		return -ENOKEY;
	ret = x509_raw_key_lookup_ids(ring, id, skid, &first);
	if (ret)
		return ret;

	/* Canonical trust intersection: the retained ring key must really
	 * verify the descendant (or SignedInfo at the leaf), not just match
	 * an identity or the embedded certificate's self signature. */
	if (descendant)
		ret = pkcs7_compare_held_certificate(&first, descendant);
	else
		ret = pkcs7_compare_held_signature(&first, signature);
	if (!ret) {
		/* A held key ref pins the payload, not ring membership. Require
		 * the same current ring member before relying on the result. */
		ret = x509_raw_key_lookup_ids(ring, id, skid, &second);
		if (ret == -ENOKEY || (!ret && first.key_ref != second.key_ref))
			ret = -EKEYREJECTED;
	}
	x509_raw_key_put(&second);
	x509_raw_key_put(&first);
	if (ret && ret != -ENOMEM)
		return -EKEYREJECTED;
	return ret;
}

static int pkcs7_validate_trust_one_owned(key_ref_t ring,
					 struct pkcs7_signed_info *sinfo,
					 unsigned int nr_certs)
{
	struct pkcs7_x509 *x509, *last = NULL;
	const struct x509_certificate *descendant = NULL;
	const struct asymmetric_key_id *id = NULL, *skid = NULL;
	unsigned int steps = 0;
	int ret;

	if (sinfo->unsupported_crypto)
		return -ENOPKG;

	for (x509 = sinfo->signer; x509; x509 = x509->signer) {
		/* Embedded path already mathematically compared. */
		if (x509->blacklisted)
			return -EKEYREJECTED;
		if (++steps > nr_certs)
			return -EKEYREJECTED;
		ret = pkcs7_match_trusted_member(ring, x509->cert->raw_id,
						 x509->cert->raw_skid,
						 sinfo->sig, descendant);
		if (ret != -ENOKEY)
			return ret;
		if (x509->signer == x509)
			return -ENOKEY;
		last = x509;
		descendant = x509->cert;
		might_sleep();
	}

	/* The terminal embedded certificate may have an issuer in the real
	 * trusted ring, even though its issuer certificate was not carried. */
	if (last) {
		ret = pkcs7_match_trusted_member(ring,
						 last->cert->raw_auth_id,
						 last->cert->raw_auth_skid,
						 sinfo->sig, last->cert);
		if (ret != -ENOKEY)
			return ret;
	}

	/* Canonical direct trust signer path (ordinary CMS_NOCERTS). */
	if (sinfo->version == 3)
		skid = sinfo->sig->auth_ids[0];
	else
		id = sinfo->sig->auth_ids[0];
	return pkcs7_match_trusted_member(ring, id, skid, sinfo->sig, NULL);
}

/* No export or caller until the complete revocation/policy backend exists. */
int pkcs7_validate_trust_owned(struct pkcs7_message *pkcs7, key_ref_t ring)
{
	struct pkcs7_signed_info *sinfo;
	struct pkcs7_x509 *cert;
	unsigned int nr_certs = 0;
	int cached_ret = -ENOKEY;
	int ret;

	for (cert = pkcs7->certs; cert; cert = cert->next)
		nr_certs++;
	for (sinfo = pkcs7->signed_infos; sinfo; sinfo = sinfo->next) {
		if (sinfo->blacklisted) {
			if (cached_ret == -ENOKEY || cached_ret == -ENOPKG)
				cached_ret = -EKEYREJECTED;
			continue;
		}
		ret = pkcs7_validate_trust_one_owned(ring, sinfo, nr_certs);
		switch (ret) {
		case -ENOKEY:
			break;
		case -ENOPKG:
			if (cached_ret == -ENOKEY)
				cached_ret = -ENOPKG;
			break;
		case 0:
			cached_ret = 0;
			break;
		default:
			return ret;
		}
	}
	return cached_ret;
}
