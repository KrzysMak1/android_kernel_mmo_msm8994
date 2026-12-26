/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _KEYS_ASYMMETRIC_RAW_KEY_H
#define _KEYS_ASYMMETRIC_RAW_KEY_H

#include <linux/key.h>
#include <keys/asymmetric-type.h>
#include <keys/x509-raw-usage.h>

#ifdef CONFIG_X509_RAW_KEY_PAYLOAD

enum x509_raw_key_id_type {
	X509_RAW_KEY_ISSUER_SERIAL,
	X509_RAW_KEY_SKID,
};

/*
 * Kernel-only borrowed immutable data, pinned by the owned tagged key_ref.
 * Initialize to zero before get/lookup, and call put once when finished.
 * A successful permission/state check and identity match do not establish
 * trust.  Recheck key_ref_validate_search() before later consumption.
 * Revalidation uses the original trusted possession tag; it does not
 * recompute attachment or possession after credential, task, or keyring
 * topology changes.  Keep the view within the same legitimate possession
 * context; release and reacquire via lookup if that context changes.
 */
struct x509_raw_key_view {
	key_ref_t key_ref;
	const u8 *rsa_der;
	unsigned int rsa_der_size;
	const struct asymmetric_key_id *id;
	const struct asymmetric_key_id *skid;
	/* Owned Name value in the immutable key payload (may be absent). */
	const u8 *subject_name;
	unsigned int subject_name_size;
	struct x509_raw_usage_evidence usage;
};

/* The supplied key/keyring reference remains owned by the caller. */
extern int x509_raw_key_get(key_ref_t key_ref,
			   struct x509_raw_key_view *view);
extern int x509_raw_key_lookup(key_ref_t keyring,
			       enum x509_raw_key_id_type type,
			       const struct asymmetric_key_id *id,
			       struct x509_raw_key_view *view);
/* Match every supplied exact binary identity, in the caller's legitimate
 * permission-bearing ring context.  No suffix/text or identity fallback.
 * A key may have no SKID; issuer/serial identity remains mandatory.
 * Lookup alone does not establish trust or grant permission.
 */
extern int x509_raw_key_lookup_ids(key_ref_t keyring,
				  const struct asymmetric_key_id *issuer_serial,
				  const struct asymmetric_key_id *skid,
				  struct x509_raw_key_view *view);
/* Direct member snapshot only; no recursive search or fallback.  Ring links
 * must be restricted, but the caller must explicitly own/choose a trusted
 * keyring and keep its legitimate possession context.  Seal does not prove
 * provenance or prevent removal/revocation.  Reacquire from the same ring
 * before relying on membership again.  Do not hold its semaphore; lookup
 * acquires it for reading.  A lookup is not a trust decision.
 */
extern int x509_raw_key_lookup_sealed_direct(key_ref_t keyring,
					enum x509_raw_key_id_type type,
					const struct asymmetric_key_id *id,
					struct x509_raw_key_view *view);
extern void x509_raw_key_put(struct x509_raw_key_view *view);

#ifdef CONFIG_SYSTEM_BLACKLIST_KEYRING
struct x509_certificate;
/* Actual certificate TBS hash policy, available only with real backend. */
extern int x509_check_tbs_blacklist(const struct x509_certificate *cert);
#endif

#if defined(CONFIG_X509_RAW_KEY_SIG_VERIFY) || \
    defined(CONFIG_X509_RAW_KEY_SIG_VERIFY_MODULE)
struct public_key_raw_signature;
/*
 * Compare a SHA256/SHA512 signature using the owned key.  The caller
 * retains the view, signature buffers, and legitimate possession context
 * throughout this synchronous call.  Revalidates the tagged reference;
 * success is signature comparison only, not keyring or certificate trust.
 */
extern int x509_raw_key_verify_signature(const struct x509_raw_key_view *view,
					 const struct public_key_raw_signature *sig);
/* Compare against an exact direct member of the caller's sealed ring.  The
 * original key is pinned across the comparison and direct lookup repeated
 * before successful return.  No fallback or recursive lookup.  The caller
 * retains the legitimate ring reference/context and all signature buffers.
 * This does not select a trusted ring, check a certificate chain, or grant
 * permanent membership or trust beyond the observed operation.
 */
extern int x509_raw_key_verify_sealed_direct(key_ref_t keyring,
				     enum x509_raw_key_id_type type,
				     const struct asymmetric_key_id *id,
				     const struct public_key_raw_signature *sig);

/* Conservative certificate-to-direct-member edge: exact encoded issuer
 * Name, every represented AKID, and the actual certificate signature.
 * The caller retains the legitimate ring reference/context and original
 * parsed certificate input through this synchronous call.  No fallback,
 * recursive lookup, trust-ring selection, or CA/path/validity policy.
 */
struct x509_certificate;
extern int x509_raw_verify_sealed_issuer(key_ref_t keyring,
				  const struct x509_certificate *cert);

#endif

#endif /* CONFIG_X509_RAW_KEY_PAYLOAD */
#endif /* _KEYS_ASYMMETRIC_RAW_KEY_H */
