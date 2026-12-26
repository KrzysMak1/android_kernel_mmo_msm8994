/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _KEYS_X509_RAW_USAGE_H
#define _KEYS_X509_RAW_USAGE_H

#include <linux/types.h>

/*
 * Evidence only, not a certificate validity or trust decision.
 * UNREPRESENTED includes duplicate extensions and encodings outside the
 * bounded supported DER forms.  It must not be interpreted as ABSENT or
 * as a usable policy value.  Values are meaningful only when PARSED.
 */
enum x509_raw_extension_state {
	X509_RAW_EXTENSION_ABSENT,
	X509_RAW_EXTENSION_PARSED,
	X509_RAW_EXTENSION_UNREPRESENTED,
};

/*
 * Aggregate status of critical-extension representation, distinct from
 * path, purpose and validity processing.  Unknown or unsupported critical
 * extensions prevent REPRESENTED; legacy parsing leaves UNCHECKED.
 */
enum x509_raw_critical_state {
	X509_RAW_CRITICAL_UNCHECKED,
	X509_RAW_CRITICAL_REPRESENTED,
	X509_RAW_CRITICAL_UNREPRESENTED,
};

/* Map RFC 5280 KeyUsage bit numbering to the scalar bit positions. */
#define X509_RAW_USAGE_DIGITAL_SIGNATURE	(1U << 0)
#define X509_RAW_USAGE_KEY_CERT_SIGN	(1U << 5)

struct x509_raw_usage_evidence {
	u8 basic_constraints;	/* enum x509_raw_extension_state */
	u8 key_usage;		/* enum x509_raw_extension_state */
	bool ca;
	bool pathlen_present;
	u32 pathlen;
	u16 key_usage_bits;
	u8 critical_extensions;
	bool basic_constraints_critical;
	bool key_usage_critical;
	/* Raw-only bounded policy input; zero is unavailable/unchecked.
	 * Calendar scalars are UTC YYYYMMDDhhmmss, not Unix time. */
	u8 validity;
	u8 all_extensions;
	u8 authority_ids;
	u64 not_before;
	u64 not_after;
};

#endif
