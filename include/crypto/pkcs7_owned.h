/* SPDX-License-Identifier: GPL-2.0 */
/* Internal built-in consumers only. No user ring authority is conveyed. */
#ifndef _CRYPTO_PKCS7_OWNED_H
#define _CRYPTO_PKCS7_OWNED_H
#include <linux/key.h>
#include <crypto/pkcs7.h>
/* Internal cryptographic consistency and real selected blacklist policy. */
int pkcs7_verify_internal(struct pkcs7_message *pkcs7,
			 enum key_being_used_for usage);
/* Call only after successful internal verification, with a genuine
 * subsystem-owned trust reference; not exported to kernel modules. */
int pkcs7_validate_trust_owned(struct pkcs7_message *pkcs7, key_ref_t ring);
#endif
