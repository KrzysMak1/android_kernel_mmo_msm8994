// SPDX-License-Identifier: GPL-2.0
/*
 * Dormant quota-backed fscrypt V2 user-claim key allocation prerequisite.
 * Based on Linux fscrypt user's master-key claim (Copyright 2019 Google LLC)
 * as maintained in Android common android12-5.10.
 *
 * No ring linking/search, master secret, user ioctl or provider selection.
 */
#include <linux/cred.h>
#include <linux/key-type.h>
#include <linux/kernel.h>
#include <linux/seq_file.h>
#include "fscrypt_private.h"

#define FSCRYPT_V2_CLAIM_DESCRIPTION_SIZE 	(2 * FSCRYPT_V2_IDENTIFIER_SIZE + sizeof(".uid.") - 1 + 10 + 1)

static int fscrypt_v2_claim_instantiate(struct key *key,
				       struct key_preparsed_payload *prep)
{
	if (prep->datalen)
		return -EINVAL;
	/* Charge each claim for one maximum-sized master key, with no payload. */
	return key_payload_reserve(key, FS_MAX_KEY_SIZE);
}

static void fscrypt_v2_claim_describe(const struct key *key, struct seq_file *m)
{
	seq_puts(m, key->description);
}

static int fscrypt_v2_claim_match(const struct key *key, const void *description)
{
	return strcmp(key->description, description) == 0;
}

/* Old key syscalls reject user-supplied key type names beginning with '.'. */
static struct key_type key_type_fscrypt_v2_claim = {
	.name		= ".fscrypt",
	.instantiate	= fscrypt_v2_claim_instantiate,
	.match		= fscrypt_v2_claim_match,
	.describe	= fscrypt_v2_claim_describe,
};

/* No current init caller; the type must outlive all future claim keys. */
static unsigned int fscrypt_v2_claim_type_ready;

int __init fscrypt_init_v2_claim_type(void)
{
	int err;

	err = register_key_type(&key_type_fscrypt_v2_claim);
	if (!err)
		smp_store_release(&fscrypt_v2_claim_type_ready, 1);
	return err;
}

/*
 * Allocate and instantiate only an unlinked claim ticket. Real key_alloc
 * charges the current user's quota and invokes the current LSM allocation
 * hook. No quota-overrun/NOT_IN_QUOTA flags, credentials override, artificial
 * possession, search or master-key authorization. The future claim owner
 * must decide actual linking and lifetime under the selected authority.
 */
struct key *fscrypt_alloc_v2_claim(const u8 identifier[FSCRYPT_V2_IDENTIFIER_SIZE])
{
	const struct cred *cred = current_cred();
	char description[FSCRYPT_V2_CLAIM_DESCRIPTION_SIZE];
	struct key *key;
	int err;

	if (!smp_load_acquire(&fscrypt_v2_claim_type_ready))
		return ERR_PTR(-EOPNOTSUPP);

	snprintf(description, sizeof(description), "%*phN.uid.%u",
		 FSCRYPT_V2_IDENTIFIER_SIZE, identifier, __kuid_val(cred->fsuid));
	key = key_alloc(&key_type_fscrypt_v2_claim, description,
			cred->fsuid, cred->gid, cred,
			KEY_POS_SEARCH | KEY_USR_VIEW, 0);
	if (IS_ERR(key))
		return key;
	err = key_instantiate_and_link(key, NULL, 0, NULL, NULL);
	if (err) {
		key_put(key);
		return ERR_PTR(err);
	}
	return key;
}
