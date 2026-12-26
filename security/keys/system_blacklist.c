// SPDX-License-Identifier: GPL-2.0
/*
 * System hash blacklist.
 *
 * Adapted from the Linux system blacklist implementation,
 * Copyright (C) 2016 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 */
#define pr_fmt(fmt) "blacklist: " fmt
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/key.h>
#include <linux/key-type.h>
#include <linux/sched.h>
#include <linux/ctype.h>
#include <linux/err.h>
#include <linux/seq_file.h>
#include <keys/system_keyring.h>
#include <keys/keyring-type.h>
#include "internal.h"

static struct key *blacklist_keyring;
static const char *const blacklist_hashes[] __initconst = {
#ifdef SYSTEM_BLACKLIST_HAVE_HASH_LIST
#include CONFIG_SYSTEM_BLACKLIST_HASH_LIST
	,
#endif
	NULL
};

/* Type prefix, colon, nonempty even number of hexadecimal digits. */
static int blacklist_vet_description(const char *desc)
{
	unsigned int n = 0;

	if (!desc || *desc == ':')
		return -EINVAL;
	for (; *desc; desc++)
		if (*desc == ':')
			goto found_colon;
	return -EINVAL;
found_colon:
	for (desc++; *desc; desc++) {
		if (!isxdigit(*desc))
			return -EINVAL;
		n++;
	}
	return (!n || (n & 1)) ? -EINVAL : 0;
}

static int blacklist_preparse(struct key_preparsed_payload *prep)
{
	return prep->datalen ? -EINVAL : 0;
}

static void blacklist_free_preparse(struct key_preparsed_payload *prep)
{
}

static int blacklist_instantiate(struct key *key,
				 struct key_preparsed_payload *prep)
{
	if (prep->datalen)
		return -EINVAL;
	return key_payload_reserve(key, 0);
}

/* This vintage key type requires its own textual exact match. */
static int blacklist_match(const struct key *key, const void *description)
{
	return key->description && description &&
	       !strcmp(key->description, description);
}

static void blacklist_describe(const struct key *key, struct seq_file *m)
{
	seq_puts(m, key->description);
}

static struct key_type key_type_blacklist = {
	.name		= "blacklist",
	.vet_description = blacklist_vet_description,
	.preparse	= blacklist_preparse,
	.free_preparse	= blacklist_free_preparse,
	.instantiate	= blacklist_instantiate,
	.match		= blacklist_match,
	.describe	= blacklist_describe,
};

int mark_hash_blacklisted(const char *hash)
{
	key_ref_t key;
	char *description, *p;
	size_t len;

	if (!blacklist_keyring)
		return -ENODEV;
	if (blacklist_vet_description(hash))
		return -EINVAL;
	len = strlen(hash);
	description = kmalloc(len + 1, GFP_KERNEL);
	if (!description)
		return -ENOMEM;
	memcpy(description, hash, len + 1);
	/* Lookup uses lowercase hexadecimal; canonicalise the configured
	 * digest as well, keeping the type prefix's exact identity. */
	for (p = strchr(description, ':') + 1; *p; p++)
		*p = tolower(*p);
	/* The subsystem holds the actual keyring; no caller-supplied ring.
	 * Protect the entry at allocation, before it acquires a serial.
	 */
	key = key_create_or_update(make_key_ref(blacklist_keyring, 1),
				   "blacklist", description, NULL, 0,
				   (KEY_POS_ALL & ~KEY_POS_SETATTR) |
				   KEY_USR_VIEW, KEY_ALLOC_NOT_IN_QUOTA |
				   KEY_ALLOC_SET_KEEP);
	kfree(description);
	if (IS_ERR(key))
		return PTR_ERR(key);
	key_ref_put(key);
	return 0;
}

/* The static subsystem-owned blacklist is direct.  Unlike ordinary
 * positive-key lookup, an inaccessible matching blacklist entry must not
 * be mistaken for an absent entry.  No generic ring authority is exposed.
 */
static int blacklist_search(const char *description)
{
	struct key *ring = blacklist_keyring, *key;
	struct keyring_list *list;
	key_ref_t ring_ref = make_key_ref(ring, 1);
	int ret, i;

	ret = key_permission(ring_ref, KEY_SEARCH);
	if (ret)
		return ret;
	down_read(&ring->sem);
	rcu_read_lock();
	ret = key_permission(ring_ref, KEY_SEARCH);
	if (ret)
		goto out;
	ret = key_validate(ring);
	if (ret)
		goto out;
	if (!key_is_instantiated(ring)) {
		ret = -EKEYREJECTED;
		goto out;
	}
	list = rcu_dereference_protected(ring->payload.subscriptions,
					 rwsem_is_locked(&ring->sem));
	if (!list)
		goto out;
	for (i = 0; i < list->nkeys; i++) {
		key = rcu_dereference_protected(list->keys[i],
						rwsem_is_locked(&ring->sem));
		if (key->type != &key_type_blacklist) {
			ret = -EKEYREJECTED;
			goto out;
		}
		if (!blacklist_match(key, description))
			continue;
		ret = key_permission(make_key_ref(key, 1), KEY_SEARCH);
		if (ret)
			goto out;
		ret = key_validate(key);
		if (!ret)
			ret = -EKEYREJECTED;
		goto out;
	}
out:
	rcu_read_unlock();
	up_read(&ring->sem);
	return ret;
}

int is_hash_blacklisted(const u8 *hash, size_t hash_len, const char *type)
{
	static const char hex[] = "0123456789abcdef";
	size_t type_len, i;
	char *buffer, *p;
	int ret;

	if (!blacklist_keyring)
		return -ENODEV;
	if (!hash || !hash_len || !type || !*type)
		return -EINVAL;
	type_len = strlen(type);
	if (type_len > SIZE_MAX - 2 ||
	    hash_len > (SIZE_MAX - type_len - 2) / 2)
		return -EOVERFLOW;
	buffer = kmalloc(type_len + 1 + hash_len * 2 + 1, GFP_KERNEL);
	if (!buffer)
		return -ENOMEM;
	p = buffer;
	memcpy(p, type, type_len);
	p += type_len;
	*p++ = ':';
	for (i = 0; i < hash_len; i++) {
		*p++ = hex[hash[i] >> 4];
		*p++ = hex[hash[i] & 15];
	}
	*p = 0;

	ret = blacklist_search(buffer);
	kfree(buffer);
	return ret;
}
EXPORT_SYMBOL_GPL(is_hash_blacklisted);

/* Device init precedes the existing late certificate list loading. */
static int __init blacklist_init(void)
{
	const char *const *bl;

	if (register_key_type(&key_type_blacklist) < 0)
		panic("Can't allocate system blacklist key type");
	/* Only the static subsystem owns the ring.  Ordinary root has
	 * view/read/search, not link/write/setattr or root-can-clear.
	 * Explicit lifetime protection applies before serial publication.
	 */
	blacklist_keyring =
		keyring_alloc(".blacklist", KUIDT_INIT(0), KGIDT_INIT(0),
			      current_cred(),
			      (KEY_POS_ALL & ~KEY_POS_SETATTR) |
			      KEY_USR_VIEW | KEY_USR_READ | KEY_USR_SEARCH,
			      KEY_ALLOC_NOT_IN_QUOTA | KEY_ALLOC_SET_KEEP,
			      NULL);
	if (IS_ERR(blacklist_keyring))
		panic("Can't allocate system blacklist keyring");
	for (bl = blacklist_hashes; *bl; bl++)
		if (mark_hash_blacklisted(*bl) < 0)
			panic("Can't load configured system blacklist");
	return 0;
}
device_initcall(blacklist_init);
