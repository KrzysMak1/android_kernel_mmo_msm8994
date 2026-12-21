// SPDX-License-Identifier: GPL-2.0-only
/*
 * BPF hash with a shared LRU.
 *
 * Copyright (c) 2011-2014 PLUMgrid, http://plumgrid.com
 * Copyright (c) 2016 Facebook
 *
 * Adapted from the BPF hashtab and LRU map operations in Linux stable
 * v5.15.180 (Martin KaFai Lau's BPF_MAP_TYPE_LRU_HASH). Use one exact
 * recency list on this small target rather than importing the newer
 * per-CPU batches, lockless hash lookup, and node reuse scheme.
 */
#include <linux/bpf.h>
#include <linux/completion.h>
#include <linux/err.h>
#include <linux/jhash.h>
#include <linux/list.h>
#include <linux/log2.h>
#include <linux/random.h>
#include <linux/rculist.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include "ebpf.h"

#define LRU_HASH_MAX_BYTES	SZ_1M
#define LRU_HASH_MIN_RESERVE	64U

struct lru_hash;

struct lru_hash_node {
	struct hlist_node hash_node;
	struct list_head list;
	struct rcu_head rcu;
	struct lru_hash *owner;
	u32 hash;
	u8 data[] __aligned(8);
};

struct lru_hash {
	struct bpf_map map;
	/* Protect buckets, recency, free nodes and retire accounting. */
	spinlock_t lock;
	struct list_head active;
	struct list_head free;
	struct completion drained;
	u32 retired;
	bool closing;
	u32 count;
	u32 value_offset;
	u32 n_buckets;
	u32 seed;
	struct hlist_head *buckets;
};

static inline struct hlist_head *lru_bucket(struct lru_hash *ht, u32 hash)
{
	return &ht->buckets[hash & (ht->n_buckets - 1)];
}

/* Called with the table lock held. */
static struct lru_hash_node *lru_find(struct lru_hash *ht, u32 hash,
				      const void *key)
{
	struct lru_hash_node *node;

	hlist_for_each_entry(node, lru_bucket(ht, hash), hash_node)
		if (node->hash == hash &&
		    !memcmp(node->data, key, ht->map.key_size))
			return node;

	return NULL;
}

static void lru_hash_free_nodes(struct lru_hash *ht)
{
	struct lru_hash_node *node, *next;

	list_for_each_entry_safe(node, next, &ht->active, list)
		kfree(node);
	list_for_each_entry_safe(node, next, &ht->free, list)
		kfree(node);

	kfree(ht->buckets);
	kfree(ht);
}

static u32 lru_slab_charge(u32 size)
{
	return max_t(u32, KMALLOC_MIN_SIZE, roundup_pow_of_two(size));
}

static struct bpf_map *lru_hash_alloc(union bpf_attr *attr)
{
	struct lru_hash *ht;
	u32 buckets, reserve, elem_size, pool_size, i, offset;
	unsigned int gfp = GFP_USER | __GFP_NOWARN;

	if (!attr->key_size || !attr->value_size || !attr->max_entries)
		return ERR_PTR(-EINVAL);

	/* map_create() also bounds the key and value sizes for all map types. */
	if (attr->key_size > MAX_BPF_STACK || attr->value_size > SZ_4K ||
	    attr->max_entries > 16384)
		return ERR_PTR(-E2BIG);

	buckets = roundup_pow_of_two(attr->max_entries);
	offset = round_up(attr->key_size, 8);
	elem_size = sizeof(struct lru_hash_node) + offset +
		    round_up(attr->value_size, 8);

	/*
	 * Full table plus replacement headroom while old value pointers
	 * remain valid through RCU. Account for all storage at creation,
	 * including node slab rounding and the bucket array.
	 */
	reserve = max(attr->max_entries, LRU_HASH_MIN_RESERVE);
	pool_size = attr->max_entries + reserve;
	if ((u64)pool_size * lru_slab_charge(elem_size) +
	    lru_slab_charge(buckets * sizeof(struct hlist_head)) +
	    lru_slab_charge(sizeof(*ht)) > LRU_HASH_MAX_BYTES)
		return ERR_PTR(-E2BIG);

	ht = kzalloc(sizeof(*ht), gfp);
	if (!ht)
		return ERR_PTR(-ENOMEM);

	INIT_LIST_HEAD(&ht->active);
	INIT_LIST_HEAD(&ht->free);
	init_completion(&ht->drained);
	spin_lock_init(&ht->lock);
	get_random_bytes(&ht->seed, sizeof(ht->seed));
	ht->map.key_size = attr->key_size;
	ht->map.value_size = attr->value_size;
	ht->map.max_entries = attr->max_entries;
	ht->value_offset = offset;
	ht->n_buckets = buckets;
	ht->buckets = kcalloc(buckets, sizeof(struct hlist_head), gfp);
	if (!ht->buckets)
		goto nomem;

	for (i = 0; i < pool_size; i++) {
		struct lru_hash_node *node = kzalloc(elem_size, gfp);

		if (!node)
			goto nomem;

		node->owner = ht;
		list_add(&node->list, &ht->free);
	}

	return &ht->map;

nomem:
	lru_hash_free_nodes(ht);
	return ERR_PTR(-ENOMEM);
}

static void lru_hash_recycle(struct rcu_head *rcu)
{
	struct lru_hash_node *node = container_of(rcu, struct lru_hash_node, rcu);
	struct lru_hash *ht = node->owner;
	unsigned long irqflags;

	spin_lock_irqsave(&ht->lock, irqflags);
	list_add(&node->list, &ht->free);
	if (!--ht->retired && ht->closing)
		complete(&ht->drained);
	spin_unlock_irqrestore(&ht->lock, irqflags);
}

/* Retired nodes must not be used by a new key until all value users exit. */
static void lru_hash_unlink(struct lru_hash *ht, struct lru_hash_node *node)
{
	hlist_del(&node->hash_node);
	list_del(&node->list);
	ht->count--;
	ht->retired++;
	call_rcu(&node->rcu, lru_hash_recycle);
}

static void *lru_hash_lookup(struct bpf_map *map, void *key, bool touch)
{
	struct lru_hash *ht = container_of(map, struct lru_hash, map);
	struct lru_hash_node *node;
	unsigned long irqflags;
	u32 hash = jhash(key, map->key_size, ht->seed);
	void *value = NULL;

	WARN_ON_ONCE(!rcu_read_lock_held());
	spin_lock_irqsave(&ht->lock, irqflags);
	node = lru_find(ht, hash, key);
	if (node) {
		if (touch)
			list_move(&node->list, &ht->active);
		value = node->data + ht->value_offset;
	}
	spin_unlock_irqrestore(&ht->lock, irqflags);

	return value;
}

static void *lru_hash_lookup_elem(struct bpf_map *map, void *key)
{
	return lru_hash_lookup(map, key, true);
}

static void *lru_hash_lookup_elem_sys(struct bpf_map *map, void *key)
{
	return lru_hash_lookup(map, key, false);
}

static int lru_hash_update_elem(struct bpf_map *map, void *key, void *value,
				u64 flags)
{
	struct lru_hash *ht = container_of(map, struct lru_hash, map);
	struct lru_hash_node *victim, *node;
	unsigned long irqflags;
	u32 hash;
	int ret = 0;

	if (flags > BPF_EXIST)
		return -EINVAL;

	WARN_ON_ONCE(!rcu_read_lock_held());
	hash = jhash(key, map->key_size, ht->seed);
	spin_lock_irqsave(&ht->lock, irqflags);

	victim = lru_find(ht, hash, key);
	if (victim && flags == BPF_NOEXIST) {
		ret = -EEXIST;
		goto unlock;
	}
	if (!victim && flags == BPF_EXIST) {
		ret = -ENOENT;
		goto unlock;
	}
	if (list_empty(&ht->free)) {
		/* Preserve the full table if all spare nodes are in RCU. */
		ret = -ENOMEM;
		goto unlock;
	}

	node = list_first_entry(&ht->free, struct lru_hash_node, list);
	list_del(&node->list);
	node->hash = hash;
	memcpy(node->data, key, map->key_size);
	memcpy(node->data + ht->value_offset, value, map->value_size);

	if (!victim && ht->count == map->max_entries)
		victim = list_entry(ht->active.prev, struct lru_hash_node, list);
	if (victim)
		lru_hash_unlink(ht, victim);

	hlist_add_head(&node->hash_node, lru_bucket(ht, hash));
	list_add(&node->list, &ht->active);
	ht->count++;
unlock:
	spin_unlock_irqrestore(&ht->lock, irqflags);
	return ret;
}

static int lru_hash_delete_elem(struct bpf_map *map, void *key)
{
	struct lru_hash *ht = container_of(map, struct lru_hash, map);
	struct lru_hash_node *node;
	unsigned long irqflags;
	u32 hash = jhash(key, map->key_size, ht->seed);
	int ret = -ENOENT;

	spin_lock_irqsave(&ht->lock, irqflags);
	node = lru_find(ht, hash, key);
	if (node) {
		lru_hash_unlink(ht, node);
		ret = 0;
	}
	spin_unlock_irqrestore(&ht->lock, irqflags);
	return ret;
}

static int lru_hash_get_next_key(struct bpf_map *map, void *key, void *next_key)
{
	struct lru_hash *ht = container_of(map, struct lru_hash, map);
	struct lru_hash_node *node, *next = NULL;
	u32 i, hash = key ? jhash(key, map->key_size, ht->seed) : 0;
	unsigned long irqflags;

	spin_lock_irqsave(&ht->lock, irqflags);
	node = key ? lru_find(ht, hash, key) : NULL;
	i = 0;
	if (node) {
		next = hlist_entry_safe(node->hash_node.next,
					struct lru_hash_node, hash_node);
		i = (hash & (ht->n_buckets - 1)) + 1;
	}

	for (; !next && i < ht->n_buckets; i++)
		next = hlist_entry_safe(ht->buckets[i].first,
					struct lru_hash_node, hash_node);

	if (next)
		memcpy(next_key, next->data, map->key_size);
	spin_unlock_irqrestore(&ht->lock, irqflags);
	return next ? 0 : -ENOENT;
}

static void lru_hash_free(struct bpf_map *map)
{
	struct lru_hash *ht = container_of(map, struct lru_hash, map);
	unsigned long irqflags;
	bool pending;

	/* All fd and program refs are gone. Finish outstanding value users. */
	synchronize_rcu();

	spin_lock_irqsave(&ht->lock, irqflags);
	ht->closing = true;
	pending = ht->retired != 0;
	spin_unlock_irqrestore(&ht->lock, irqflags);

	if (pending) {
		wait_for_completion(&ht->drained);
		/* Last callback signals before releasing the table lock. */
		spin_lock_irqsave(&ht->lock, irqflags);
		spin_unlock_irqrestore(&ht->lock, irqflags);
	}
	lru_hash_free_nodes(ht);
}

static const struct bpf_map_ops lru_hash_ops = {
	.map_alloc = lru_hash_alloc,
	.map_free = lru_hash_free,
	.map_get_next_key = lru_hash_get_next_key,
	.map_lookup_elem_sys_only = lru_hash_lookup_elem_sys,
	.map_lookup_elem = lru_hash_lookup_elem,
	.map_update_elem = lru_hash_update_elem,
	.map_delete_elem = lru_hash_delete_elem,
};

static struct bpf_map_type_list lru_hash_type __read_mostly = {
	.ops = &lru_hash_ops,
	.type = BPF_MAP_TYPE_LRU_HASH,
};

static int __init register_lru_hash_map(void)
{
	bpf_register_map_type(&lru_hash_type);
	return 0;
}
late_initcall(register_lru_hash_map);
