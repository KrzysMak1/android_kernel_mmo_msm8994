// SPDX-License-Identifier: GPL-2.0-only
/*
 * BPF longest-prefix match trie.
 *
 * Copyright (c) 2016,2017 Daniel Mack
 * Copyright (c) 2016 David Herrmann
 *
 * Adapted from Linux stable v5.15.180 kernel/bpf/lpm_trie.c for the
 * privileged 3.10 BPF map ops. Keys are interpreted in network bit order.
 */
#include <linux/bpf.h>
#include <linux/err.h>
#include <linux/log2.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <asm/unaligned.h>

#define LPM_KEY_DATA_MAX	256
#define LPM_VALUE_ALIGN		8
#define LPM_MAX_BYTES		SZ_1M

/*
 * Deleted nodes keep their charge until their grace period completes.
 * Keep the budget alive independently of the map for the pending callbacks.
 */
struct lpm_budget {
	atomic_t refs;
	atomic_t nodes;
	u32 limit;
};

struct lpm_node {
	struct rcu_head rcu;
	struct lpm_node __rcu *child[2];
	struct lpm_budget *budget;
	u32 prefixlen;
	bool intermediate;
	u8 data[] __aligned(LPM_VALUE_ALIGN);
};

struct lpm_trie {
	struct bpf_map map;
	struct lpm_node __rcu *root;
	spinlock_t lock;
	struct lpm_budget *budget;
	u32 n_entries;
	u32 max_prefixlen;
	u32 data_size;
	u32 value_offset;
	u32 node_size;
};

static unsigned int lpm_bit(const u8 *data, u32 index)
{
	return (data[index / 8] >> (7 - index % 8)) & 1;
}

static u32 lpm_match(const struct lpm_node *node, const u8 *data, u32 prefixlen)
{
	u32 limit = min(node->prefixlen, prefixlen);
	u32 n = 0;

	while (n + 8 <= limit) {
		u8 diff = node->data[n / 8] ^ data[n / 8];

		if (diff)
			return n + 8 - fls(diff);
		n += 8;
	}
	while (n < limit && lpm_bit(node->data, n) == lpm_bit(data, n))
		n++;

	return n;
}

static void *lpm_value(const struct lpm_trie *trie, struct lpm_node *node)
{
	return node->data + trie->value_offset;
}

static void lpm_budget_put(struct lpm_budget *budget)
{
	if (atomic_dec_and_test(&budget->refs))
		kfree(budget);
}

static struct lpm_node *lpm_node_alloc(const struct lpm_trie *trie)
{
	struct lpm_budget *budget = trie->budget;
	struct lpm_node *node;

	if (atomic_inc_return(&budget->nodes) > budget->limit)
		goto uncharge;
	node = kzalloc(trie->node_size, GFP_ATOMIC | __GFP_NOWARN);
	if (!node)
		goto uncharge;

	atomic_inc(&budget->refs);
	node->budget = budget;
	return node;

uncharge:
	atomic_dec(&budget->nodes);
	return NULL;
}

static void lpm_node_free(struct lpm_node *node)
{
	struct lpm_budget *budget = node->budget;

	kfree(node);
	atomic_dec(&budget->nodes);
	lpm_budget_put(budget);
}

static void lpm_node_free_rcu(struct rcu_head *rcu)
{
	lpm_node_free(container_of(rcu, struct lpm_node, rcu));
}

/* The caller's RCU read section also covers any use of the returned value. */
static void *trie_lookup_elem(struct bpf_map *map, void *raw_key)
{
	struct lpm_trie *trie = container_of(map, struct lpm_trie, map);
	const struct bpf_lpm_trie_key *key = raw_key;
	u32 prefixlen = get_unaligned(&key->prefixlen);
	struct lpm_node *node, *found = NULL;

	if (prefixlen > trie->max_prefixlen)
		return NULL;

	for (node = rcu_dereference(trie->root); node;) {
		if (lpm_match(node, key->data, prefixlen) < node->prefixlen)
			break;
		if (!READ_ONCE(node->intermediate))
			found = node;
		if (node->prefixlen == prefixlen)
			break;
		node = rcu_dereference(node->child[lpm_bit(key->data,
							  node->prefixlen)]);
	}

	return found ? lpm_value(trie, found) : NULL;
}

static int trie_update_elem(struct bpf_map *map, void *raw_key, void *value,
			   u64 flags)
{
	struct lpm_trie *trie = container_of(map, struct lpm_trie, map);
	const struct bpf_lpm_trie_key *key = raw_key;
	u32 prefixlen = get_unaligned(&key->prefixlen);
	struct lpm_node *node, *fresh, *branch;
	struct lpm_node __rcu **slot = &trie->root;
	unsigned long irq_flags;
	unsigned int bit;
	bool exact, replacing;
	u32 match = 0;
	int ret = 0;

	if (flags > BPF_EXIST || prefixlen > trie->max_prefixlen)
		return -EINVAL;

	spin_lock_irqsave(&trie->lock, irq_flags);
	while ((node = rcu_dereference_protected(*slot,
						 lockdep_is_held(&trie->lock)))) {
		match = lpm_match(node, key->data, prefixlen);
		if (match != node->prefixlen || prefixlen == node->prefixlen)
			break;
		slot = &node->child[lpm_bit(key->data, node->prefixlen)];
	}

	exact = node && match == node->prefixlen && match == prefixlen;
	replacing = exact && !node->intermediate;
	if (replacing && flags == BPF_NOEXIST) {
		ret = -EEXIST;
		goto out;
	}
	if (!replacing && flags == BPF_EXIST) {
		ret = -ENOENT;
		goto out;
	}
	if (!replacing && trie->n_entries >= map->max_entries) {
		ret = -ENOSPC;
		goto out;
	}

	fresh = lpm_node_alloc(trie);
	if (!fresh) {
		ret = -ENOMEM;
		goto out;
	}
	fresh->prefixlen = prefixlen;
	memcpy(fresh->data, key->data, trie->data_size);
	memcpy(lpm_value(trie, fresh), value, map->value_size);

	if (!node) {
		rcu_assign_pointer(*slot, fresh);
	} else if (exact) {
		RCU_INIT_POINTER(fresh->child[0], rcu_access_pointer(node->child[0]));
		RCU_INIT_POINTER(fresh->child[1], rcu_access_pointer(node->child[1]));
		rcu_assign_pointer(*slot, fresh);
		call_rcu(&node->rcu, lpm_node_free_rcu);
	} else if (match == prefixlen) {
		/* The new key is the parent of the existing subtree. */
		bit = lpm_bit(node->data, match);
		RCU_INIT_POINTER(fresh->child[bit], node);
		rcu_assign_pointer(*slot, fresh);
	} else {
		/* Neither key is a prefix of the other: add a branching node. */
		branch = lpm_node_alloc(trie);
		if (!branch) {
			lpm_node_free(fresh);
			ret = -ENOMEM;
			goto out;
		}
		branch->prefixlen = match;
		branch->intermediate = true;
		memcpy(branch->data, node->data, trie->data_size);
		bit = lpm_bit(key->data, match);
		RCU_INIT_POINTER(branch->child[bit], fresh);
		RCU_INIT_POINTER(branch->child[!bit], node);
		rcu_assign_pointer(*slot, branch);
	}
	if (!replacing)
		trie->n_entries++;
out:
	spin_unlock_irqrestore(&trie->lock, irq_flags);
	return ret;
}

static int trie_delete_elem(struct bpf_map *map, void *raw_key)
{
	struct lpm_trie *trie = container_of(map, struct lpm_trie, map);
	const struct bpf_lpm_trie_key *key = raw_key;
	u32 prefixlen = get_unaligned(&key->prefixlen);
	struct lpm_node *node, *parent = NULL, *left, *right, *sibling;
	struct lpm_node __rcu **slot = &trie->root, **parentslot = slot;
	unsigned long irq_flags;
	u32 match = 0;
	int ret = 0;

	if (prefixlen > trie->max_prefixlen)
		return -EINVAL;

	spin_lock_irqsave(&trie->lock, irq_flags);
	while ((node = rcu_dereference_protected(*slot,
						 lockdep_is_held(&trie->lock)))) {
		match = lpm_match(node, key->data, prefixlen);
		if (match != node->prefixlen || prefixlen == node->prefixlen)
			break;
		parent = node;
		parentslot = slot;
		slot = &node->child[lpm_bit(key->data, node->prefixlen)];
	}

	if (!node || match != node->prefixlen || match != prefixlen ||
	    node->intermediate) {
		ret = -ENOENT;
		goto out;
	}

	trie->n_entries--;
	left = rcu_access_pointer(node->child[0]);
	right = rcu_access_pointer(node->child[1]);
	if (left && right) {
		WRITE_ONCE(node->intermediate, true);
		goto out;
	}

	if (!left && !right && parent && parent->intermediate) {
		/* Intermediate nodes must always have two children. */
		if (node == rcu_access_pointer(parent->child[0]))
			sibling = rcu_access_pointer(parent->child[1]);
		else
			sibling = rcu_access_pointer(parent->child[0]);
		rcu_assign_pointer(*parentslot, sibling);
		call_rcu(&parent->rcu, lpm_node_free_rcu);
	} else {
		rcu_assign_pointer(*slot, left ? left : right);
	}
	call_rcu(&node->rcu, lpm_node_free_rcu);
out:
	spin_unlock_irqrestore(&trie->lock, irq_flags);
	return ret;
}

/* Return more specific keys first, in left-to-right trie postorder. */
static int trie_get_next_key(struct bpf_map *map, void *raw_key, void *raw_next)
{
	struct lpm_trie *trie = container_of(map, struct lpm_trie, map);
	const struct bpf_lpm_trie_key *key = raw_key;
	struct bpf_lpm_trie_key *next = raw_next;
	struct lpm_node **path = NULL;
	struct lpm_node *root, *node, *parent, *child;
	u32 prefixlen = key ? get_unaligned(&key->prefixlen) : 0;
	unsigned long irq_flags;
	u32 depth = 0, match = 0;
	int ret = -ENOENT;

	if (key && prefixlen <= trie->max_prefixlen) {
		path = kmalloc_array(trie->max_prefixlen + 1, sizeof(*path),
				     GFP_ATOMIC | __GFP_NOWARN);
		if (!path)
			return -ENOMEM;
	}

	spin_lock_irqsave(&trie->lock, irq_flags);
	root = rcu_dereference_protected(trie->root, lockdep_is_held(&trie->lock));
	if (!root)
		goto out;
	if (!path)
		goto first;

	for (node = root; node;) {
		path[depth++] = node;
		match = lpm_match(node, key->data, prefixlen);
		if (match != node->prefixlen || prefixlen == node->prefixlen)
			break;
		node = rcu_access_pointer(node->child[lpm_bit(key->data,
							    node->prefixlen)]);
	}
	if (!node || match != node->prefixlen || match != prefixlen ||
	    node->intermediate)
		goto first;

	while (depth > 1) {
		parent = path[depth - 2];
		child = rcu_access_pointer(parent->child[0]);
		if (node == child) {
			child = rcu_access_pointer(parent->child[1]);
			if (child) {
				root = child;
				goto first;
			}
		}
		if (!parent->intermediate) {
			node = parent;
			goto found;
		}
		node = parent;
		depth--;
	}
	goto out;

first:
	for (node = root;; node = child) {
		child = rcu_access_pointer(node->child[0]);
		if (!child)
			child = rcu_access_pointer(node->child[1]);
		if (!child)
			break;
	}
found:
	/* Search under the writer lock never yields an intermediate leaf. */
	next->prefixlen = node->prefixlen;
	memcpy(next->data, node->data, trie->data_size);
	ret = 0;
out:
	spin_unlock_irqrestore(&trie->lock, irq_flags);
	kfree(path);
	return ret;
}

/* Round charges conservatively, including the architecture's slab minimum. */
static u32 lpm_kmalloc_charge(u32 size)
{
	return max_t(u32, KMALLOC_MIN_SIZE, roundup_pow_of_two(size));
}

static struct bpf_map *trie_alloc(union bpf_attr *attr)
{
	struct lpm_trie *trie;
	struct lpm_budget *budget;
	u32 data_size, value_offset, node_size, charge, limit;

	BUILD_BUG_ON(offsetof(struct lpm_node, data) % LPM_VALUE_ALIGN);
	if (attr->map_flags != BPF_F_NO_PREALLOC || !attr->max_entries ||
	    attr->key_size <= sizeof(struct bpf_lpm_trie_key) ||
	    attr->key_size > sizeof(struct bpf_lpm_trie_key) + LPM_KEY_DATA_MAX ||
	    !attr->value_size || attr->value_size > SZ_4K)
		return ERR_PTR(-EINVAL);

	data_size = attr->key_size - sizeof(struct bpf_lpm_trie_key);
	value_offset = ALIGN(data_size, LPM_VALUE_ALIGN);
	node_size = sizeof(struct lpm_node) + value_offset + attr->value_size;
	charge = lpm_kmalloc_charge(node_size);
	limit = (LPM_MAX_BYTES - lpm_kmalloc_charge(sizeof(*trie)) -
		 lpm_kmalloc_charge(sizeof(*budget))) / charge;

	/* Leave room for branches and a two-node insertion at the entry cap. */
	if ((u64)attr->max_entries * 2 + 2 > limit)
		return ERR_PTR(-E2BIG);

	trie = kzalloc(sizeof(*trie), GFP_USER);
	if (!trie)
		return ERR_PTR(-ENOMEM);
	budget = kzalloc(sizeof(*budget), GFP_USER);
	if (!budget) {
		kfree(trie);
		return ERR_PTR(-ENOMEM);
	}
	atomic_set(&budget->refs, 1);
	atomic_set(&budget->nodes, 0);
	budget->limit = limit;

	trie->map.key_size = attr->key_size;
	trie->map.value_size = attr->value_size;
	trie->map.max_entries = attr->max_entries;
	trie->budget = budget;
	trie->max_prefixlen = data_size * 8;
	trie->data_size = data_size;
	trie->value_offset = value_offset;
	trie->node_size = node_size;
	spin_lock_init(&trie->lock);
	return &trie->map;
}

static void trie_free(struct bpf_map *map)
{
	struct lpm_trie *trie = container_of(map, struct lpm_trie, map);
	struct lpm_node __rcu **slot;
	struct lpm_node *node;

	synchronize_rcu();

	/* No callers remain. Free live leaves without recursive kernel stacks. */
	while (rcu_access_pointer(trie->root)) {
		slot = &trie->root;
		for (;;) {
			node = rcu_dereference_protected(*slot, 1);
			if (rcu_access_pointer(node->child[0]))
				slot = &node->child[0];
			else if (rcu_access_pointer(node->child[1]))
				slot = &node->child[1];
			else
				break;
		}
		RCU_INIT_POINTER(*slot, NULL);
		lpm_node_free(node);
		cond_resched();
	}

	lpm_budget_put(trie->budget);
	kfree(trie);
}

static const struct bpf_map_ops trie_ops = {
	.map_alloc = trie_alloc,
	.map_free = trie_free,
	.map_get_next_key = trie_get_next_key,
	.map_lookup_elem = trie_lookup_elem,
	.map_update_elem = trie_update_elem,
	.map_delete_elem = trie_delete_elem,
};

static struct bpf_map_type_list trie_type __read_mostly = {
	.ops = &trie_ops,
	.type = BPF_MAP_TYPE_LPM_TRIE,
};

static int __init register_trie_map(void)
{
	bpf_register_map_type(&trie_type);
	return 0;
}
late_initcall(register_trie_map);
