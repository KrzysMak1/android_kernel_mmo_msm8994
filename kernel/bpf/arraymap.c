/* Copyright (c) 2011-2014 PLUMgrid, http://plumgrid.com
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of version 2 of the GNU General Public
 * License as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 */
#include <linux/bpf.h>
#include <linux/err.h>
#include <linux/vmalloc.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/percpu.h>
#include <linux/sizes.h>
#include "ebpf.h"

struct bpf_array {
	struct bpf_map map;
	u32 elem_size;
	union {
		char value[0] __aligned(8);
		void __percpu *pptrs[0] __aligned(8);
	};
};

/* Called from syscall */
static struct bpf_map *__array_map_alloc(union bpf_attr *attr, bool percpu)
{
	struct bpf_array *array;
	u32 elem_size, array_size, i;

	/* check sanity of attributes */
	if (attr->max_entries == 0 || attr->key_size != 4 ||
	    attr->value_size == 0)
		return ERR_PTR(-EINVAL);

	elem_size = round_up(attr->value_size, 8);

	/* Check round_up into zero and allocations before size conversion. */
	if (elem_size == 0)
		return ERR_PTR(-ENOMEM);
	if (percpu) {
		if (elem_size > SZ_4K ||
		    attr->max_entries > (SZ_1M - sizeof(*array)) / sizeof(void *))
			return ERR_PTR(-E2BIG);
		array_size = sizeof(*array) + attr->max_entries * sizeof(void *);
		/* Count possible CPUs, not just those currently online. */
		if ((u64)attr->max_entries * elem_size * num_possible_cpus() >
		    SZ_1M - array_size)
			return ERR_PTR(-E2BIG);
	} else {
		if (attr->max_entries > (U32_MAX - sizeof(*array)) / elem_size)
			return ERR_PTR(-ENOMEM);
		array_size = sizeof(*array) + attr->max_entries * elem_size;
	}

	/* allocate all map elements and zero-initialize them */
	array = kzalloc(array_size, GFP_USER | __GFP_NOWARN);
	if (!array) {
		array = vzalloc(array_size);
		if (!array)
			return ERR_PTR(-ENOMEM);
	}

	/* copy mandatory map attributes */
	array->map.key_size = attr->key_size;
	array->map.value_size = attr->value_size;
	array->map.max_entries = attr->max_entries;

	array->elem_size = elem_size;
	if (percpu) {
		for (i = 0; i < attr->max_entries; i++) {
			array->pptrs[i] = __alloc_percpu(elem_size, 8);
			if (!array->pptrs[i])
				goto free_percpu_storage;
		}
	}

	return &array->map;

free_percpu_storage:
	while (i)
		free_percpu(array->pptrs[--i]);
	kvfree(array);
	return ERR_PTR(-ENOMEM);
}

static struct bpf_map *array_map_alloc(union bpf_attr *attr)
{
	return __array_map_alloc(attr, false);
}

static struct bpf_map *percpu_array_map_alloc(union bpf_attr *attr)
{
	return __array_map_alloc(attr, true);
}

/* Called from syscall or from eBPF program */
static void *array_map_lookup_elem(struct bpf_map *map, void *key)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index = *(u32 *)key;

	if (index >= array->map.max_entries)
		return NULL;

	return array->value + array->elem_size * index;
}

/* Called by eBPF with migration prevented throughout program execution. */
static void *percpu_array_map_lookup_elem(struct bpf_map *map, void *key)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index = *(u32 *)key;

	if (index >= map->max_entries)
		return NULL;

	return this_cpu_ptr(array->pptrs[index]);
}

u32 bpf_percpu_array_user_size(const struct bpf_map *map)
{
	/* A possible CPU's slot exists even when that CPU is offline. */
	return round_up(map->value_size, 8) * num_possible_cpus();
}

int bpf_percpu_array_copy(struct bpf_map *map, const void *key, void *value)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index = *(const u32 *)key;
	unsigned int cpu;
	u8 *out = value;

	if (index >= map->max_entries)
		return -ENOENT;

	for_each_possible_cpu(cpu) {
		memcpy(out, per_cpu_ptr(array->pptrs[index], cpu), map->value_size);
		/* Padding is in the UAPI vector, not part of a map value. */
		memset(out + map->value_size, 0, array->elem_size - map->value_size);
		out += array->elem_size;
	}

	return 0;
}

/* Called from syscall */
static int array_map_get_next_key(struct bpf_map *map, void *key, void *next_key)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index = key ? *(u32 *)key : U32_MAX;
	u32 *next = (u32 *)next_key;

	if (index >= array->map.max_entries) {
		*next = 0;
		return 0;
	}

	if (index == array->map.max_entries - 1)
		return -ENOENT;

	*next = index + 1;
	return 0;
}

static int array_map_check_update(struct bpf_map *map, u32 index, u64 map_flags)
{
	if (map_flags > BPF_EXIST)
		/* unknown flags */
		return -EINVAL;

	if (index >= map->max_entries)
		/* all elements were pre-allocated, cannot insert a new one */
		return -E2BIG;

	if (map_flags == BPF_NOEXIST)
		/* all elements already exist */
		return -EEXIST;

	return 0;
}

/* Called from syscall or from eBPF program. */
static int array_map_update_elem(struct bpf_map *map, void *key, void *value,
				 u64 map_flags)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index = *(u32 *)key;
	int err = array_map_check_update(map, index, map_flags);

	if (err)
		return err;
	if (map->map_type == BPF_MAP_TYPE_PERCPU_ARRAY)
		memcpy(this_cpu_ptr(array->pptrs[index]), value, map->value_size);
	else
		memcpy(array->value + array->elem_size * index, value, map->value_size);
	return 0;
}

/* The syscall accesses a vector; eBPF helpers access one local slot. */
int bpf_percpu_array_update(struct bpf_map *map, const void *key,
			    const void *value, u64 flags)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index = *(const u32 *)key;
	const u8 *in = value;
	unsigned int cpu;
	int err = array_map_check_update(map, index, flags);

	if (err)
		return err;
	for_each_possible_cpu(cpu) {
		memcpy(per_cpu_ptr(array->pptrs[index], cpu), in, map->value_size);
		in += array->elem_size;
	}

	return 0;
}

/* Called from syscall or from eBPF program */
static int array_map_delete_elem(struct bpf_map *map, void *key)
{
	return -EINVAL;
}

/* Called when map->refcnt goes to zero, either from workqueue or from syscall */
static void array_map_free(struct bpf_map *map)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 i;

	/* at this point bpf_prog->aux->refcnt == 0 and this map->refcnt == 0,
	 * so the programs (can be more than one that used this map) were
	 * disconnected from events. Wait for outstanding programs to complete
	 * and free the array
	 */
	synchronize_rcu();

	if (map->map_type == BPF_MAP_TYPE_PERCPU_ARRAY)
		for (i = 0; i < map->max_entries; i++)
			free_percpu(array->pptrs[i]);
	kvfree(array);
}

static const struct bpf_map_ops array_ops = {
	.map_alloc = array_map_alloc,
	.map_free = array_map_free,
	.map_get_next_key = array_map_get_next_key,
	.map_lookup_elem = array_map_lookup_elem,
	.map_update_elem = array_map_update_elem,
	.map_delete_elem = array_map_delete_elem,
};

static struct bpf_map_type_list array_type __read_mostly = {
	.ops = &array_ops,
	.type = BPF_MAP_TYPE_ARRAY,
};

static const struct bpf_map_ops percpu_array_ops = {
	.map_alloc = percpu_array_map_alloc,
	.map_free = array_map_free,
	.map_get_next_key = array_map_get_next_key,
	.map_lookup_elem = percpu_array_map_lookup_elem,
	.map_update_elem = array_map_update_elem,
	.map_delete_elem = array_map_delete_elem,
};

static struct bpf_map_type_list percpu_array_type __read_mostly = {
	.ops = &percpu_array_ops,
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
};

static int __init register_array_map(void)
{
	bpf_register_map_type(&array_type);
	bpf_register_map_type(&percpu_array_type);
	return 0;
}
late_initcall(register_array_map);
