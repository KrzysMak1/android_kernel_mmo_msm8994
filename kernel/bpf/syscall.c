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
#include <linux/sizes.h>
#include <linux/syscalls.h>
#include <linux/slab.h>
#include <linux/anon_inodes.h>
#include <linux/idr.h>
#include <linux/file.h>
#include <linux/license.h>
#include "ebpf.h"
#include <linux/version.h>

static LIST_HEAD(bpf_map_types);

/* Separate lifetime ID namespaces, following upstream's cyclic allocator. */
static DEFINE_IDR(bpf_map_ids);
static DEFINE_IDR(bpf_prog_ids);
static DEFINE_SPINLOCK(bpf_map_id_lock);
static DEFINE_SPINLOCK(bpf_prog_id_lock);

static int bpf_obj_alloc_id(struct idr *ids, spinlock_t *lock, void *obj)
{
	int id;

	idr_preload(GFP_KERNEL);
	spin_lock_bh(lock);
	id = idr_alloc_cyclic(ids, obj, 1, INT_MAX, GFP_ATOMIC);
	spin_unlock_bh(lock);
	idr_preload_end();

	return id;
}

static void bpf_obj_free_id(struct idr *ids, spinlock_t *lock, u32 id)
{
	if (!id)
		return;

	spin_lock_bh(lock);
	idr_remove(ids, id);
	spin_unlock_bh(lock);
}

void bpf_prog_free_id(u32 id)
{
	bpf_obj_free_id(&bpf_prog_ids, &bpf_prog_id_lock, id);
}

static struct bpf_map *find_and_alloc_map(union bpf_attr *attr)
{
	struct bpf_map_type_list *tl;
	struct bpf_map *map;

	list_for_each_entry(tl, &bpf_map_types, list_node) {
		if (tl->type == attr->map_type) {
			map = tl->ops->map_alloc(attr);
			if (IS_ERR(map))
				return map;
			map->ops = tl->ops;
			map->map_type = attr->map_type;
			map->map_flags = attr->map_flags;
			return map;
		}
	}
	return ERR_PTR(-EINVAL);
}

/* boot time registration of different map implementations */
void bpf_register_map_type(struct bpf_map_type_list *tl)
{
	list_add(&tl->list_node, &bpf_map_types);
}

/* called from workqueue */
static void bpf_map_free_deferred(struct work_struct *work)
{
	struct bpf_map *map = container_of(work, struct bpf_map, work);

	/* Last reference is gone; no fd or pin can see this ID again. */
	bpf_obj_free_id(&bpf_map_ids, &bpf_map_id_lock, map->id);
	map->ops->map_free(map);
}

/* decrement map refcnt and schedule it for freeing via workqueue
 * (unrelying map implementation ops->map_free() might sleep)
 */
void bpf_map_put(struct bpf_map *map)
{
	if (atomic_dec_and_test(&map->refcnt)) {
		INIT_WORK(&map->work, bpf_map_free_deferred);
		schedule_work(&map->work);
	}
}

static int bpf_map_release(struct inode *inode, struct file *filp)
{
	struct bpf_map *map = filp->private_data;

	bpf_map_put(map);
	return 0;
}

static const struct file_operations bpf_map_fops = {
	.release = bpf_map_release,
};

/* Every increment starts from an already live fd/inode reference. */
#define BPF_MAX_REFCNT 32768

struct bpf_map *bpf_map_inc(struct bpf_map *map)
{
	return atomic_add_unless(&map->refcnt, 1, BPF_MAX_REFCNT) ?
	       map : ERR_PTR(-EBUSY);
}

struct bpf_prog *bpf_prog_inc(struct bpf_prog *prog)
{
	return atomic_add_unless(&prog->aux->refcnt, 1, BPF_MAX_REFCNT) ?
	       prog : ERR_PTR(-EBUSY);
}

int bpf_map_new_fd(struct bpf_map *map, int flags)
{
	return anon_inode_getfd("bpf-map", &bpf_map_fops, map, flags | O_CLOEXEC);
}

/* helper macro to check that unused fields 'union bpf_attr' are zero */
#define CHECK_ATTR(CMD) \
	memchr_inv((void *) &attr->CMD##_LAST_FIELD + \
		   sizeof(attr->CMD##_LAST_FIELD), 0, \
		   sizeof(*attr) - \
		   offsetof(union bpf_attr, CMD##_LAST_FIELD) - \
		   sizeof(attr->CMD##_LAST_FIELD)) != NULL

#define BPF_MAP_CREATE_LAST_FIELD map_flags
/* called via syscall */
static int map_create(union bpf_attr *attr)
{
	struct bpf_map *map;
	int err;

	err = CHECK_ATTR(BPF_MAP_CREATE);
	if (err)
		return -EINVAL;
	if (attr->map_type == BPF_MAP_TYPE_LPM_TRIE) {
		if (attr->map_flags != BPF_F_NO_PREALLOC)
			return -EINVAL;
	} else if (attr->map_type == BPF_MAP_TYPE_ARRAY) {
		if (attr->map_flags & ~BPF_F_RDONLY_PROG)
			return -EINVAL;
	} else if (attr->map_flags) {
		return -EINVAL;
	}

	/* Small device; bound individual allocations and size calculations.
	 * This early ABI has no later per-user locked-memory accounting.
	 */
	if (attr->key_size > 512 || attr->value_size > 4096 ||
	    attr->max_entries > 16384 ||
	    (u64)attr->max_entries * (attr->key_size + attr->value_size) > SZ_1M)
		return -E2BIG;

	/* find map type and init map: hashtable vs rbtree vs bloom vs ... */
	map = find_and_alloc_map(attr);
	if (IS_ERR(map))
		return PTR_ERR(map);

	atomic_set(&map->refcnt, 1);
	spin_lock_init(&map->write_lock);
	map->active_writes = 0;
	map->frozen = false;

	err = bpf_obj_alloc_id(&bpf_map_ids, &bpf_map_id_lock, map);
	if (err < 0)
		goto free_map;
	map->id = err;

	err = bpf_map_new_fd(map, O_RDWR);
	if (err < 0)
		goto free_id;

	return err;

free_id:
	bpf_obj_free_id(&bpf_map_ids, &bpf_map_id_lock, map->id);
free_map:
	map->ops->map_free(map);
	return err;
}

/* if error is returned, fd is released.
 * On success caller should complete fd access with matching fdput()
 */
struct bpf_map *bpf_map_get(struct fd f, fmode_t mode)
{
	struct bpf_map *map;

	if (!f.file)
		return ERR_PTR(-EBADF);

	if (f.file->f_op != &bpf_map_fops) {
		fdput(f);
		return ERR_PTR(-EINVAL);
	}

	if ((f.file->f_mode & mode) != mode) {
		fdput(f);
		return ERR_PTR(-EPERM);
	}

	map = f.file->private_data;

	return map;
}

/* helper to convert user pointers passed inside __aligned_u64 fields */
static void __user *u64_to_ptr(__u64 val)
{
	return (void __user *) (unsigned long) val;
}

static u32 bpf_map_user_value_size(const struct bpf_map *map)
{
	if (map->map_type == BPF_MAP_TYPE_PERCPU_ARRAY)
		return bpf_percpu_array_user_size(map);
	return map->value_size;
}

/* last field in 'union bpf_attr' used by this command */
#define BPF_MAP_LOOKUP_ELEM_LAST_FIELD value

static int map_lookup_elem(union bpf_attr *attr)
{
	void __user *ukey = u64_to_ptr(attr->key);
	void __user *uvalue = u64_to_ptr(attr->value);
	int ufd = attr->map_fd;
	struct fd f;
	struct bpf_map *map;
	void *key, *value, *ptr;
	u32 value_size;
	int err;

	if (CHECK_ATTR(BPF_MAP_LOOKUP_ELEM))
		return -EINVAL;

	f = fdget(ufd);
	map = bpf_map_get(f, FMODE_READ);
	if (IS_ERR(map))
		return PTR_ERR(map);

	err = -ENOMEM;
	key = kmalloc(map->key_size, GFP_USER);
	if (!key)
		goto err_put;

	err = -EFAULT;
	if (copy_from_user(key, ukey, map->key_size) != 0)
		goto free_key;

	err = -ENOMEM;
	value_size = bpf_map_user_value_size(map);
	value = kmalloc(value_size, GFP_USER);
	if (!value)
		goto free_key;

	rcu_read_lock();
	if (map->map_type == BPF_MAP_TYPE_PERCPU_ARRAY) {
		err = bpf_percpu_array_copy(map, key, value);
	} else {
		if (map->ops->map_lookup_elem_sys_only)
			ptr = map->ops->map_lookup_elem_sys_only(map, key);
		else
			ptr = map->ops->map_lookup_elem(map, key);
		err = -ENOENT;
		if (ptr) {
			memcpy(value, ptr, map->value_size);
			err = 0;
		}
	}
	rcu_read_unlock();

	if (err)
		goto free_value;

	err = -EFAULT;
	if (copy_to_user(uvalue, value, value_size) != 0)
		goto free_value;

	err = 0;

free_value:
	kfree(value);
free_key:
	kfree(key);
err_put:
	fdput(f);
	return err;
}

/* A freeze may not succeed while an admitted syscall write is in flight.
 * Do not hold this lock over user copies or entry operations.
 */
static bool map_write_begin(struct bpf_map *map)
{
	bool allowed;

	spin_lock(&map->write_lock);
	allowed = !map->frozen;
	if (allowed)
		map->active_writes++;
	spin_unlock(&map->write_lock);
	return allowed;
}

static void map_write_end(struct bpf_map *map)
{
	spin_lock(&map->write_lock);
	map->active_writes--;
	spin_unlock(&map->write_lock);
}

#define BPF_MAP_UPDATE_ELEM_LAST_FIELD flags

static int map_update_elem(union bpf_attr *attr)
{
	void __user *ukey = u64_to_ptr(attr->key);
	void __user *uvalue = u64_to_ptr(attr->value);
	int ufd = attr->map_fd;
	struct fd f;
	struct bpf_map *map;
	void *key, *value;
	u32 value_size;
	int err;

	if (CHECK_ATTR(BPF_MAP_UPDATE_ELEM))
		return -EINVAL;

	f = fdget(ufd);
	map = bpf_map_get(f, FMODE_WRITE);
	if (IS_ERR(map))
		return PTR_ERR(map);

	err = -EPERM;
	if (!map_write_begin(map))
		goto err_put;

	err = -ENOMEM;
	key = kmalloc(map->key_size, GFP_USER);
	if (!key)
		goto end_write;

	err = -EFAULT;
	if (copy_from_user(key, ukey, map->key_size) != 0)
		goto free_key;

	err = -ENOMEM;
	value_size = bpf_map_user_value_size(map);
	value = kmalloc(value_size, GFP_USER);
	if (!value)
		goto free_key;

	err = -EFAULT;
	if (copy_from_user(value, uvalue, value_size) != 0)
		goto free_value;

	/* eBPF program that use maps are running under rcu_read_lock(),
	 * therefore all map accessors rely on this fact, so do the same here
	 */
	rcu_read_lock();
	if (map->map_type == BPF_MAP_TYPE_PERCPU_ARRAY)
		err = bpf_percpu_array_update(map, key, value, attr->flags);
	else
		err = map->ops->map_update_elem(map, key, value, attr->flags);
	rcu_read_unlock();

free_value:
	kfree(value);
free_key:
	kfree(key);
end_write:
	map_write_end(map);
err_put:
	fdput(f);
	return err;
}

#define BPF_MAP_DELETE_ELEM_LAST_FIELD key

static int map_delete_elem(union bpf_attr *attr)
{
	void __user *ukey = u64_to_ptr(attr->key);
	int ufd = attr->map_fd;
	struct fd f;
	struct bpf_map *map;
	void *key;
	int err;

	if (CHECK_ATTR(BPF_MAP_DELETE_ELEM))
		return -EINVAL;

	f = fdget(ufd);
	map = bpf_map_get(f, FMODE_WRITE);
	if (IS_ERR(map))
		return PTR_ERR(map);

	err = -EPERM;
	if (!map_write_begin(map))
		goto err_put;

	err = -ENOMEM;
	key = kmalloc(map->key_size, GFP_USER);
	if (!key)
		goto end_write;

	err = -EFAULT;
	if (copy_from_user(key, ukey, map->key_size) != 0)
		goto free_key;

	rcu_read_lock();
	err = map->ops->map_delete_elem(map, key);
	rcu_read_unlock();

free_key:
	kfree(key);
end_write:
	map_write_end(map);
err_put:
	fdput(f);
	return err;
}

#define BPF_MAP_FREEZE_LAST_FIELD map_fd

static int map_freeze(union bpf_attr *attr)
{
	struct bpf_map *map;
	struct fd f;
	int err;

	if (CHECK_ATTR(BPF_MAP_FREEZE))
		return -EINVAL;

	f = fdget(attr->map_fd);
	map = bpf_map_get(f, FMODE_WRITE);
	if (IS_ERR(map))
		return PTR_ERR(map);

	/* An already frozen map has no effective syscall write access. */
	if (READ_ONCE(map->frozen)) {
		err = -EPERM;
		goto err_put;
	}

	spin_lock(&map->write_lock);
	if (map->active_writes || map->frozen) {
		err = -EBUSY;
	} else {
		WRITE_ONCE(map->frozen, true);
		err = 0;
	}
	spin_unlock(&map->write_lock);

err_put:
	fdput(f);
	return err;
}

/* last field in 'union bpf_attr' used by this command */
#define BPF_MAP_GET_NEXT_KEY_LAST_FIELD next_key

static int map_get_next_key(union bpf_attr *attr)
{
	void __user *ukey = u64_to_ptr(attr->key);
	void __user *unext_key = u64_to_ptr(attr->next_key);
	int ufd = attr->map_fd;
	struct fd f;
	struct bpf_map *map;
	void *key, *next_key;
	int err;

	if (CHECK_ATTR(BPF_MAP_GET_NEXT_KEY))
		return -EINVAL;

	f = fdget(ufd);
	map = bpf_map_get(f, FMODE_READ);
	if (IS_ERR(map))
		return PTR_ERR(map);

	if (ukey) {
		err = -ENOMEM;
		key = kmalloc(map->key_size, GFP_USER);
		if (!key)
			goto err_put;

		err = -EFAULT;
		if (copy_from_user(key, ukey, map->key_size) != 0)
			goto free_key;
	} else {
		key = NULL;
	}

	err = -ENOMEM;
	next_key = kmalloc(map->key_size, GFP_USER);
	if (!next_key)
		goto free_key;

	rcu_read_lock();
	err = map->ops->map_get_next_key(map, key, next_key);
	rcu_read_unlock();
	if (err)
		goto free_next_key;

	err = -EFAULT;
	if (copy_to_user(unext_key, next_key, map->key_size) != 0)
		goto free_next_key;

	err = 0;

free_next_key:
	kfree(next_key);
free_key:
	kfree(key);
err_put:
	fdput(f);
	return err;
}

static LIST_HEAD(bpf_prog_types);

static int find_prog_type(enum bpf_prog_type type, struct bpf_prog *prog)
{
	struct bpf_prog_type_list *tl;

	list_for_each_entry(tl, &bpf_prog_types, list_node) {
		if (tl->type == type) {
			prog->aux->ops = tl->ops;
			prog->type = type;
			return 0;
		}
	}

	return -EINVAL;
}

void bpf_register_prog_type(struct bpf_prog_type_list *tl)
{
	list_add(&tl->list_node, &bpf_prog_types);
}

/* fixup insn->imm field of bpf_call instructions:
 * if (insn->imm == BPF_FUNC_map_lookup_elem)
 *      insn->imm = bpf_map_lookup_elem - __bpf_call_base;
 * else if (insn->imm == BPF_FUNC_map_update_elem)
 *      insn->imm = bpf_map_update_elem - __bpf_call_base;
 * else ...
 *
 * this function is called after eBPF program passed verification
 */
static void fixup_bpf_calls(struct bpf_prog *prog)
{
	const struct bpf_func_proto *fn;
	int i;

	for (i = 0; i < prog->len; i++) {
		struct bpf_insn *insn = &prog->insnsi[i];

		if (insn->code == (BPF_JMP | BPF_CALL)) {
			/* we reach here when program has bpf_call instructions
			 * and it passed bpf_check(), means that
			 * ops->get_func_proto must have been supplied, check it
			 */
			BUG_ON(!prog->aux->ops->get_func_proto);

			fn = prog->aux->ops->get_func_proto(insn->imm);
			/* all functions that have prototype and verifier allowed
			 * programs to call them, must be real in-kernel functions
			 */
			BUG_ON(!fn->func);
			insn->imm = fn->func - __bpf_call_base;
		}
	}
}

/* drop refcnt on maps used by eBPF program and free auxilary data */
static void free_used_maps(struct bpf_prog_aux *aux)
{
	int i;

	for (i = 0; i < aux->used_map_cnt; i++)
		bpf_map_put(aux->used_maps[i]);

	kfree(aux->used_maps);
}

void bpf_prog_put(struct bpf_prog *prog)
{
	if (atomic_dec_and_test(&prog->aux->refcnt)) {
		free_used_maps(prog->aux);
		bpf_prog_free(prog);
	}
}
EXPORT_SYMBOL_GPL(bpf_prog_put);

static int bpf_prog_release(struct inode *inode, struct file *filp)
{
	struct bpf_prog *prog = filp->private_data;

	bpf_prog_put(prog);
	return 0;
}

static const struct file_operations bpf_prog_fops = {
        .release = bpf_prog_release,
};

int bpf_prog_new_fd(struct bpf_prog *prog, int flags)
{
	return anon_inode_getfd("bpf-prog", &bpf_prog_fops, prog, flags | O_CLOEXEC);
}

#ifdef CONFIG_BPF_FS
/* Inspect a single open file, even if another thread replaces ufd. */
void *bpf_fd_get_pin(u32 ufd, enum bpf_type *type)
{
	struct fd f = fdget(ufd);
	void *obj = ERR_PTR(-EINVAL);

	if (!f.file)
		return ERR_PTR(-EBADF);
	if (f.file->f_op != &bpf_map_fops && f.file->f_op != &bpf_prog_fops)
		goto out;
	/* A fresh pin must not turn a restricted descriptor into an RW one. */
	if ((f.file->f_mode & (FMODE_READ | FMODE_WRITE)) !=
	    (FMODE_READ | FMODE_WRITE)) {
		obj = ERR_PTR(-EPERM);
		goto out;
	}
	if (f.file->f_op == &bpf_map_fops) {
		*type = BPF_TYPE_MAP;
		obj = bpf_map_inc(f.file->private_data);
	} else if (f.file->f_op == &bpf_prog_fops) {
		*type = BPF_TYPE_PROG;
		obj = bpf_prog_inc(f.file->private_data);
	}
out:
	fdput(f);
	return obj;
}
#endif

static struct bpf_prog *get_prog(struct fd f)
{
	struct bpf_prog *prog;

	if (!f.file)
		return ERR_PTR(-EBADF);

	if (f.file->f_op != &bpf_prog_fops) {
		fdput(f);
		return ERR_PTR(-EINVAL);
	}

	if (!(f.file->f_mode & FMODE_READ)) {
		fdput(f);
		return ERR_PTR(-EPERM);
	}

	prog = f.file->private_data;

	return prog;
}

/* called by sockets/tracing/seccomp before attaching program to an event
 * pairs with bpf_prog_put()
 */
struct bpf_prog *bpf_prog_get_type(u32 ufd, enum bpf_prog_type type)
{
	struct fd f = fdget(ufd);
	struct bpf_prog *prog;

	prog = get_prog(f);

	if (IS_ERR(prog))
		return prog;

	if (prog->type != type) {
		fdput(f);
		return ERR_PTR(-EINVAL);
	}
	prog = bpf_prog_inc(prog);
	fdput(f);
	return prog;
}
EXPORT_SYMBOL_GPL(bpf_prog_get_type);

/* last field in 'union bpf_attr' used by this command */
#define	BPF_PROG_LOAD_LAST_FIELD kern_version

static int bpf_prog_load(union bpf_attr *attr)
{
	enum bpf_prog_type type = attr->prog_type;
	struct bpf_prog *prog;
	int err;
	char license[128];
	bool is_gpl;

	if (CHECK_ATTR(BPF_PROG_LOAD))
		return -EINVAL;

	/* copy eBPF program license from user space */
	if (strncpy_from_user(license, u64_to_ptr(attr->license),
			      sizeof(license) - 1) < 0)
		return -EFAULT;
	license[sizeof(license) - 1] = 0;

	/* eBPF programs must be GPL compatible to use GPL-ed functions */
	is_gpl = license_is_gpl_compatible(license);

	if (!attr->insn_cnt || attr->insn_cnt >= BPF_MAXINSNS)
		return -EINVAL;

	if (type != BPF_PROG_TYPE_SOCKET_FILTER)
		return -EINVAL;

	/* plain bpf_prog allocation */
	prog = bpf_prog_alloc(bpf_prog_size(attr->insn_cnt), GFP_USER);
	if (!prog)
		return -ENOMEM;

	prog->len = attr->insn_cnt;

	err = -EFAULT;
	if (copy_from_user(prog->insns, u64_to_ptr(attr->insns),
			   prog->len * sizeof(struct bpf_insn)) != 0)
		goto free_prog;

	prog->orig_prog = NULL;
	prog->jited = false;

	atomic_set(&prog->aux->refcnt, 1);
	prog->gpl_compatible = is_gpl;

	/* find program type: socket_filter vs tracing_filter */
	err = find_prog_type(type, prog);
	if (err < 0)
		goto free_prog;

	/* run eBPF verifier */
	err = bpf_check(&prog, attr);
	if (err < 0)
		goto free_used_maps;

	/* fixup BPF_CALL->imm field */
	fixup_bpf_calls(prog);

	/* Refuse to publish a program unless it is read-only. */
	err = bpf_prog_select_runtime(prog);
	if (err)
		goto free_used_maps;

	err = bpf_obj_alloc_id(&bpf_prog_ids, &bpf_prog_id_lock, prog);
	if (err < 0)
		goto free_used_maps;
	prog->aux->id = err;

	err = bpf_prog_new_fd(prog, O_RDWR);
	if (err < 0)
		/* failed to allocate fd */
		goto free_used_maps;

	return err;

free_used_maps:
	free_used_maps(prog->aux);
free_prog:
	bpf_prog_free(prog);
	return err;
}

/*
 * Report only a bounded, initialized metadata prefix. Like the upstream ABI,
 * a larger zeroed userspace struct is accepted and receives the actual
 * prefix length, while nonzero unsupported input is rejected.
 */
static int bpf_copy_object_info(const union bpf_attr *attr,
				union bpf_attr __user *uattr,
				const void *info, u32 supported)
{
	unsigned char __user *uinfo = u64_to_ptr(attr->info.info);
	u32 requested = attr->info.info_len;
	u32 copied = min(requested, supported);
	u32 pos;

	if (requested > PAGE_SIZE)
		return -E2BIG;
	if (requested > supported) {
		if (!access_ok(VERIFY_READ, uinfo, requested))
			return -EFAULT;
		for (pos = supported; pos < requested; pos++) {
			unsigned char byte;
			int err = get_user(byte, uinfo + pos);

			if (err)
				return err;
			if (byte)
				return -E2BIG;
		}
	}
	if (copied && copy_to_user(uinfo, info, copied))
		return -EFAULT;

	return put_user(copied, &uattr->info.info_len);
}

#define BPF_OBJ_GET_INFO_BY_FD_LAST_FIELD info.info
static int bpf_obj_get_info_by_fd(const union bpf_attr *attr,
				  union bpf_attr __user *uattr, u32 size)
{
	struct fd f;
	int err;

	if (size < offsetof(union bpf_attr, info.info) + sizeof(attr->info.info) ||
	    CHECK_ATTR(BPF_OBJ_GET_INFO_BY_FD))
		return -EINVAL;

	f = fdget(attr->info.bpf_fd);
	if (!f.file)
		return -EBADF;

	/* Immutable metadata is available on an existing BPF fd of any mode. */
	if (f.file->f_op == &bpf_map_fops) {
		const struct bpf_map *map = f.file->private_data;
		const struct bpf_map_info info = {
			.type = map->map_type,
			.id = map->id,
			.key_size = map->key_size,
			.value_size = map->value_size,
			.max_entries = map->max_entries,
			.map_flags = map->map_flags,
		};

		err = bpf_copy_object_info(attr, uattr, &info, sizeof(info));
	} else if (f.file->f_op == &bpf_prog_fops) {
		const struct bpf_prog *prog = f.file->private_data;
		const struct bpf_prog_info info = {
			.type = prog->type,
			.id = prog->aux->id,
			/* No JIT or tag generation in this interpreter-only port. */
			.jited_prog_len = 0,
			.xlated_prog_len = prog->len * sizeof(struct bpf_insn),
		};

		err = bpf_copy_object_info(attr, uattr, &info, sizeof(info));
	} else {
		err = -EINVAL;
	}

	fdput(f);
	return err;
}

#ifdef CONFIG_BPF_FS
#define BPF_OBJ_LAST_FIELD file_flags
static bool bpf_bad_obj_attr(const union bpf_attr *attr)
{
	return CHECK_ATTR(BPF_OBJ);
}
#endif

SYSCALL_DEFINE3(bpf, int, cmd, union bpf_attr __user *, uattr, unsigned int, size)
{
	union bpf_attr attr = {};
	int err;

	/* This experimental backport must not expose unprivileged eBPF. */
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	if (!access_ok(VERIFY_READ, uattr, 1))
		return -EFAULT;

	if (size > PAGE_SIZE)	/* silly large */
		return -E2BIG;

	/* If we're handed a bigger struct than we know of,
	 * ensure all the unknown bits are 0 - i.e. new
	 * user-space does not rely on any kernel feature
	 * extensions we dont know about yet.
	 */
	if (size > sizeof(attr)) {
		unsigned char __user *addr;
		unsigned char __user *end;
		unsigned char val;

		addr = (void __user *)uattr + sizeof(attr);
		end  = (void __user *)uattr + size;

		for (; addr < end; addr++) {
			err = get_user(val, addr);
			if (err)
				return err;
			if (val)
				return -E2BIG;
		}
		size = sizeof(attr);
	}

	/* copy attributes from user space, may be less than sizeof(bpf_attr) */
	if (copy_from_user(&attr, uattr, size) != 0)
		return -EFAULT;

	switch (cmd) {
	case BPF_MAP_CREATE:
		err = map_create(&attr);
		break;
	case BPF_MAP_LOOKUP_ELEM:
		err = map_lookup_elem(&attr);
		break;
	case BPF_MAP_UPDATE_ELEM:
		err = map_update_elem(&attr);
		break;
	case BPF_MAP_DELETE_ELEM:
		err = map_delete_elem(&attr);
		break;
	case BPF_MAP_GET_NEXT_KEY:
		err = map_get_next_key(&attr);
		break;
#ifdef CONFIG_BPF_FS
	case BPF_OBJ_PIN:
		if (bpf_bad_obj_attr(&attr) || attr.file_flags)
			return -EINVAL;
		err = bpf_obj_pin_user(attr.bpf_fd, u64_to_ptr(attr.pathname));
		break;
	case BPF_OBJ_GET:
		if (bpf_bad_obj_attr(&attr) || attr.bpf_fd != 0)
			return -EINVAL;
		err = bpf_obj_get_user(u64_to_ptr(attr.pathname), attr.file_flags);
		break;
#endif
	case BPF_PROG_LOAD:
		err = bpf_prog_load(&attr);
		break;
	case BPF_OBJ_GET_INFO_BY_FD:
		err = bpf_obj_get_info_by_fd(&attr, uattr, size);
		break;
	case BPF_MAP_FREEZE:
		err = map_freeze(&attr);
		break;
	default:
		err = -EINVAL;
		break;
	}

	return err;
}
