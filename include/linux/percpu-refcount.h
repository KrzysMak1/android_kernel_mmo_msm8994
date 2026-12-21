/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Percpu refcounts:
 * (C) 2012 Google, Inc.
 * Author: Kent Overstreet <koverstreet@google.com>
 *
 * Forward-only Linux v4.5 subset for cgroup CSS lifetime.
 */
#ifndef _LINUX_PERCPU_REFCOUNT_H
#define _LINUX_PERCPU_REFCOUNT_H

#include <linux/atomic.h>
#include <linux/compiler.h>
#include <linux/gfp.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>

struct percpu_ref;
typedef void (percpu_ref_func_t)(struct percpu_ref *);

enum {
	__PERCPU_REF_ATOMIC = 1UL << 0,
	__PERCPU_REF_DEAD = 1UL << 1,
	__PERCPU_REF_ATOMIC_DEAD = __PERCPU_REF_ATOMIC | __PERCPU_REF_DEAD,
	__PERCPU_REF_FLAG_BITS = 2,
};

enum {
	PERCPU_REF_INIT_ATOMIC = 1U << 0,
};

struct percpu_ref {
	atomic_long_t count;
	unsigned long percpu_count_ptr;
	percpu_ref_func_t *release;
	percpu_ref_func_t *confirm_kill;
	struct rcu_head rcu;
};

int __must_check percpu_ref_init(struct percpu_ref *ref,
				percpu_ref_func_t *release, unsigned int flags,
				gfp_t gfp);
void percpu_ref_exit(struct percpu_ref *ref);
void percpu_ref_kill_and_confirm(struct percpu_ref *ref,
				percpu_ref_func_t *confirm_kill);

static inline void percpu_ref_kill(struct percpu_ref *ref)
{
	percpu_ref_kill_and_confirm(ref, NULL);
}

/* Read and use the same pointer before/after checking its mode bits. */
static inline unsigned long __percpu_ref_snapshot(struct percpu_ref *ref)
{
	unsigned long ptr = READ_ONCE(ref->percpu_count_ptr);

	smp_read_barrier_depends();
	return ptr;
}

/*
 * Ordinary get/put require a valid existing reference. Callers must also
 * keep ref storage alive until lookups, including tryget(), are quiescent.
 */
static inline void percpu_ref_get_many(struct percpu_ref *ref, unsigned long nr)
{
	unsigned long ptr;

	rcu_read_lock_sched();
	ptr = __percpu_ref_snapshot(ref);
	if (!(ptr & __PERCPU_REF_ATOMIC_DEAD))
		this_cpu_add(*(unsigned long __percpu *)ptr, nr);
	else
		atomic_long_add(nr, &ref->count);
	rcu_read_unlock_sched();
}

static inline void percpu_ref_get(struct percpu_ref *ref)
{
	percpu_ref_get_many(ref, 1);
}

static inline bool percpu_ref_tryget(struct percpu_ref *ref)
{
	unsigned long ptr;
	bool ret;

	rcu_read_lock_sched();
	ptr = __percpu_ref_snapshot(ref);
	if (!(ptr & __PERCPU_REF_ATOMIC_DEAD)) {
		this_cpu_inc(*(unsigned long __percpu *)ptr);
		ret = true;
	} else {
		ret = atomic_long_add_unless(&ref->count, 1, 0);
	}
	rcu_read_unlock_sched();

	return ret;
}

/* Once kill is confirmed, all subsequent live acquisitions fail. */
static inline bool percpu_ref_tryget_live(struct percpu_ref *ref)
{
	unsigned long ptr;
	bool ret = false;

	rcu_read_lock_sched();
	ptr = __percpu_ref_snapshot(ref);
	if (!(ptr & __PERCPU_REF_DEAD)) {
		if (!(ptr & __PERCPU_REF_ATOMIC)) {
			this_cpu_inc(*(unsigned long __percpu *)ptr);
			ret = true;
		} else {
			ret = atomic_long_add_unless(&ref->count, 1, 0);
		}
	}
	rcu_read_unlock_sched();

	return ret;
}

static inline void percpu_ref_put_many(struct percpu_ref *ref, unsigned long nr)
{
	unsigned long ptr;

	rcu_read_lock_sched();
	ptr = __percpu_ref_snapshot(ref);
	if (!(ptr & __PERCPU_REF_ATOMIC_DEAD))
		this_cpu_sub(*(unsigned long __percpu *)ptr, nr);
	else if (unlikely(atomic_long_sub_and_test(nr, &ref->count)))
		ref->release(ref);
	rcu_read_unlock_sched();
}

static inline void percpu_ref_put(struct percpu_ref *ref)
{
	percpu_ref_put_many(ref, 1);
}

static inline bool percpu_ref_is_dying(struct percpu_ref *ref)
{
	return READ_ONCE(ref->percpu_count_ptr) & __PERCPU_REF_DEAD;
}

static inline bool percpu_ref_is_zero(struct percpu_ref *ref)
{
	unsigned long ptr = __percpu_ref_snapshot(ref);

	return (ptr & __PERCPU_REF_ATOMIC) && !atomic_long_read(&ref->count);
}

#endif
