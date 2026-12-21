/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Percpu refcounts:
 * (C) 2012 Google, Inc.
 * Author: Kent Overstreet <koverstreet@google.com>
 *
 * Adapted from lib/percpu-refcount.c in Linux v4.5
 * (b562e44f507e863c6792946e4e1b1449fbbac85d).
 */
#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/percpu-refcount.h>

/* Keep zero unreachable until all old CPU-local counters are folded. */
#define PERCPU_COUNT_BIAS (1UL << (BITS_PER_LONG - 1))

static unsigned long __percpu *percpu_count_ptr(struct percpu_ref *ref)
{
	return (unsigned long __percpu *)
		(READ_ONCE(ref->percpu_count_ptr) & ~__PERCPU_REF_ATOMIC_DEAD);
}

/**
 * percpu_ref_init - start a live reference count with a single initial ref
 * @ref: unpublished reference count storage
 * @release: non-sleeping callback when the count reaches zero
 * @flags: zero, or PERCPU_REF_INIT_ATOMIC
 * @gfp: GFP_KERNEL only with the blocking 3.10 per-CPU allocator
 */
int percpu_ref_init(struct percpu_ref *ref, percpu_ref_func_t *release,
		    unsigned int flags, gfp_t gfp)
{
	size_t align = max_t(size_t, 1UL << __PERCPU_REF_FLAG_BITS,
			    __alignof__(unsigned long));
	unsigned long __percpu *count;

	if (!release || (flags & ~PERCPU_REF_INIT_ATOMIC) || gfp != GFP_KERNEL)
		return -EINVAL;

	count = __alloc_percpu(sizeof(unsigned long), align);
	if (!count)
		return -ENOMEM;

	ref->percpu_count_ptr = (unsigned long)count;
	ref->release = release;
	ref->confirm_kill = NULL;

	if (flags & PERCPU_REF_INIT_ATOMIC) {
		ref->percpu_count_ptr |= __PERCPU_REF_ATOMIC;
		atomic_long_set(&ref->count, 1);
	} else {
		atomic_long_set(&ref->count, PERCPU_COUNT_BIAS + 1);
	}

	return 0;
}
EXPORT_SYMBOL_GPL(percpu_ref_init);

/**
 * percpu_ref_exit - free the reference count's per-CPU allocation
 * @ref: successfully initialized ref, no longer in use
 *
 * Called from release/final teardown or to unwind unpublished
 * initialization. Reference lookup and object lifetime remain the
 * responsibility of the embedding object.
 */
void percpu_ref_exit(struct percpu_ref *ref)
{
	unsigned long __percpu *count = percpu_count_ptr(ref);

	WRITE_ONCE(ref->percpu_count_ptr, __PERCPU_REF_ATOMIC_DEAD);
	if (count)
		free_percpu(count);
}
EXPORT_SYMBOL_GPL(percpu_ref_exit);

static void percpu_ref_confirm_rcu(struct rcu_head *rcu)
{
	struct percpu_ref *ref = container_of(rcu, struct percpu_ref, rcu);

	if (ref->confirm_kill)
		ref->confirm_kill(ref);

	/* Drop the transition's own reference after notifying the user. */
	percpu_ref_put(ref);
}

static void percpu_ref_switch_to_atomic_rcu(struct rcu_head *rcu)
{
	struct percpu_ref *ref = container_of(rcu, struct percpu_ref, rcu);
	unsigned long __percpu *percpu_count = percpu_count_ptr(ref);
	unsigned long count = 0;
	int cpu;

	/*
	 * Old-mode operations are finished after the sched-RCU grace
	 * period. Per-CPU counts are allowed to wrap, so sum all of
	 * them before subtracting the bias from the atomic count.
	 */
	for_each_possible_cpu(cpu)
		count += *per_cpu_ptr(percpu_count, cpu);

	atomic_long_add(count - PERCPU_COUNT_BIAS, &ref->count);
	WARN_ON_ONCE(atomic_long_read(&ref->count) <= 0);
	percpu_ref_confirm_rcu(rcu);
}

/**
 * percpu_ref_kill_and_confirm - begin shutdown and drop the initial ref
 * @ref: initially live ref
 * @confirm_kill: optional non-sleeping callback after old live lookups drain
 *
 * This forward-only API accepts one kill per initialization. Publish
 * the DEAD and ATOMIC bits together; the bias or the initial ref keeps
 * the object alive until this path has obtained its transition ref.
 */
void percpu_ref_kill_and_confirm(struct percpu_ref *ref,
				percpu_ref_func_t *confirm_kill)
{
	unsigned long old;

	do {
		old = READ_ONCE(ref->percpu_count_ptr);
		if (WARN_ON_ONCE(old & __PERCPU_REF_DEAD))
			return;
	} while (cmpxchg(&ref->percpu_count_ptr, old,
			 old | __PERCPU_REF_ATOMIC_DEAD) != old);

	if (!(old & __PERCPU_REF_ATOMIC) || confirm_kill) {
		ref->confirm_kill = confirm_kill;
		percpu_ref_get(ref);
		call_rcu_sched(&ref->rcu,
			       old & __PERCPU_REF_ATOMIC ?
			       percpu_ref_confirm_rcu :
			       percpu_ref_switch_to_atomic_rcu);
	}

	percpu_ref_put(ref);
}
EXPORT_SYMBOL_GPL(percpu_ref_kill_and_confirm);
