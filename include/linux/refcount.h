/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_REFCOUNT_H
#define _LINUX_REFCOUNT_H

#include <linux/atomic.h>
#include <linux/bug.h>
#include <linux/kernel.h>

/* Checked lifetime operations based on Linux v5.4 refcount semantics.
 * This target uses the existing full-order atomic_cmpxchg(), which is
 * stronger than the ordering required by the checked upstream operations.
 * No unchecked fallback is provided. */
typedef struct refcount_struct {
	atomic_t refs;
} refcount_t;

#define REFCOUNT_INIT(n)	{ .refs = ATOMIC_INIT(n), }

static inline void refcount_set(refcount_t *r, unsigned int n)
{
	atomic_set(&r->refs, n);
}

static inline unsigned int refcount_read(const refcount_t *r)
{
	return atomic_read(&r->refs);
}

static inline __must_check bool refcount_inc_not_zero(refcount_t *r)
{
	unsigned int val = refcount_read(r);
	unsigned int old, new;

	for (;;) {
		if (!val)
			return false;
		if (unlikely(val == UINT_MAX))
			return true;
		new = val + 1;
		old = atomic_cmpxchg(&r->refs, val, new);
		if (old == val)
			break;
		val = old;
	}
	WARN_ONCE(new == UINT_MAX, "refcount_t: saturated; leaking memory.\n");
	return true;
}

static inline void refcount_inc(refcount_t *r)
{
	WARN_ONCE(!refcount_inc_not_zero(r),
		  "refcount_t: increment on 0; use-after-free.\n");
}

static inline __must_check bool refcount_dec_and_test(refcount_t *r)
{
	unsigned int val = refcount_read(r);
	unsigned int old, new;

	for (;;) {
		if (unlikely(val == UINT_MAX))
			return false;
		if (WARN_ONCE(!val, "refcount_t: underflow; use-after-free.\n"))
			return false;
		new = val - 1;
		old = atomic_cmpxchg(&r->refs, val, new);
		if (old == val)
			return !new;
		val = old;
	}
}

#endif /* _LINUX_REFCOUNT_H */
