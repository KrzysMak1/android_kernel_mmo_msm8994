/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __EROFS_CODEC_POOL_H
#define __EROFS_CODEC_POOL_H

#include <linux/semaphore.h>
#include <linux/spinlock.h>

#define Z_EROFS_CODEC_POOL_SIZE 2

/*
 * Boot/module initialization owns all allocated slots. Only successful
 * allocations form the prefix [0, count). The count remains immutable
 * until filesystem unregister and worker drain.
 *
 * The semaphore is acquired before the collection/pagemap locks, as the
 * previous singleton mutex was. The spinlock covers only the free bitmap.
 */
struct z_erofs_codec_pool {
	struct semaphore available;
	spinlock_t lock;
	unsigned int count;
	unsigned int free;
};

static inline void z_erofs_codec_pool_init(struct z_erofs_codec_pool *pool,
					  unsigned int count)
{
	spin_lock_init(&pool->lock);
	sema_init(&pool->available, count);
	pool->count = count;
	pool->free = (1U << count) - 1;
}

static inline bool z_erofs_codec_pool_ready(struct z_erofs_codec_pool *pool)
{
	return pool->count != 0;
}

/* Requires a ready pool; each acquired index must be returned exactly once. */
static inline unsigned int z_erofs_codec_pool_get(struct z_erofs_codec_pool *pool)
{
	unsigned int index;

	might_sleep();
	down(&pool->available);
	spin_lock(&pool->lock);
	index = pool->free & 1U ? 0 : 1;
	pool->free &= ~(1U << index);
	spin_unlock(&pool->lock);
	return index;
}

static inline void z_erofs_codec_pool_put(struct z_erofs_codec_pool *pool,
					 unsigned int index)
{
	spin_lock(&pool->lock);
	pool->free |= 1U << index;
	spin_unlock(&pool->lock);
	up(&pool->available);
}

#endif
