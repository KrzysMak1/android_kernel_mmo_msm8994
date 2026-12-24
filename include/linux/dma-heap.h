/* SPDX-License-Identifier: GPL-2.0 */
/*
 * DMA-BUF heaps framework.
 * Copyright (C) 2011 Google, Inc.
 * Copyright (C) 2019 Linaro Ltd.
 */
#ifndef _LINUX_DMA_HEAP_H
#define _LINUX_DMA_HEAP_H

#include <linux/types.h>

struct dma_heap;
struct dma_buf;
struct device;

/**
 * struct dma_heap_ops - permanent heap allocation contract
 * @allocate: return an owned DMA-BUF reference, or ERR_PTR(-errno)
 *
 * The registry, not the exporter, owns file descriptor reservation and
 * publication. Exporters must implement the specified backing memory and
 * cache semantics; the registry does not emulate allocation.
 */
struct dma_heap_ops {
	struct dma_buf *(*allocate)(struct dma_heap *heap,
				    unsigned long len,
				    unsigned long fd_flags,
				    unsigned long heap_flags);
};

/**
 * struct dma_heap_export_info - information needed to register a heap
 * @name: heap device name, copied at registration
 * @ops: heap exporter operations
 * @priv: heap exporter private data
 *
 * Only permanent built-in exporters may register. The operations and private
 * data must remain valid for the life of the kernel; there is no removal or
 * loadable-module interface. A file opened on a heap borrows that permanent
 * registration.
 */
struct dma_heap_export_info {
	const char *name;
	const struct dma_heap_ops *ops;
	void *priv;
};

struct dma_heap *dma_heap_add(const struct dma_heap_export_info *exp_info);
void *dma_heap_get_drvdata(struct dma_heap *heap);
const char *dma_heap_get_name(struct dma_heap *heap);
struct device *dma_heap_get_dev(struct dma_heap *heap);

#endif /* _LINUX_DMA_HEAP_H */
