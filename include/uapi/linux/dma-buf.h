/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * DMA-BUF userspace CPU synchronization API.
 * Copyright 2015 Intel Corporation
 */
#ifndef _UAPI_LINUX_DMA_BUF_H
#define _UAPI_LINUX_DMA_BUF_H

#include <linux/types.h>
#include <linux/ioctl.h>

/**
 * struct dma_buf_sync - synchronize a CPU access to a mapped DMA-BUF
 * @flags: START or END combined with READ and/or WRITE
 *
 * Call START before CPU access and END afterwards, using the same access
 * flags. This establishes exporter cache coherency, not exclusive ownership
 * against concurrent users of the buffer. Retry on EINTR or EAGAIN.
 * Exporters without qualified full-buffer callbacks do not support this ioctl.
 */
struct dma_buf_sync {
	__u64 flags;
};

#define DMA_BUF_SYNC_READ (1ULL << 0)
#define DMA_BUF_SYNC_WRITE (2ULL << 0)
#define DMA_BUF_SYNC_RW (DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE)
#define DMA_BUF_SYNC_START (0ULL << 2)
#define DMA_BUF_SYNC_END (1ULL << 2)
#define DMA_BUF_SYNC_VALID_FLAGS_MASK (DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END)

#define DMA_BUF_BASE 'b'
#define DMA_BUF_IOCTL_SYNC _IOW(DMA_BUF_BASE, 0, struct dma_buf_sync)

#endif /* _UAPI_LINUX_DMA_BUF_H */
