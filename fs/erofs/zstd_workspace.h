/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __EROFS_FS_ZSTD_WORKSPACE_H
#define __EROFS_FS_ZSTD_WORKSPACE_H
#include "compress.h"
#define Z_EROFS_ZSTD_WINDOW	32768U

struct z_erofs_zstd_ctx;
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
/*
 * Exclusive private operation, zero initialize and never copy this owner.
 * Prepare in sleepable context before the locked payload getter and all
 * codec/collection locks. Release only after the terminal payload put.
 * No global context, worker attachment or concurrent admission authority.
 */
struct z_erofs_mixed_ztail_zstd_owner {
	struct z_erofs_zstd_ctx *ctx;
};
int z_erofs_mixed_ztail_zstd_prepare(
		struct z_erofs_mixed_ztail_zstd_owner *owner);
void z_erofs_mixed_ztail_zstd_release(
		struct z_erofs_mixed_ztail_zstd_owner *owner);

/* Existing kmap() is a direct lowmem page address on this 4K ARM64 scope. */
#include <linux/highmem.h>
#if defined(CONFIG_ARM64) && !defined(CONFIG_HIGHMEM) && \
	!defined(CONFIG_ARM64_64K_PAGES) && !defined(ARCH_HAS_KMAP) && \
	!defined(WANT_PAGE_VIRTUAL)
#define Z_EROFS_MIXED_ZTAIL_ZSTD_DIRECT 1
struct z_erofs_mixed_ztail_payload_lease;
/*
 * Caller owns exclusive preallocated state, the locked payload lease and
 * the complete preowned output vector. Copy neither ownership object.
 * Terminal payload put precedes private state release.
 */
int z_erofs_mixed_ztail_zstd_decode(
		const struct z_erofs_mixed_ztail_zstd_owner *owner,
		const struct z_erofs_mixed_ztail_payload_lease *lease,
		const struct z_erofs_decompress_req *rq, unsigned int nr_out);
#endif
#endif

/* Caller owns exclusive sleepable state and distinct input/output pages.
 * Output array spans the requested offset and length; NULL slots discarded.
 */
int z_erofs_zstd_decompress(const struct z_erofs_decompress_req *rq,
			     struct z_erofs_zstd_ctx *ctx);
/* Dormant two-page entry; identical exclusive provider ownership. */
int z_erofs_zstd_decompress_8k(const struct z_erofs_decompress_req *rq,
			     struct z_erofs_zstd_ctx *ctx);
/*
 * Dormant private metadata entry. Caller owns the existing held metadata
 * page, disjoint output vector and exclusive sleepable workspace.
 * Input is the exact declared sub-page byte span; no page reference transfer.
 */
int z_erofs_zstd_decompress_metadata(const struct z_erofs_decompress_req *rq,
			     struct z_erofs_zstd_ctx *ctx);
#ifdef CONFIG_EROFS_FS_ZIP_ZSTD_WORKSPACE
void z_erofs_zstd_context_init(void);
void z_erofs_zstd_context_exit(void);
bool z_erofs_zstd_context_ready(void);
struct z_erofs_zstd_ctx *z_erofs_zstd_context_get(void);
void z_erofs_zstd_context_put(struct z_erofs_zstd_ctx *ctx);
#else
static inline void z_erofs_zstd_context_init(void) {}
static inline void z_erofs_zstd_context_exit(void) {}
static inline bool z_erofs_zstd_context_ready(void) { return false; }
static inline struct z_erofs_zstd_ctx *z_erofs_zstd_context_get(void) { return NULL; }
static inline void z_erofs_zstd_context_put(struct z_erofs_zstd_ctx *ctx) {}
#endif
#endif
