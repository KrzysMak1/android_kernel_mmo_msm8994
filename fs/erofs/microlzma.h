/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __EROFS_FS_MICROLZMA_H
#define __EROFS_FS_MICROLZMA_H

#include "compress.h"

#define Z_EROFS_MICROLZMA_DICT_SIZE	32768U

struct xz_dec_microlzma;

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
/*
 * Exclusive private operation, zero initialize and never copy this owner.
 * Prepare in sleepable context before the locked payload getter and all
 * codec/collection locks. Release only after the terminal payload put.
 * No global context, worker attachment or concurrent admission authority.
 */
struct z_erofs_mixed_ztail_microlzma_owner {
	struct xz_dec_microlzma *state;
};
int z_erofs_mixed_ztail_microlzma_prepare(
		struct z_erofs_mixed_ztail_microlzma_owner *owner);
void z_erofs_mixed_ztail_microlzma_release(
		struct z_erofs_mixed_ztail_microlzma_owner *owner);

/* Existing kmap() is a direct lowmem page address on this 4K ARM64 scope. */
#include <linux/highmem.h>
#if defined(CONFIG_ARM64) && !defined(CONFIG_HIGHMEM) && \
	!defined(CONFIG_ARM64_64K_PAGES) && !defined(ARCH_HAS_KMAP) && \
	!defined(WANT_PAGE_VIRTUAL)
#define Z_EROFS_MIXED_ZTAIL_MICROLZMA_DIRECT 1
struct z_erofs_mixed_ztail_payload_lease;
/*
 * Caller owns exclusive preallocated state, the locked payload lease and
 * the complete preowned output vector. Copy neither ownership object.
 * Terminal payload put precedes private state release.
 */
int z_erofs_mixed_ztail_microlzma_decode(
		const struct z_erofs_mixed_ztail_microlzma_owner *owner,
		const struct z_erofs_mixed_ztail_payload_lease *lease,
		const struct z_erofs_decompress_req *rq, unsigned int nr_out);
#endif
#endif


/*
 * One physical input page, right-aligned MicroLZMA, fixed 32 KiB
 * XZ_PREALLOC context. Caller owns exclusive state and distinct input
 * and output pages, in sleepable context. NULL output slots are skipped
 * by the native decoder. No page references or request ownership change.
 */
int z_erofs_microlzma_decompress(const struct z_erofs_decompress_req *rq,
			       struct xz_dec_microlzma *state);
/* Dormant two-page entry; identical exclusive provider ownership. */
int z_erofs_microlzma_decompress_8k(const struct z_erofs_decompress_req *rq,
			       struct xz_dec_microlzma *state);

/*
 * Dormant private metadata entry. Caller owns the existing held metadata
 * page, disjoint output vector and exclusive sleepable state. The input
 * is the exact declared sub-page byte span; no page reference is transferred.
 */
int z_erofs_microlzma_decompress_metadata(const struct z_erofs_decompress_req *rq,
			       struct xz_dec_microlzma *state);

#ifdef CONFIG_EROFS_FS_ZIP_MICROLZMA_WORKSPACE
void z_erofs_microlzma_context_init(void);
void z_erofs_microlzma_context_exit(void);
bool z_erofs_microlzma_context_ready(void);
struct xz_dec_microlzma *z_erofs_microlzma_context_get(void);
void z_erofs_microlzma_context_put(struct xz_dec_microlzma *state);
#else
static inline void z_erofs_microlzma_context_init(void) {}
static inline void z_erofs_microlzma_context_exit(void) {}
static inline bool z_erofs_microlzma_context_ready(void) { return false; }
static inline struct xz_dec_microlzma *z_erofs_microlzma_context_get(void)
{
	return NULL;
}
static inline void z_erofs_microlzma_context_put(struct xz_dec_microlzma *state) {}
#endif

#endif
