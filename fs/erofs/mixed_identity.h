/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __EROFS_MIXED_IDENTITY_H
#define __EROFS_MIXED_IDENTITY_H

#include "mixed_config.h"

/* Description only; do not publish inode or map state. */
struct z_erofs_mixed_inode_identity {
	u8 disk_id;
	u8 runtime_id;
};

int z_erofs_mixed_identity_from_disk(const struct z_erofs_mixed_cfgs *cfg,
				    unsigned int disk_id,
				    struct z_erofs_mixed_inode_identity *out);
int z_erofs_mixed_decode_inode_identity(
		const struct z_erofs_mixed_cfgs *cfg,
		const struct z_erofs_map_header *h, unsigned int datalayout,
		struct z_erofs_mixed_inode_identity *out);
/* Private tail-header description; no resolved extent or page ownership. */
struct z_erofs_mixed_ztail_inode_identity {
	struct z_erofs_mixed_inode_identity codec;
	u16 idata_size;
	bool inline_tail;
};
int z_erofs_mixed_decode_ztail_identity(
		const struct z_erofs_mixed_ztail_profile *profile,
		const struct z_erofs_map_header *h, unsigned int datalayout,
		struct z_erofs_mixed_ztail_inode_identity *out);
int z_erofs_mixed_resolved_runtime(
		const struct z_erofs_mixed_inode_identity *identity,
		unsigned int headtype, u8 *runtime);
bool z_erofs_mixed_runtime_allowed(const struct z_erofs_mixed_cfgs *cfg,
				  unsigned int runtime);
bool z_erofs_mixed_physical_blocks_allowed(const struct z_erofs_mixed_cfgs *cfg,
					  unsigned int runtime,
					  u64 blocks);
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
struct z_erofs_mixed_ztail_inode_stage {
	erofs_nid_t nid;
	u64 logical_size;
	erofs_off_t header_offset, index_end;
	unsigned int inode_size, xattr_size, datalayout;
	struct z_erofs_map_header header;
	struct z_erofs_mixed_ztail_inode_identity identity;
};
/*
 * Caller pins stable basic inode geometry and the same verified private
 * profile/read-only backing. Capture a CPU description, not z_* fields,
 * a resolved extent, an inode publication or a new mapping owner.
 */
int z_erofs_mixed_ztail_stage_header(struct inode *inode,
		const struct z_erofs_mixed_ztail_profile *profile,
		struct z_erofs_mixed_ztail_inode_stage *out);

/* CPU geometry only; no payload page or inode/SB/codec lease is owned. */
struct z_erofs_mixed_ztail_map_tag {
	erofs_nid_t nid;
	u64 logical_start, logical_size;
	u32 head_lcn;
	erofs_blk_t metadata_block;
	u16 metadata_offset, metadata_size;
	u8 runtime, headtype;
};
int z_erofs_mixed_ztail_describe_tail(struct inode *inode,
		const struct z_erofs_mixed_ztail_profile *profile,
		const struct z_erofs_mixed_ztail_inode_identity *identity,
		struct z_erofs_mixed_ztail_map_tag *out);

/*
 * Private locked payload page reference, never an existing collection lease.
 * The caller owns stable borrowed inode/SB/mapping identity and RO lifetime.
 * Call get before any codec/collection locks with a zero-initialized lease;
 * retain the lock and reference only until the matching private put.
 */
struct z_erofs_mixed_ztail_payload_lease {
	struct inode *inode;
	struct super_block *sb;
	struct address_space *mapping;
	struct page *page;
	struct z_erofs_mixed_ztail_map_tag tag;
};
int z_erofs_mixed_ztail_payload_get(struct inode *inode,
		const struct z_erofs_mixed_ztail_profile *profile,
		const struct z_erofs_mixed_ztail_inode_identity *identity,
		const struct z_erofs_mixed_ztail_map_tag *expected,
		struct z_erofs_mixed_ztail_payload_lease *lease);
void z_erofs_mixed_ztail_payload_put(struct z_erofs_mixed_ztail_payload_lease *lease);
/* Caller owns the lease until put, and exclusively writable output pages. */
struct z_erofs_decompress_req;
int z_erofs_mixed_ztail_copy_literal(
		const struct z_erofs_mixed_ztail_payload_lease *lease,
		const struct z_erofs_decompress_req *rq, unsigned int nr_out);

/* Existing page_address() is direct lowmem on this 4K ARM64 scope. */
#include <linux/highmem.h>
#if defined(CONFIG_ARM64) && !defined(CONFIG_HIGHMEM) && \
	!defined(CONFIG_ARM64_64K_PAGES) && !defined(ARCH_HAS_KMAP) && \
	!defined(WANT_PAGE_VIRTUAL)
#define Z_EROFS_MIXED_ZTAIL_LZ4_DIRECT 1
#define Z_EROFS_MIXED_ZTAIL_LZ4_SCRATCH_ORDER 2
/*
 * Exclusive private operation, zero initialize and never copy this owner.
 * Four contiguous pages allocated before the locked payload getter;
 * future output scope is at most three pages. Release only after the
 * terminal payload put. No global, per-CPU or concurrent admission owner.
 */
struct z_erofs_mixed_ztail_lz4_owner {
	u8 *scratch;
};
int z_erofs_mixed_ztail_lz4_prepare(
		struct z_erofs_mixed_ztail_lz4_owner *owner);
void z_erofs_mixed_ztail_lz4_release(
		struct z_erofs_mixed_ztail_lz4_owner *owner);
/* Caller retains prepared scratch, locked payload and complete output vector. */
int z_erofs_mixed_ztail_lz4_decode(
		const struct z_erofs_mixed_ztail_lz4_owner *owner,
		const struct z_erofs_mixed_ztail_payload_lease *lease,
		const struct z_erofs_decompress_req *rq, unsigned int nr_out);
#if defined(CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP) && \
	defined(CONFIG_EROFS_FS_ZIP) && defined(CONFIG_LZ4_FS_BOUNDED) && \
	defined(CONFIG_EROFS_FS_ZIP_DEFLATE_WORKSPACE) && \
	defined(CONFIG_EROFS_FS_ZIP_MICROLZMA_WORKSPACE) && \
	defined(CONFIG_EROFS_FS_ZIP_ZSTD_WORKSPACE) && \
	defined(CONFIG_ARM64) && !defined(CONFIG_HIGHMEM) && \
	!defined(CONFIG_ARM64_64K_PAGES) && !defined(ARCH_HAS_KMAP) && \
	!defined(WANT_PAGE_VIRTUAL)
#define Z_EROFS_MIXED_ZTAIL_TRANSACTION_DIRECT 1
/*
 * Caller holds stable borrowed inode/SB/RO backing and immutable private
 * profile, identity and expected tag; output pages/vector are exclusively
 * prepared before entry and must not be exposed if the operation fails.
 * This is a synchronous, one-operation owner, not a collection or admission.
 */
int z_erofs_mixed_ztail_decode_once(struct inode *inode,
		const struct z_erofs_mixed_ztail_profile *profile,
		const struct z_erofs_mixed_ztail_inode_identity *identity,
		const struct z_erofs_mixed_ztail_map_tag *expected,
		struct page **out, unsigned int nr_out, unsigned int length);
#endif
#endif
#endif
#endif
