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
#endif
#endif
