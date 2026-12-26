/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _F2FS_VERITY_LAYOUT_TYPE_H
#define _F2FS_VERITY_LAYOUT_TYPE_H

struct f2fs_verity_layout {
	u64 data_size;
	u64 tree_start;
	u64 tree_size;
	u64 descriptor_pos;
	u32 descriptor_size;
};

#endif /* _F2FS_VERITY_LAYOUT_TYPE_H */
