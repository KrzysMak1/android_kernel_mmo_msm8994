/*
 * Narrow dormant F2FS LZ4 compression prerequisites.
 * GPL version 2.
 *
 * Not in Kbuild: the bounded LZ4 provider currently belongs to EROFS.
 * Common provider ownership must be resolved before F2FS can use it.
 */
#include <linux/fs.h>
#include <linux/bio.h>
#include <linux/mpage.h>
#include <linux/writeback.h>
#include <linux/blkdev.h>
#include <linux/f2fs_fs.h>
#include <linux/pagevec.h>
#include <linux/swap.h>
#include <asm/unaligned.h>

#include "f2fs.h"
#include "compress36.h"
#include "../erofs/lz4-private/lz4.h"

int f2fs_compression36_cluster_shape(const struct f2fs_super_block *raw,
		const struct f2fs_inode *ri, u32 logical_block,
		block_t *candidate_addr)
{
	struct f2fs_compression36_layout layout;
	unsigned int first;
	u64 full_blocks;
	block_t address;
	int err;

	err = f2fs_compression36_layout_readonly(raw, ri, &layout);
	if (err)
		return err;

	/* Only full, directly addressed four-block clusters are described. */
	full_blocks = le64_to_cpu(ri->i_size) / F2FS_BLKSIZE;
	if (logical_block % F2FS_COMPRESS36_BLOCKS ||
	    full_blocks < F2FS_COMPRESS36_BLOCKS ||
	    logical_block > full_blocks - F2FS_COMPRESS36_BLOCKS ||
	    layout.direct_addrs < F2FS_COMPRESS36_BLOCKS ||
	    logical_block > layout.direct_addrs - F2FS_COMPRESS36_BLOCKS)
		return -EOPNOTSUPP;

	first = layout.first_addr + logical_block;
	address = le32_to_cpu(ri->i_addr[first + 1]);
	if (le32_to_cpu(ri->i_addr[first]) != F2FS_COMPRESS36_MARKER ||
	    address == NULL_ADDR || address == NEW_ADDR ||
	    address == F2FS_COMPRESS36_MARKER ||
	    le32_to_cpu(ri->i_addr[first + 2]) != NEW_ADDR ||
	    le32_to_cpu(ri->i_addr[first + 3]) != NEW_ADDR)
		return -EOPNOTSUPP;

	*candidate_addr = address;
	return 0;
}

int f2fs_compression36_decode_private(const void *input, size_t input_size,
		void *output, size_t output_size)
{
	const unsigned char *src = input;
	const size_t plain_size = F2FS_COMPRESS36_BLOCKS * F2FS_BLKSIZE;
	unsigned long in = (unsigned long)input, out = (unsigned long)output;
	u32 compressed_size;
	unsigned int i;
	int ret;

	if (input_size != F2FS_BLKSIZE || output_size != plain_size)
		return -EOPNOTSUPP;
	if (!input || !output ||
	    (in <= out ? out - in < input_size : in - out < output_size))
		return -EINVAL;
	compressed_size = get_unaligned_le32(src);
	if (!compressed_size ||
	    compressed_size > F2FS_BLKSIZE - F2FS_COMPRESS36_HEADER_BYTES)
		return -EIO;

	/* This exact producer has no compressed-data CRC or reserved bits. */
	for (i = sizeof(__le32); i < F2FS_COMPRESS36_HEADER_BYTES;
	     i += sizeof(__le32))
		if (get_unaligned_le32(src + i))
			return -EOPNOTSUPP;

	ret = erofs_LZ4_decompress_safe((const char *)src +
			F2FS_COMPRESS36_HEADER_BYTES, output,
			compressed_size, plain_size);
	return ret == (int)plain_size ? 0 : -EIO;
}
