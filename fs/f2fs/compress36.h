/*
 * Narrow dormant F2FS LZ4 compression prerequisites.
 * GPL version 2.
 */
#ifndef __F2FS_COMPRESS36_H
#define __F2FS_COMPRESS36_H

#define F2FS_COMPRESS36_BLOCKS		4
#define F2FS_COMPRESS36_HEADER_BYTES	24
#define F2FS_COMPRESS36_MARKER		((block_t)-2)

/* Metadata shape only: returned address is NOT physical I/O authorization. */
int f2fs_compression36_cluster_shape(const struct f2fs_super_block *raw,
		const struct f2fs_inode *ri, u32 logical_block,
		block_t *candidate_addr);

/*
 * Caller owns a qualified compression36 cluster, a stable complete
 * one-block compressed input, and a distinct private four-block output.
 * On error scratch output must not be used. No page publication or I/O.
 */
int f2fs_compression36_decode_private(const void *input, size_t input_size,
		void *output, size_t output_size);

#endif
