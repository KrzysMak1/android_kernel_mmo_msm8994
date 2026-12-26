/*
 * Shared bounded filesystem LZ4 decoder interface, GPL version 2.
 * Preserve the existing EROFS symbol names for source compatibility.
 */
#ifndef __LINUX_LZ4_BOUNDED_H
#define __LINUX_LZ4_BOUNDED_H

int erofs_LZ4_decompress_safe(const char *source, char *dest,
				 int compressedSize, int maxDecompressedSize);
int erofs_LZ4_decompress_safe_partial(const char *src, char *dst,
					int compressedSize, int targetOutputSize,
					int dstCapacity);

#endif
