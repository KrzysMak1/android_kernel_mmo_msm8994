/*
 * fs/f2fs/hash.c
 *
 * Copyright (c) 2012 Samsung Electronics Co., Ltd.
 *             http://www.samsung.com/
 *
 * Portions of this code from linux/fs/ext3/hash.c
 *
 * Copyright (C) 2002 by Theodore Ts'o
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 */
#include <linux/types.h>
#include <linux/fs.h>
#include <linux/f2fs_fs.h>
#include <linux/cryptohash.h>
#include <linux/pagemap.h>
#ifdef CONFIG_UNICODE
#include <linux/unicode.h>
#include <linux/limits.h>
#endif

#include "f2fs.h"

/*
 * Hashing code copied from ext3
 */
#define DELTA 0x9E3779B9

static void TEA_transform(unsigned int buf[4], unsigned int const in[])
{
	__u32 sum = 0;
	__u32 b0 = buf[0], b1 = buf[1];
	__u32 a = in[0], b = in[1], c = in[2], d = in[3];
	int n = 16;

	do {
		sum += DELTA;
		b0 += ((b1 << 4)+a) ^ (b1+sum) ^ ((b1 >> 5)+b);
		b1 += ((b0 << 4)+c) ^ (b0+sum) ^ ((b0 >> 5)+d);
	} while (--n);

	buf[0] += b0;
	buf[1] += b1;
}

static void str2hashbuf(const unsigned char *msg, size_t len,
				unsigned int *buf, int num)
{
	unsigned pad, val;
	int i;

	pad = (__u32)len | ((__u32)len << 8);
	pad |= pad << 16;

	val = pad;
	if (len > num * 4)
		len = num * 4;
	for (i = 0; i < len; i++) {
		if ((i % 4) == 0)
			val = pad;
		val = msg[i] + (val << 8);
		if ((i % 4) == 3) {
			*buf++ = val;
			val = pad;
			num--;
		}
	}
	if (--num >= 0)
		*buf++ = val;
	while (--num >= 0)
		*buf++ = pad;
}

static f2fs_hash_t f2fs_hash_bytes(const unsigned char *name, size_t len)
{
	__u32 hash;
	f2fs_hash_t f2fs_hash;
	const unsigned char *p;
	__u32 in[8], buf[4];

	/* Initialize the default seed for the hash checksum functions */
	buf[0] = 0x67452301;
	buf[1] = 0xefcdab89;
	buf[2] = 0x98badcfe;
	buf[3] = 0x10325476;

	p = name;
	while (1) {
		str2hashbuf(p, len, in, 4);
		TEA_transform(buf, in);
		p += 16;
		if (len <= 16)
			break;
		len -= 16;
	}
	hash = buf[0];
	f2fs_hash = cpu_to_le32(hash & ~F2FS_HASH_COL_BIT);
	return f2fs_hash;
}

f2fs_hash_t f2fs_dentry_hash(const struct qstr *name_info,
				struct fscrypt_name *fname)
{
	/* encrypted bigname case */
	if (fname && !fname->disk_name.name)
		return cpu_to_le32(fname->hash);

	if (is_dot_dotdot(name_info))
		return 0;

	return f2fs_hash_bytes(name_info->name, name_info->len);
}

#ifdef CONFIG_UNICODE
/*
 * Prepare an ordinary plain directory name using the exact on-disk
 * Unicode 12.1 encoding. The caller owns a separate PATH_MAX scratch
 * buffer; the folded qstr refers to that buffer, not on-disk storage.
 * Original special names retain their zero hash. Other names must fit
 * the modern F2FS_NAME_LEN buffer (including the terminator) and have
 * a nonempty fold before a disk hash is provided. PATH_MAX scratch
 * permits classifying valid expansions without deciding fallback policy.
 *
 * No casefold lookup policy, encrypted-name forwarding, opaque fallback
 * or filesystem feature is enabled by this helper.
 */
int f2fs_prepare_casefold_name(struct inode *dir, const struct unicode_map *um,
				const struct qstr *name, unsigned char *buffer,
				size_t size, struct qstr *folded, f2fs_hash_t *hash)
{
	struct qstr prepared = { .name = buffer };
	int len;

	if (!dir || !um || um->version != UNICODE_AGE(12, 1, 0) ||
	    !name || !name->name || !name->len || name->len > F2FS_NAME_LEN ||
	    !buffer || size < PATH_MAX || !folded || !hash ||
	    !S_ISDIR(dir->i_mode) || f2fs_encrypted_inode(dir))
		return -EINVAL;
	if (memchr(name->name, 0, name->len) ||
	    memchr(name->name, '/', name->len) || folded == name)
		return -EINVAL;
	/* Normalization reads the source while emitting into scratch. */
	if ((unsigned long)buffer <= (unsigned long)name->name ?
	    (unsigned long)name->name - (unsigned long)buffer < PATH_MAX :
	    (unsigned long)buffer - (unsigned long)name->name < name->len)
		return -EINVAL;

	if (is_dot_dotdot(name)) {
		memcpy(buffer, name->name, name->len);
		buffer[name->len] = '\0';
		prepared.len = name->len;
		*hash = 0;
	} else {
		len = utf8_casefold(um, name, buffer, PATH_MAX);
		if (len < 0)
			return len;
		if (len >= F2FS_NAME_LEN)
			return -ENAMETOOLONG;
		if (!len)
			return -EOPNOTSUPP;
		prepared.len = len;
		if (is_dot_dotdot(&prepared))
			return -EOPNOTSUPP;
		*hash = f2fs_hash_bytes(prepared.name, prepared.len);
	}
	*folded = prepared;
	return 0;
}
/* Use the actual old VFS hash on exactly the supported folded bytes;
 * the F2FS on-disk TEA hash remains a separate operation.  No qstr update
 * or dentry installation follows from this private result.
 */
int f2fs_casefold_dcache_hash(struct inode *dir, const struct unicode_map *um,
			     const struct qstr *name, unsigned char *scratch,
			     size_t size, unsigned int *hash)
{
	struct qstr folded;
	f2fs_hash_t disk_hash;
	int err;

	if (!hash)
		return -EINVAL;
	err = f2fs_prepare_casefold_name(dir, um, name, scratch, size,
					&folded, &disk_hash);
	if (err)
		return err;
	*hash = full_name_hash(folded.name, folded.len);
	return 0;
}

static bool casefold_scratch_overlaps(const unsigned char *scratch,
				     const struct qstr *name)
{
	unsigned long buf = (unsigned long)scratch;
	unsigned long src = (unsigned long)name->name;

	return buf <= src ? src - buf < 2 * PATH_MAX : buf - src < name->len;
}

/* Compare the same supported folded representations as the hash lower.
 * Return zero for equality, one for difference, or the preparation error.
 * Future VFS callers must provide stable names/scratch without sleeping
 * in an RCU callback, and implement the selected error/fallback policy.
 */
int f2fs_casefold_dcache_compare(struct inode *dir, const struct unicode_map *um,
				const struct qstr *left, const struct qstr *right,
				unsigned char *scratch, size_t size)
{
	struct qstr a, b;
	f2fs_hash_t disk_hash;
	int err;

	if (!left || !left->name || !left->len || left->len > F2FS_NAME_LEN ||
	    !right || !right->name || !right->len || right->len > F2FS_NAME_LEN ||
	    !scratch || size < 2 * PATH_MAX ||
	    casefold_scratch_overlaps(scratch, left) ||
	    casefold_scratch_overlaps(scratch, right))
		return -EINVAL;
	err = f2fs_prepare_casefold_name(dir, um, left, scratch, PATH_MAX,
					&a, &disk_hash);
	if (err)
		return err;
	err = f2fs_prepare_casefold_name(dir, um, right, scratch + PATH_MAX,
					PATH_MAX, &b, &disk_hash);
	if (err)
		return err;
	return a.len != b.len || memcmp(a.name, b.name, a.len) != 0;
}

#endif
