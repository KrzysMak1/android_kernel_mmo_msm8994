// SPDX-License-Identifier: GPL-2.0-or-later
/*
 *  Copyright (C) 2012-2013 Samsung Electronics Co., Ltd.
 *
 *  nls.c: exFAT NLS manager
 */

#include <linux/string.h>
#include <linux/nls.h>

#include "exfat.h"
#include "core.h"

/*
 * Allow full-width illegal characters :
 * "MS windows 7" supports full-width-invalid-name-characters.
 * So we should check half-width-invalid-name-characters(ASCII) only
 * for compatibility.
 *
 * " * / : < > ? \ |
 *
 * patch 1.2.0
 */
static u16 bad_uni_chars[] = {
	0x0022,         0x002A, 0x002F, 0x003A,
	0x003C, 0x003E, 0x003F, 0x005C, 0x007C,
#if 0 /* allow full-width characters */
	0x201C, 0x201D, 0xFF0A, 0xFF0F, 0xFF1A,
	0xFF1C, 0xFF1E, 0xFF1F, 0xFF3C, 0xFF5C,
#endif
	0
};

static s32  convert_uni_to_ch(struct nls_table *nls, u16 uni, u8 *ch, s32 *lossy);
static s32  convert_ch_to_uni(struct nls_table *nls, u8 *ch, u16 *uni, s32 *lossy);

static u16 nls_upper(struct super_block *sb, u16 a)
{
	FS_INFO_T *fsi = &(EXFAT_SB(sb)->fsi);

	if (EXFAT_SB(sb)->options.casesensitive)
		return a;
	if ((fsi->vol_utbl)[exfat_get_col_index(a)] != NULL)
		return (fsi->vol_utbl)[exfat_get_col_index(a)][exfat_get_row_index(a)];
	else
		return a;
}

u16 *nls_wstrchr(u16 *str, u16 wchar)
{
	while (*str) {
		if (*(str++) == wchar)
			return str;
	}

	return 0;
}

s32 exfat_nls_cmp_uniname(struct super_block *sb, u16 *a, u16 *b)
{
	s32 i;

	for (i = 0; i < MAX_NAME_LENGTH; i++, a++, b++) {
		if (nls_upper(sb, *a) != nls_upper(sb, *b))
			return 1;
		if (*a == 0x0)
			return 0;
	}
	return 0;
}

#define CASE_LOWER_BASE (0x08)	/* base is lower case */
#define CASE_LOWER_EXT  (0x10)	/* extension is lower case */

s32 exfat_nls_sfn_to_uni16s(struct super_block *sb, DOS_NAME_T *p_dosname, UNI_NAME_T *p_uniname)
{
	s32 i = 0, j, n = 0;
	u8 buf[MAX_DOSNAME_BUF_SIZE];
	u8 *dosname = p_dosname->name;
	u16 *uniname = p_uniname->name;
	struct nls_table *nls = EXFAT_SB(sb)->nls_disk;

	if (*dosname == 0x05) {
		*buf = 0xE5;
		i++;
		n++;
	}

	for ( ; i < 8; i++, n++) {
		if (*(dosname+i) == ' ')
			break;

		if ((*(dosname+i) >= 'A') && (*(dosname+i) <= 'Z') &&
				(p_dosname->name_case & CASE_LOWER_BASE))
			*(buf+n) = *(dosname+i) + ('a' - 'A');
		else
			*(buf+n) = *(dosname+i);
	}
	if (*(dosname+8) != ' ') {
		*(buf+n) = '.';
		n++;
	}

	for (i = 8; i < DOS_NAME_LENGTH; i++, n++) {
		if (*(dosname+i) == ' ')
			break;

		if ((*(dosname+i) >= 'A') && (*(dosname+i) <= 'Z') &&
			       (p_dosname->name_case & CASE_LOWER_EXT))
			*(buf+n) = *(dosname+i) + ('a' - 'A');
		else
			*(buf+n) = *(dosname+i);
	}
	*(buf+n) = '\0';

	i = j = 0;
	while (j < MAX_NAME_LENGTH) {
		if (*(buf+i) == '\0')
			break;

		i += convert_ch_to_uni(nls, (buf+i), uniname, NULL);

		uniname++;
		j++;
	}

	*uniname = (u16) '\0';
	return j;
}

/*
 * UTF-8 <-> UTF-16 for names. Characters above U+FFFF are surrogate pairs on
 * disk and count as two of the MAX_NAME_LENGTH units. A card written elsewhere
 * may hold an unpaired surrogate; as in ntfs-3g it is passed as its own three
 * byte sequence, so that such names stay distinct and can be opened and
 * removed. New names may not contain one. Every other invalid UTF-8 input is
 * rejected, so that a byte string never stands for somebody else's name.
 */
static inline bool is_high_surrogate(u32 c)
{
	return (c & 0xFFFFFC00) == 0xD800;
}

static inline bool is_low_surrogate(u32 c)
{
	return (c & 0xFFFFFC00) == 0xDC00;
}

static s32 __nls_utf16s_to_vfsname(struct super_block *sb, UNI_NAME_T *p_uniname, u8 *p_cstring, s32 buflen)
{
	const u16 *uniname = p_uniname->name;
	s32 i, size, out_len = 0;
	u32 u;

	for (i = 0; i < MAX_NAME_LENGTH && uniname[i]; i++) {
		u = uniname[i];
		if (is_high_surrogate(u) && (i + 1 < MAX_NAME_LENGTH) &&
				is_low_surrogate(uniname[i + 1]))
			u = 0x10000 + ((u & 0x3FF) << 10) +
				(uniname[++i] & 0x3FF);

		size = (u < 0x80) ? 1 : (u < 0x800) ? 2 : (u < 0x10000) ? 3 : 4;
		if (out_len + size >= buflen)
			break;

		if (is_high_surrogate(u) || is_low_surrogate(u)) {
			p_cstring[out_len] = 0xED;
			p_cstring[out_len + 1] = 0x80 | ((u >> 6) & 0x3F);
			p_cstring[out_len + 2] = 0x80 | (u & 0x3F);
		} else {
			utf32_to_utf8(u, p_cstring + out_len, size);
		}
		out_len += size;
	}

	p_cstring[out_len] = '\0';
	return out_len;
}

static s32 __nls_vfsname_to_utf16s(struct super_block *sb, const u8 *p_cstring,
		const s32 len, UNI_NAME_T *p_uniname, s32 *p_lossy)
{
	s32 i = 0, size, n, unilen = 0, lossy = NLS_NAME_NO_LOSSY;
	u16 upname[MAX_NAME_LENGTH+1];
	u16 *uniname = p_uniname->name;
	bool after_high = false;
	unicode_t u;

	BUG_ON(!len);

	while ((i < len) && p_cstring[i]) {
		const u8 *s = p_cstring + i;

		if ((len - i >= 3) && (s[0] == 0xED) &&
				((s[1] & 0xE0) == 0xA0) &&
				((s[2] & 0xC0) == 0x80)) {
			/* an unpaired surrogate */
			u = 0xD000 | ((s[1] & 0x3F) << 6) | (s[2] & 0x3F);
			/* a pair has to be one four byte character */
			if (after_high && is_low_surrogate(u))
				return -EINVAL;
			size = 3;
			lossy |= NLS_NAME_LOSSY;
		} else {
			size = utf8_to_utf32(s, len - i, &u);
			if (size < 0)
				return -EINVAL;
		}
		after_high = is_high_surrogate(u);
		i += size;

		n = (u >= 0x10000) ? 2 : 1;
		if (unilen + n > MAX_NAME_LENGTH)
			return -ENAMETOOLONG;

		if (n == 2) {
			u -= 0x10000;
			uniname[unilen] = 0xD800 | (u >> 10);
			uniname[unilen + 1] = 0xDC00 | (u & 0x3FF);
		} else {
			if ((u < 0x0020) || nls_wstrchr(bad_uni_chars, u))
				lossy |= NLS_NAME_LOSSY;
			uniname[unilen] = u;
		}

		while (n--) {
			upname[unilen] = nls_upper(sb, uniname[unilen]);
			unilen++;
		}
	}

	/* trailing periods were cut off by the caller */
	if (p_cstring[i] != '\0')
		lossy |= NLS_NAME_OVERLEN;

	uniname[unilen] = (u16)'\0';
	p_uniname->name_len = unilen;
	p_uniname->name_hash = exfat_calc_chksum_2byte((void *) upname,
				unilen << 1, 0, CS_DEFAULT);

	if (p_lossy)
		*p_lossy = lossy;

	return unilen;
}

static s32 __exfat_nls_uni16s_to_vfsname(struct super_block *sb, UNI_NAME_T *p_uniname, u8 *p_cstring, s32 buflen)
{
	s32 i, j, len, out_len = 0;
	u8 buf[MAX_CHARSET_SIZE];
	const u16 *uniname = p_uniname->name;
	struct nls_table *nls = EXFAT_SB(sb)->nls_io;

	i = 0;
	while ((i < MAX_NAME_LENGTH) && (out_len < (buflen-1))) {
		if (*uniname == (u16)'\0')
			break;

		len = convert_uni_to_ch(nls, *uniname, buf, NULL);

		if (out_len + len >= buflen)
			len = (buflen - 1) - out_len;

		out_len += len;

		if (len > 1) {
			for (j = 0; j < len; j++)
				*p_cstring++ = (s8) *(buf+j);
		} else { /* len == 1 */
			*p_cstring++ = (s8) *buf;
		}

		uniname++;
		i++;
	}

	*p_cstring = '\0';
	return out_len;
}

static s32 __exfat_nls_vfsname_to_uni16s(struct super_block *sb, const u8 *p_cstring,
		const s32 len, UNI_NAME_T *p_uniname, s32 *p_lossy)
{
	s32 i, unilen, lossy = NLS_NAME_NO_LOSSY;
	u16 upname[MAX_NAME_LENGTH+1];
	u16 *uniname = p_uniname->name;
	struct nls_table *nls = EXFAT_SB(sb)->nls_io;

	BUG_ON(!len);

	i = unilen = 0;
	while ((unilen < MAX_NAME_LENGTH) && (i < len)) {
		i += convert_ch_to_uni(nls, (u8 *)(p_cstring+i), uniname, &lossy);

		if ((*uniname < 0x0020) || nls_wstrchr(bad_uni_chars, *uniname))
			lossy |= NLS_NAME_LOSSY;

		*(upname+unilen) = nls_upper(sb, *uniname);

		uniname++;
		unilen++;
	}

	if (*(p_cstring+i) != '\0')
		lossy |= NLS_NAME_OVERLEN;

	*uniname = (u16)'\0';
	p_uniname->name_len = unilen;
	p_uniname->name_hash =
		exfat_calc_chksum_2byte((void *) upname, unilen<<1, 0, CS_DEFAULT);

	if (p_lossy)
		*p_lossy = lossy;

	return unilen;
}

/*
 * The "utf8" NLS table stops at U+FFFF, so "iocharset=utf8" (the default) has
 * to use the same conversion as the "utf8" option.
 */
static bool exfat_nls_is_utf8(struct super_block *sb)
{
	struct exfat_sb_info *sbi = EXFAT_SB(sb);

	return sbi->options.utf8 || !strcmp(sbi->nls_io->charset, "utf8");
}

s32 exfat_nls_uni16s_to_vfsname(struct super_block *sb, UNI_NAME_T *uniname, u8 *p_cstring, s32 buflen)
{
	if (exfat_nls_is_utf8(sb))
		return __nls_utf16s_to_vfsname(sb, uniname, p_cstring, buflen);

	return __exfat_nls_uni16s_to_vfsname(sb, uniname, p_cstring, buflen);
}

s32 exfat_nls_vfsname_to_uni16s(struct super_block *sb, const u8 *p_cstring, const s32 len, UNI_NAME_T *uniname, s32 *p_lossy)
{
	if (exfat_nls_is_utf8(sb))
		return __nls_vfsname_to_utf16s(sb, p_cstring, len, uniname, p_lossy);
	return __exfat_nls_vfsname_to_uni16s(sb, p_cstring, len, uniname, p_lossy);
}

static s32 convert_ch_to_uni(struct nls_table *nls, u8 *ch, u16 *uni, s32 *lossy)
{
	int len;

	*uni = 0x0;

	if (ch[0] < 0x80) {
		*uni = (u16) ch[0];
		return 1;
	}

	len = nls->char2uni(ch, MAX_CHARSET_SIZE, uni);
	if (len < 0) {
		/* conversion failed */
		DMSG("%s: fail to use nls\n", __func__);
		if (lossy != NULL)
			*lossy |= NLS_NAME_LOSSY;
		*uni = (u16) '_';
		if (!strcmp(nls->charset, "utf8"))
			return 1;
		return 2;
	}

	return len;
}

static s32 convert_uni_to_ch(struct nls_table *nls, u16 uni, u8 *ch, s32 *lossy)
{
	int len;

	ch[0] = 0x0;

	if (uni < 0x0080) {
		ch[0] = (u8) uni;
		return 1;
	}

	len = nls->uni2char(uni, ch, MAX_CHARSET_SIZE);
	if (len < 0) {
		/* conversion failed */
		DMSG("%s: fail to use nls\n", __func__);
		if (lossy != NULL)
			*lossy |= NLS_NAME_LOSSY;
		ch[0] = '_';
		return 1;
	}

	return len;

}
