/* EACA (Lumia 950 rear module) factory NVM: structural validation and focus
 * calibration decode.  Pure functions with no kernel dependencies other than
 * the u8/u16/u32 types and errno values, so the very same code is built by
 * the kernel (talkman_eaca_actuator.inc) and by the host test
 * (work/publish-prep/generalize/tests/test_eaca_nvm.c).
 *
 * Layout (recovered from the Windows driver parser, 0x414090/0x4192D4/
 * 0x41A900/0x41A9CC/0x41C508/0x419434):
 *   [0]      map version, >= 0x20 (0xff/0x00 = erased/blank)
 *   [1]      flag byte; 0x02 = AF block present
 *   [2..3]   checksum address, 13 bits (byte 3 if flag 0x08, else byte 2)
 *   bitfield from bit 16: 13 (or 18 if flag 0x80) bits + 5/5/7/8/12 bits for
 *            flags 0x40/0x20/0x10/0x08/0x04, then a 12-bit AF block address
 *   [csum]   two big-endian end-around-carry byte sums over [0, csum)
 * AF block: flags, optional extra flags, three position series (horizontal,
 * upward, downward); each is optional mask + optional base + up to nine
 * big-endian deltas.  Cumulative positions are 16-bit DAC codes:
 *   position 0 far limit, 3 infinity, 6 macro, 8 near limit.
 *
 * Nothing here compares against any particular unit's values.  A phone is
 * accepted when its own NVM is internally consistent (checksum, bounds) and
 * its own AF endpoints are ordered and in the actuator's code range.
 */
#ifndef TALKMAN_EACA_NVM_H
#define TALKMAN_EACA_NVM_H

#define TALKMAN_EACA_NVM_PAGES 12
#define TALKMAN_EACA_NVM_BYTES (TALKMAN_EACA_NVM_PAGES * 64)
#define TALKMAN_EACA_DAC_LIMIT 2047	/* highest plausible actuator code */
#define TALKMAN_EACA_MIN_SPAN 128	/* near - far, in DAC codes */
#define TALKMAN_EACA_MIN_GAP 16		/* far<inf<macro<=near spacing */

/* Reference calibration of the unit the driver was developed on.  Used only
 * as a documented default when a unit's NVM fails validation. */
#define TALKMAN_EACA_DEFAULT_FAR 621
#define TALKMAN_EACA_DEFAULT_INF 901
#define TALKMAN_EACA_DEFAULT_MACRO 1190
#define TALKMAN_EACA_DEFAULT_UP_MACRO 1300
#define TALKMAN_EACA_DEFAULT_NEAR 1481

struct talkman_eaca_af {
	u16 far_limit;
	u16 infinity;
	u16 macro;
	u16 up_macro;
	u16 near_limit;
};

static unsigned int talkman_eaca_nvm_bits(const u8 *d, unsigned int pos,
					  unsigned int count)
{
	unsigned int v = 0, b;

	for (b = pos; b < pos + count; b++)
		v = (v << 1) | ((d[b >> 3] >> (7 - (b & 7))) & 1);
	return v;
}

/* End-around-carry Fletcher-style sums, as in Windows 0x419434. */
static u16 talkman_eaca_nvm_sum(const u8 *d, unsigned int n)
{
	unsigned int i, s1 = 0, s2 = 0;

	for (i = 0; i < n; i++) {
		s1 += d[i];
		s1 = (s1 + ((s1 >> 8) & 1)) & 255;
		s2 += s1;
		s2 = (s2 + ((s2 >> 8) & 1)) & 255;
	}
	return (u16)(s1 | (s2 << 8));
}

struct talkman_eaca_series {
	u32 pos[10];	/* 32-bit: a bogus delta chain must not wrap into range */
	u16 avail;	/* bit k: position k explicitly present */
};

struct talkman_eaca_cursor {
	const u8 *d;
	unsigned int p, end;
	int bad;
};

static unsigned int talkman_eaca_u8(struct talkman_eaca_cursor *c)
{
	if (c->p >= c->end) {
		c->bad = 1;
		return 0;
	}
	return c->d[c->p++];
}

static unsigned int talkman_eaca_u16(struct talkman_eaca_cursor *c)
{
	unsigned int hi = talkman_eaca_u8(c);

	return (hi << 8) | talkman_eaca_u8(c);
}

static int talkman_eaca_pick(const struct talkman_eaca_series *s, unsigned int bit,
			     unsigned int *out)
{
	if (!(s->avail & (1U << bit)))
		return 0;
	*out = s->pos[bit];
	return 1;
}

/* Validate a raw EACA NVM image of `len` bytes (normally 768) and decode
 * this unit's AF endpoints.  Returns 0, -ENODEV (not an EACA NVM / blank),
 * -EIO (checksum mismatch) or -EINVAL (inconsistent or implausible AF data). */
static int talkman_eaca_nvm_parse(const u8 *d, unsigned int len,
				  struct talkman_eaca_af *out)
{
	static const unsigned int rel_flag[3] = { 1, 2, 4 };
	static const unsigned int base_flag[3] = { 8, 16, 32 };
	struct talkman_eaca_series s[3];
	struct talkman_eaca_cursor c;
	unsigned int flags, ci, csum, bits, af, af_flags, extra = 0, hmask = 0;
	unsigned int far_c = 0, inf_c = 0, macro_c = 0, up_c = 0, near_c = 0;
	unsigned int i, k, mask, base, third;
	static const struct { u8 flag, width; } widths[5] = {
		{ 0x40, 5 }, { 0x20, 5 }, { 0x10, 7 }, { 0x08, 8 }, { 0x04, 12 },
	};

	if (!d || len < 64)
		return -EINVAL;
	if (d[0] < 0x20 || d[0] == 0xff)
		return -ENODEV;
	flags = d[1];
	ci = (flags & 8) ? 3 : 2;
	csum = (d[ci] << 5) | (d[ci + 1] >> 3);
	if (csum < 16 || csum + 2 > len)
		return -ENODEV;
	if (talkman_eaca_nvm_sum(d, csum) != (u16)((d[csum] << 8) | d[csum + 1]))
		return -EIO;
	if (!(flags & 2))
		return -EINVAL;
	bits = (flags & 0x80) ? 18 : 13;
	for (i = 0; i < 5; i++)
		if (flags & widths[i].flag)
			bits += widths[i].width;
	if (16 + bits + 12 > len * 8)
		return -EINVAL;
	af = talkman_eaca_nvm_bits(d, 16 + bits, 12);
	if (!af || af >= csum)
		return -EINVAL;

	c.d = d;
	c.p = af;
	c.end = csum;
	c.bad = 0;
	af_flags = talkman_eaca_u8(&c);
	if (af_flags & 0x80) {
		extra = talkman_eaca_u8(&c);
		if (extra & 0x80) {
			third = talkman_eaca_u8(&c);
			if (third & 7)
				talkman_eaca_u16(&c);
		}
		if (extra & 2)
			talkman_eaca_u8(&c);
		if (extra & 8) {
			talkman_eaca_u8(&c);
			talkman_eaca_u8(&c);
		}
	}
	for (k = 0; k < 3; k++) {
		mask = 0;
		if (af_flags & rel_flag[k])
			mask = (k == 0 || (extra & 1)) ? talkman_eaca_u8(&c) : hmask;
		if (k == 0)
			hmask = mask;
		base = (af_flags & base_flag[k]) ? talkman_eaca_u16(&c) : 0;
		s[k].pos[0] = base;
		for (i = 0; i < 9; i++)
			s[k].pos[i + 1] = s[k].pos[i] +
				((mask & (1U << i)) ? talkman_eaca_u16(&c) : 0);
		s[k].avail = (u16)((mask << 1) | ((af_flags & base_flag[k]) ? 1 : 0));
		if (c.bad)
			return -EINVAL;
	}

	/* Series: 0 horizontal, 1 upward, 2 downward (stock endpoint choice). */
	if (!talkman_eaca_pick(&s[2], 0, &far_c) &&
	    !talkman_eaca_pick(&s[0], 0, &far_c) &&
	    !talkman_eaca_pick(&s[1], 0, &far_c))
		return -EINVAL;
	if (!talkman_eaca_pick(&s[0], 3, &inf_c) ||
	    !talkman_eaca_pick(&s[0], 6, &macro_c))
		return -EINVAL;
	if (!talkman_eaca_pick(&s[1], 8, &near_c) &&
	    !talkman_eaca_pick(&s[0], 8, &near_c) &&
	    !talkman_eaca_pick(&s[2], 8, &near_c))
		return -EINVAL;
	if (!talkman_eaca_pick(&s[1], 6, &up_c))
		up_c = macro_c;

	if (!far_c || near_c > TALKMAN_EACA_DAC_LIMIT ||
	    far_c + TALKMAN_EACA_MIN_GAP > inf_c ||
	    inf_c + TALKMAN_EACA_MIN_GAP > macro_c || macro_c > near_c ||
	    near_c - far_c < TALKMAN_EACA_MIN_SPAN ||
	    up_c < far_c || up_c > near_c)
		return -EINVAL;
	out->far_limit = far_c;
	out->infinity = inf_c;
	out->macro = macro_c;
	out->up_macro = up_c;
	out->near_limit = near_c;
	return 0;
}

#endif /* TALKMAN_EACA_NVM_H */
