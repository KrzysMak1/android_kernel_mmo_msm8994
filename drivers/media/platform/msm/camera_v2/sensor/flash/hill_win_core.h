/* Copyright (c) 2026 the Talkman port authors.  GPL-2.0 only.
 *
 * hill_win_core.h -- pure logic of the Hill "Windows flash" profile (Talkman E7).
 * Header-only, no kernel services: the same text is compiled into the kernel
 * (hill_win.c) and into the host test (E7-full-flash/tests/hill_win_test.c).
 *
 * What is 1:1 with Windows (qccamflash8992.sys, emulated in E6b/E6c):
 *   - register sequence 02..08 of the flash path (0x409b10) and of torch (0x409a00)
 *   - limits 0x18 per LED / 0x30 total (0x408504), 50 mA per count
 *   - timer register 07 = (ms-4)/4+1, ms normalised 4..80 (+4)   (0x408474)
 *   - droop register 06: 0x58 (+stage by total mA) for the first preflash
 *   - battery budget (0x40967c / 0x409838), leaky-bucket cooldown (0x406b1c)
 * NOT 1:1 (own safety layer / heuristics, see RAPORT E7): total current cap
 * (flash_cap_ma_total), prime write 08=06 before 08=E7, table lookup by
 * nearest (RG,BG) instead of the 10542-row solver, ack gates.
 */
#ifndef HILL_WIN_CORE_H
#define HILL_WIN_CORE_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
#include <stddef.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t s32;
typedef int64_t s64;
typedef uint64_t u64;
#endif

#define HW_MAX_ENTRIES		256
#define HW_PER_LED_MAX		0x18	/* Windows 0x408504: 1200 mA */
#define HW_TOTAL_MAX		0x30	/* Windows 0x408504: 2400 mA */
#define HW_MA_PER_COUNT		50
#define HW_NOCAP_MA		600	/* hard maximum of the cap without ack */
#define HW_TORCH_NOACK_LEVEL	2	/* levels above need ack (Windows = 6) */
#define HW_ERR_FMT		(-22)
#define HW_ERR_RANGE		(-34)
#define HW_ERR_SUM		(-74)

struct hw_entry { u8 rg, bg, c[3]; };	/* c[0]=reg02, c[1]=reg03, c[2]=reg04 */

struct hw_table {
	int n;
	int nvm_default;	/* 1 = made for the Windows default NVM */
	u32 nvm_crc;		/* CRC32 of the 64 byte NVM when !nvm_default */
	struct hw_entry e[HW_MAX_ENTRIES];
};

/* ------------------------------------------------------------------ CRC32 */
static inline u32 hw_crc32(const u8 *p, int n)
{
	u32 c = 0xffffffffu;
	int i, k;

	for (i = 0; i < n; i++) {
		c ^= p[i];
		for (k = 0; k < 8; k++)
			c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1u)));
	}
	return ~c;
}

/* ----------------------------------------------------------- table parsing
 * Text format (written by tools/hill_btable.py):
 *   HILLB1 nvm=<8 hex | DEFAULT> n=<dec> sum=<8 hex>
 *   then n entries "rr bb c02 c03 c04" (5 x 2 hex digits), whitespace separated
 * sum = sum of all 5*n entry bytes (mod 2^32).  Everything is validated; on any
 * error the table is left unusable (n = 0). */
static inline int hw_hex(char ch)
{
	if (ch >= '0' && ch <= '9')
		return ch - '0';
	if (ch >= 'a' && ch <= 'f')
		return ch - 'a' + 10;
	if (ch >= 'A' && ch <= 'F')
		return ch - 'A' + 10;
	return -1;
}

static inline int hw_isws(char ch)
{
	return ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t';
}

/* parse "<hex digits>" of exactly `digits` length at *pp */
static inline int hw_hexn(const char **pp, const char *end, int digits, u32 *out)
{
	const char *p = *pp;
	u32 v = 0;
	int i, h;

	for (i = 0; i < digits; i++) {
		if (p >= end || (h = hw_hex(*p)) < 0)
			return -1;
		v = (v << 4) | (u32)h;
		p++;
	}
	if (p < end && !hw_isws(*p))
		return -1;
	*pp = p;
	*out = v;
	return 0;
}

static inline int hw_dec(const char **pp, const char *end, u32 *out)
{
	const char *p = *pp;
	u32 v = 0;
	int any = 0;

	while (p < end && *p >= '0' && *p <= '9') {
		v = v * 10 + (u32)(*p - '0');
		if (v > 100000)
			return -1;
		p++;
		any = 1;
	}
	if (!any || (p < end && !hw_isws(*p)))
		return -1;
	*pp = p;
	*out = v;
	return 0;
}

static inline void hw_skipws(const char **pp, const char *end)
{
	while (*pp < end && hw_isws(**pp))
		(*pp)++;
}

static inline int hw_lit(const char **pp, const char *end, const char *lit)
{
	const char *p = *pp;

	while (*lit) {
		if (p >= end || *p != *lit)
			return -1;
		p++;
		lit++;
	}
	*pp = p;
	return 0;
}

static inline int hw_table_parse(struct hw_table *t, const char *s, int len)
{
	const char *p = s, *end = s + len;
	u32 v, n, sum = 0, want, crc = 0;
	int i, k, def = 0;
	struct hw_entry *e;

	t->n = 0;
	while (end > p && (end[-1] == 0 || hw_isws(end[-1])))
		end--;
	hw_skipws(&p, end);
	if (hw_lit(&p, end, "HILLB1 nvm="))
		return HW_ERR_FMT;
	if (!hw_lit(&p, end, "DEFAULT")) {
		def = 1;
	} else if (hw_hexn(&p, end, 8, &crc)) {
		return HW_ERR_FMT;
	}
	hw_skipws(&p, end);
	if (hw_lit(&p, end, "n=") || hw_dec(&p, end, &n))
		return HW_ERR_FMT;
	hw_skipws(&p, end);
	if (hw_lit(&p, end, "sum=") || hw_hexn(&p, end, 8, &want))
		return HW_ERR_FMT;
	if (n < 1 || n > HW_MAX_ENTRIES)
		return HW_ERR_RANGE;
	e = t->e;
	for (i = 0; i < (int)n; i++) {
		u8 b[5];
		int tot;

		hw_skipws(&p, end);
		for (k = 0; k < 5; k++) {
			hw_skipws(&p, end);
			if (hw_hexn(&p, end, 2, &v))
				return HW_ERR_FMT;
			b[k] = (u8)v;
			sum += v;
		}
		tot = b[2] + b[3] + b[4];
		if (!b[0] || !b[1] || b[2] > HW_PER_LED_MAX ||
		    b[3] > HW_PER_LED_MAX || b[4] > HW_PER_LED_MAX ||
		    tot < 1 || tot > HW_TOTAL_MAX)
			return HW_ERR_RANGE;
		e[i].rg = b[0];
		e[i].bg = b[1];
		e[i].c[0] = b[2];
		e[i].c[1] = b[3];
		e[i].c[2] = b[4];
	}
	hw_skipws(&p, end);
	if (p != end)
		return HW_ERR_FMT;
	if (sum != want)
		return HW_ERR_SUM;
	t->nvm_default = def;
	t->nvm_crc = crc;
	t->n = (int)n;
	return 0;
}

/* nearest entry to (rg,bg); (0,0) = the "no request" row of Windows */
static inline int hw_pick(const struct hw_table *t, int rg, int bg)
{
	int i, best = -1;
	s32 bd = 0x7fffffff;

	for (i = 0; i < t->n; i++) {
		s32 dr = (s32)t->e[i].rg - rg, db = (s32)t->e[i].bg - bg;
		s32 d = dr * dr + db * db;

		if (d < bd) {
			bd = d;
			best = i;
		}
	}
	return best;
}

/* ------------------------------------------------------------ safety cap */
/* Effective cap in mA: min(requested, 600) without ack, min(requested, 2400)
 * with ack; never below 50 (one count), never above the Windows limit. */
static inline int hw_cap_ma(int requested, int ack)
{
	int lim = ack ? HW_TOTAL_MAX * HW_MA_PER_COUNT : HW_NOCAP_MA;

	if (requested < HW_MA_PER_COUNT)
		requested = HW_MA_PER_COUNT;
	return requested > lim ? lim : requested;
}

/* Scale counts down proportionally so that sum <= cap_counts (largest remainder). */
static inline void hw_cap_counts(u8 c[3], int cap_counts)
{
	int tot = c[0] + c[1] + c[2], i, left, f[3], r[3];

	if (tot <= cap_counts)
		return;
	left = cap_counts;
	for (i = 0; i < 3; i++) {
		int num = c[i] * cap_counts;

		f[i] = num / tot;
		r[i] = num % tot;
		left -= f[i];
	}
	while (left > 0) {
		int bi = -1, br = 0;

		for (i = 0; i < 3; i++)
			if (c[i] > f[i] && r[i] > br) {
				br = r[i];
				bi = i;
			}
		if (bi < 0)
			break;
		f[bi]++;
		r[bi] = 0;	/* each LED gets at most one remainder unit */
		left--;
	}
	for (i = 0; i < 3; i++)
		c[i] = (u8)f[i];
}

/* ------------------------------------------------------ battery budget
 * Port of qccamflash8992.sys 0x40967c (check) + 0x409838 (scale).
 * hist[] = recent load samples in mA (20 slots), n = samples taken so far.
 * Returns the Windows result code: 1 = unchanged, 2 = scaled, 3/4/5/6 = fallback
 * to 250 mA total, 7 = BLOCKED (counts untouched, caller must not fire). */
struct hw_batt {
	int hist[20];
	int n;			/* samples recorded (saturates at 20 = full) */
	int pos;
};

static inline void hw_batt_add(struct hw_batt *b, int ma)
{
	if (ma < 0)
		ma = -ma;
	b->hist[b->pos] = ma;
	b->pos = (b->pos + 1) % 20;
	if (b->n < 20)
		b->n++;
}

static inline void hw_scale(u8 c[3], unsigned int limit_ma)
{
	unsigned int total = ((unsigned int)c[0] + c[1] + c[2]) & 0xff;
	unsigned int lim_counts = limit_ma / 50, excess, i;

	if (!total || lim_counts >= total)
		return;
	excess = (total - lim_counts) & 0xff;
	for (i = 0; i < 3; i++) {
		unsigned int red = (c[i] * excess) / total;	/* trunc, like (char)(int) */

		c[i] = (u8)(c[i] - red);
	}
}

#define HW_BATT_BLOCK	7
static inline int hw_batt_apply(const struct hw_batt *b, u8 c[3], int platform14)
{
	unsigned int p = ((unsigned int)c[0] + c[1] + c[2]) * 50;
	int need, max = 0, i, limit;
	int full = b->n >= 20;

	need = platform14 ? (int)(p / 10) * 11 : (int)(p / 3) * 4;
	if (b->n == 0) {			/* no history yet: code 4 */
		hw_scale(c, 250);
		return 4;
	}
	for (i = 0; i < 20; i++)		/* unused slots are 0, as in Windows */
		if (b->hist[i] > max)
			max = b->hist[i];
	if (!full) {
		/* Windows: (index == 0 && hist[0] == 0) || max == 0 -> code 3 */
		if (max == 0 || (b->n == 1 && b->hist[0] == 0)) {
			hw_scale(c, 250);
			return 3;
		}
		limit = 0x1130;			/* 4400 */
	} else {
		limit = 0x11f8;			/* 4600 */
	}
	if (max >= 5000)
		return HW_BATT_BLOCK;		/* code 7: flash blocked */
	if (limit < need + max) {
		int x = need - limit + max;	/* excess over the limit */

		if (need < x) {			/* code 5 */
			hw_scale(c, 250);
			return 5;
		} else {
			int need2 = need - x;
			int p2 = platform14 ? (need2 / 11) * 10 : (need2 >> 2) * 3;

			if (p2 < 250) {		/* code 6 */
				hw_scale(c, 250);
				return 6;
			}
			hw_scale(c, (unsigned int)p2);
			return 2;
		}
	}
	return 1;
}

/* ------------------------------------------------- leaky-bucket cooldown
 * Windows 0x406b1c, all in ms: load drains in real time; denies when
 * load > 800 + arg3 (and latches), adds `add` per event, latches the NEXT
 * request when load > arg3.  Windows calls it with (add=420, arg3=14000). */
struct hw_leaky {
	s64 load;	/* ms */
	s64 last;	/* ms timestamp, 0 = never */
	int latched;
};

static inline int hw_leaky_charge(struct hw_leaky *l, s64 now, int add, int arg3)
{
	if (l->last) {
		s64 el = now - l->last;

		if (el < 0)
			el = 0;
		if (l->load > el) {
			l->load -= el;
		} else {
			l->load = 0;
			l->latched = 0;
		}
	}
	l->last = now;
	if (l->latched)
		return 0;
	if (l->load > 800 + arg3) {
		l->latched = 1;
		l->load += 1600;
		return 0;
	}
	l->load += add;
	if (l->load > arg3)
		l->latched = 1;
	return 1;
}

/* --------------------------------------------------- register sequences */
struct hw_reg { u8 reg, val; };

/* timer register 07 from the requested pulse length in ms (0x408474 + 0x409b10) */
static inline u8 hw_timer_code(int ms, int highpower)
{
	int lim = highpower ? 40 : 80;

	if (ms < 4)
		ms = 4;
	if (ms > lim)
		ms = lim;
	ms += 4;
	if (ms < 5)
		return 0;
	ms = (ms - 4) / 4 + 1;
	return (u8)(ms > 0x1f ? 0x1f : ms);
}

/* droop register 06: base 0x58 for the first preflash, + stage by total mA */
static inline u8 hw_droop(int total_ma, int first_preflash)
{
	int stage;

	if (total_ma <= 250)
		return 0;
	stage = total_ma <= 1750 ? 0 : total_ma <= 1900 ? 2 :
		total_ma <= 2050 ? 4 : 6;
	return (u8)((first_preflash ? 0x58 : 0) + stage);
}

/* the "prime" step is NOT Windows: torch mode with level 0, so the boost converter is
 * running before 08=E7 (measured by hraj9258: flash mode does not start from standby) */
static inline int hw_build_prime(struct hw_reg *r)
{
	int n = 0;

	r[n].reg = 0x05; r[n++].val = 0x19;
	r[n].reg = 0x02; r[n++].val = 0x00;
	r[n].reg = 0x03; r[n++].val = 0x00;
	r[n].reg = 0x04; r[n++].val = 0x00;
	r[n].reg = 0x06; r[n++].val = 0x00;
	r[n].reg = 0x07; r[n++].val = 0x00;
	r[n].reg = 0x08; r[n++].val = 0x06;
	return n;
}

/* Windows flash write 0x409b10: 02,03,04 = counts (level 0), 05=D9, 06, 07, 08=E7 */
static inline int hw_build_flash(struct hw_reg *r, const u8 c[3], int ms,
	int highpower, int first_preflash)
{
	int n = 0, tot = (c[0] + c[1] + c[2]) * HW_MA_PER_COUNT;

	r[n].reg = 0x02; r[n++].val = c[0];
	r[n].reg = 0x03; r[n++].val = c[1];
	r[n].reg = 0x04; r[n++].val = c[2];
	r[n].reg = 0x05; r[n++].val = 0xd9;
	r[n].reg = 0x06; r[n++].val = hw_droop(tot, first_preflash);
	r[n].reg = 0x07; r[n++].val = hw_timer_code(ms, highpower);
	r[n].reg = 0x08; r[n++].val = 0xe7;
	return n;
}

/* torch 0x409a00: level in bits [7:5] of 02..04 (Windows: level 6 = 0xC0), 05=19, 08=06 */
static inline int hw_build_torch(struct hw_reg *r, int level)
{
	int n = 0;
	u8 v;

	if (level < 1)
		level = 1;
	if (level > 7)
		level = 7;
	v = (u8)(level << 5);
	r[n].reg = 0x02; r[n++].val = v;
	r[n].reg = 0x03; r[n++].val = v;
	r[n].reg = 0x04; r[n++].val = v;
	r[n].reg = 0x05; r[n++].val = 0x19;
	r[n].reg = 0x06; r[n++].val = 0x00;
	r[n].reg = 0x07; r[n++].val = 0x00;
	r[n].reg = 0x08; r[n++].val = 0x06;
	return n;
}

#endif /* HILL_WIN_CORE_H */
