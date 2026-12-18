/* Copyright (c) 2026 the Talkman port authors.  GPL-2.0 only.
 *
 * hill_nvm.c -- read-only dump of the Hill LED driver NVM (Talkman E6d).
 * Part of the TALKMAN_HILL_FLASH=1 variant only.  See the comment below and
 * camera-re16-20261211/rear-fix/codex-stages/E6d-hill-nvm/RAPORT.md.
 */

#define pr_fmt(fmt) "%s:%d " fmt, __func__, __LINE__

#include <linux/module.h>
#include <linux/delay.h>
#include <linux/debugfs.h>
#include "msm_flash_hill.h"
#include "msm_camera_dt_util.h"
#include "msm_cci.h"
#include "hill_win.h"	/* TALKMAN E7 */

/* msm_flash_hill.c (TALKMAN E6 / E6d) */
extern int talkman_hill_stage;
extern struct msm_flash_ctrl_t *talkman_hill_ctrl;

/*
 * ---- TALKMAN E6d: hill_nvm_dump (own code, GPL-2.0 only) ------------------------
 * Separate translation unit, linked into msm_flash.o together with
 * msm_flash_hill.o (flash/Makefile, only with TALKMAN_HILL_FLASH=1), so the
 * module parameters stay under /sys/module/msm_flash/parameters and the code
 * of msm_flash_hill.c is compiled exactly as before.
 *
 *   echo 1 > /sys/module/msm_flash/parameters/hill_nvm_dump
 *   cat      /sys/module/msm_flash/parameters/hill_nvm      (text, 128 hex)
 *   cat      /sys/kernel/debug/talkman_hill_nvm             (binary, 64 bytes)
 *
 * Reads the 64 byte NVM of the Hill LED driver (4 pages x 16 bytes), the same
 * way the Windows driver (qccamflash8992.sys, function 0x408878) does on every
 * start:
 *
 *   per page P in {0x10..0x1f, 0x20..0x2f, 0x30..0x3f, 0x40..0x4f}:
 *     08 = 0x05 ; 0a = first ; 0b = last ; 0d = 0xA7        (0x408944)
 *     wait 7000 us                                          (0x404198(0x1b58))
 *     poll reg 0x0e, at most 20 times, 500 us apart         (0x408988)
 *       (v & 7) != 0 -> error, stop;  (v & 8) == 0 -> done
 *     16 single-byte reads of regs 0x10..0x1f               (0x405958)
 *   at the end, always, also after a failure:  08 = 0x03    (0x409f44)
 *   every register access: 1 try + 3 retries, 1000 us apart (0x4059c8/0x405888)
 *
 * Why 08 = 0x05 is believed to light nothing (inference, NOT a measurement):
 *  - the enable values that light the LEDs are 0x06 (torch) and 0x07 (flash),
 *    both with bit 1 set; 0x05 has bit 1 clear (hraj9258 hill.c register map);
 *  - Windows uses 08 = 0x05 for service commands only: the NVM read (0x408878),
 *    the temperature/status read (0x409480) and, at EVERY power-on (0x4082ac,
 *    called by the power handler 0x409904 before it writes 05 = 0), byte reads
 *    of NVM 0x10/0x11, 0/0 and 1/1 -- i.e. in the part's power-up state, with
 *    the current registers not yet programmed;
 *  - the current registers are never written here and are required to be at
 *    level 0 (bits [7:5]) by default; hraj9258 measured that nothing emits at
 *    level 0, even in torch mode.
 * Register 05 (mode, power-up value 0xcc, written 0 by Windows only AFTER these
 * reads) is deliberately not written either.
 *
 * Safety rules of THIS port (not in Windows):
 *  - the only registers ever written are 08, 0a, 0b, 0d (hill_nvm_wr() refuses
 *    everything else, in particular the current registers 02..07, and refuses
 *    other values for 08 and 0d);
 *  - hill_stage must be 0; the ID register must read 0x16 first; registers
 *    02..08 are read (read only) and the dump is refused when the part is
 *    already in torch/flash mode (08 & 7 == 6 or 7), or when any current
 *    register 02..04 has a level in bits [7:5] (hill_nvm_force=1 skips only
 *    that second test);
 *  - once the first write was attempted, 08 = 0x03 is written at the end on
 *    every path (3 attempts) and read back.
 * NOT 1:1 with Windows: the gating and the read-back are additions.
 */

#define HILL_NVM_EXPECT_ID	0x16
#define HILL_NVM_PAGES		4
#define HILL_NVM_PAGE_BYTES	16
#define HILL_NVM_POLLS		20	/* Windows 0x408988: r6 < 0x14 */
#define HILL_NVM_SETTLE_US	7000	/* Windows 0x404198(0x1b58) */
#define HILL_NVM_POLL_US	500	/* Windows 0x404198(0x1f4) */
#define HILL_NVM_I2C_TRIES	4	/* Windows 0x4059c8: 1 + 3 retries */
#define HILL_NVM_I2C_RETRY_US	1000

static u8 hill_nvm_buf[HILL_NVM_PAGES * HILL_NVM_PAGE_BYTES];
static unsigned int hill_nvm_mask;		/* pages read OK */
static int hill_nvm_rc = -ENODATA;		/* -ENODATA: never run */
static int hill_nvm_nibble = -1;		/* -1 unknown, 0 bad, 1 ok */
static int hill_nvm_force;
module_param(hill_nvm_force, int, 0644);
MODULE_PARM_DESC(hill_nvm_force,
	"1 = hill_nvm_dump ignores non-zero level bits in regs 02..04 (never ignores torch/flash mode)");
static struct debugfs_blob_wrapper hill_nvm_blob = {
	.data = hill_nvm_buf, .size = sizeof(hill_nvm_buf),
};
static struct dentry *hill_nvm_dentry;

static int hill_nvm_rd(struct msm_flash_ctrl_t *f, uint32_t reg, uint8_t *v)
{
	uint16_t d = 0;
	int rc = -EIO, t;

	for (t = 0; t < HILL_NVM_I2C_TRIES; t++) {
		rc = f->flash_i2c_client.i2c_func_tbl->i2c_read(
			&f->flash_i2c_client, reg, &d, MSM_CAMERA_I2C_BYTE_DATA);
		if (rc >= 0) {
			*v = d & 0xff;
			return 0;
		}
		if (t < HILL_NVM_I2C_TRIES - 1)
			usleep_range(HILL_NVM_I2C_RETRY_US,
				HILL_NVM_I2C_RETRY_US + 500);
	}
	return rc < 0 ? rc : -EIO;
}

/* The ONLY write path of hill_nvm_dump.  Whitelist: 08, 0a, 0b, 0d. */
static int hill_nvm_wr(struct msm_flash_ctrl_t *f, uint32_t reg, uint8_t val)
{
	int rc = -EIO, t;

	switch (reg) {
	case 0x08:
		if (val != 0x05 && val != 0x03)
			return -EPERM;
		break;
	case 0x0a:
		if (val != 0x10 && val != 0x20 && val != 0x30 && val != 0x40)
			return -EPERM;
		break;
	case 0x0b:
		if (val != 0x1f && val != 0x2f && val != 0x3f && val != 0x4f)
			return -EPERM;
		break;
	case 0x0d:
		if (val != 0xa7)
			return -EPERM;
		break;
	default:	/* in particular 0x02..0x07 (LED current / timer) */
		return -EPERM;
	}
	for (t = 0; t < HILL_NVM_I2C_TRIES; t++) {
		rc = f->flash_i2c_client.i2c_func_tbl->i2c_write(
			&f->flash_i2c_client, reg, val, MSM_CAMERA_I2C_BYTE_DATA);
		if (rc >= 0)
			return 0;
		if (t < HILL_NVM_I2C_TRIES - 1)
			usleep_range(HILL_NVM_I2C_RETRY_US,
				HILL_NVM_I2C_RETRY_US + 500);
	}
	return rc < 0 ? rc : -EIO;
}

static void hill_nvm_hex(char *dst, const u8 *src, int n)
{
	static const char hx[] = "0123456789abcdef";
	int i;

	for (i = 0; i < n; i++) {
		dst[2 * i] = hx[src[i] >> 4];
		dst[2 * i + 1] = hx[src[i] & 15];
	}
	dst[2 * n] = 0;
}

/* One Windows page read (0x408944 + 0x408988 + 0x405958).  *st = last reg 0e. */
static int hill_nvm_page(struct msm_flash_ctrl_t *f, int page, u8 *out,
	uint8_t *st)
{
	uint8_t first = 0x10 * (page + 1), last = first + 0x0f, v = 0;
	int rc, i;
	const char *step;

	*st = 0;
	step = "w08";
	rc = hill_nvm_wr(f, 0x08, 0x05);
	if (rc)
		goto fail;
	step = "w0a";
	rc = hill_nvm_wr(f, 0x0a, first);
	if (rc)
		goto fail;
	step = "w0b";
	rc = hill_nvm_wr(f, 0x0b, last);
	if (rc)
		goto fail;
	step = "w0d";
	rc = hill_nvm_wr(f, 0x0d, 0xa7);
	if (rc)
		goto fail;

	usleep_range(HILL_NVM_SETTLE_US, HILL_NVM_SETTLE_US + 500);

	step = "poll-timeout";
	rc = -ETIMEDOUT;
	for (i = 0; i < HILL_NVM_POLLS; i++) {
		v = 0;
		rc = hill_nvm_rd(f, 0x0e, &v);
		if (rc) {
			step = "poll-read";
			goto fail;
		}
		*st = v;
		if (v & 7) {
			step = "poll-error-bits";
			rc = -EIO;
			goto fail;
		}
		if (!(v & 8)) {
			rc = 0;
			break;
		}
		rc = -ETIMEDOUT;
		usleep_range(HILL_NVM_POLL_US, HILL_NVM_POLL_US + 100);
	}
	if (rc)
		goto fail;

	for (i = 0; i < HILL_NVM_PAGE_BYTES; i++) {
		rc = hill_nvm_rd(f, 0x10 + i, &out[i]);
		if (rc) {
			step = "data-read";
			goto fail;
		}
	}
	return 0;
fail:
	pr_err("TALKMAN_HILL_NVM_FAIL page=%d step=%s status=0x%02x rc=%d\n",
		page, step, *st, rc);
	return rc;
}

static int hill_nvm_dump_set(const char *val, const struct kernel_param *kp)
{
	struct msm_flash_ctrl_t *f = talkman_hill_ctrl;
	uint8_t idv = 0, r[9], st, sb = 0;
	int v, rc, prc = 0, sbrc, held = 0, page, i, t;
	bool wrote = false;
	u8 pg[HILL_NVM_PAGE_BYTES];
	char hex[2 * HILL_NVM_PAGE_BYTES + 1];

	if (kstrtoint(val, 0, &v) || v != 1)
		return -EINVAL;
	if (!f || !f->dt_id_valid) {
		pr_err("TALKMAN_HILL_NVM_DONE rc=%d reason=no-flash-node-or-id\n",
			-ENODEV);
		return -ENODEV;
	}
	if (talkman_hill_stage != 0) {
		pr_err("TALKMAN_HILL_NVM_DONE rc=%d reason=hill_stage=%d (must be 0)\n",
			-EPERM, talkman_hill_stage);
		return -EPERM;
	}

	mutex_lock(f->flash_mutex);
	hill_nvm_mask = 0;
	hill_nvm_nibble = -1;
	memset(hill_nvm_buf, 0, sizeof(hill_nvm_buf));
	if (!hill_nvm_dentry)
		hill_nvm_dentry = debugfs_create_blob("talkman_hill_nvm", 0444,
			NULL, &hill_nvm_blob);

	if (!f->dt_cci_inited) {
		rc = f->flash_i2c_client.i2c_func_tbl->i2c_util(
			&f->flash_i2c_client, MSM_CCI_INIT);
		if (rc < 0) {
			pr_err("TALKMAN_HILL_NVM_DONE rc=%d reason=cci-init\n", rc);
			hill_nvm_rc = rc;
			mutex_unlock(f->flash_mutex);
			return rc;
		}
		held = 1;
	}

	/* 1. identity, read only */
	rc = hill_nvm_rd(f, f->dt_id_reg, &idv);
	if (rc || idv != f->dt_id_val || idv != HILL_NVM_EXPECT_ID) {
		pr_err("TALKMAN_HILL_NVM_REFUSED reason=id read=0x%02x expect=0x%02x rc=%d\n",
			idv, HILL_NVM_EXPECT_ID, rc);
		rc = rc ? rc : -ENODEV;
		goto out;
	}

	/* 2. state of 02..08, read only */
	for (i = 2; i <= 8; i++) {
		rc = hill_nvm_rd(f, i, &r[i]);
		if (rc) {
			pr_err("TALKMAN_HILL_NVM_REFUSED reason=state-read reg=0x%02x rc=%d\n",
				i, rc);
			goto out;
		}
	}
	pr_info("TALKMAN_HILL_NVM_PRE r02=0x%02x r03=0x%02x r04=0x%02x r05=0x%02x r06=0x%02x r07=0x%02x r08=0x%02x\n",
		r[2], r[3], r[4], r[5], r[6], r[7], r[8]);
	if ((r[8] & 7) == 6 || (r[8] & 7) == 7) {
		pr_err("TALKMAN_HILL_NVM_REFUSED reason=led-mode r08=0x%02x\n", r[8]);
		rc = -EBUSY;
		goto out;
	}
	if (((r[2] | r[3] | r[4]) & 0xe0) && !hill_nvm_force) {
		pr_err("TALKMAN_HILL_NVM_REFUSED reason=current-level r02=0x%02x r03=0x%02x r04=0x%02x (hill_nvm_force=1 overrides)\n",
			r[2], r[3], r[4]);
		rc = -EBUSY;
		goto out;
	}

	/* 3. the Windows sequence; any failure stops it (as in Windows) */
	wrote = true;	/* from here on 08=0x03 is mandatory */
	for (page = 0; page < HILL_NVM_PAGES; page++) {
		prc = hill_nvm_page(f, page, pg, &st);
		if (prc)
			break;
		memcpy(&hill_nvm_buf[page * HILL_NVM_PAGE_BYTES], pg, sizeof(pg));
		hill_nvm_mask |= 1u << page;
		hill_nvm_hex(hex, pg, sizeof(pg));
		pr_info("TALKMAN_HILL_NVM page=%d status=0x%02x data=%s\n",
			page, st, hex);
	}
	if (hill_nvm_mask & 1u)
		hill_nvm_nibble = (hill_nvm_buf[1] & 0xf) == 4;
	rc = prc;

out:
	/* 4. standby, on EVERY path once a write was attempted */
	sbrc = 0;
	if (wrote) {
		sbrc = -EIO;
		for (t = 0; t < 3 && sbrc; t++) {
			sbrc = hill_nvm_wr(f, 0x08, 0x03);
			if (sbrc)
				msleep(2);
		}
		if (!sbrc) {
			if (hill_nvm_rd(f, 0x08, &sb))
				sb = 0xff;
			pr_info("TALKMAN_HILL_NVM_STBY r08=0x%02x %s\n", sb,
				sb == 0x03 ? "OK" : "UNEXPECTED");
			if (sb != 0x03)
				sbrc = -EIO;
		}
		if (sbrc)
			pr_err("TALKMAN_HILL_NVM_STBY_FAULT rc=%d: part may not be in standby 08=0x03; power-cycle if in doubt\n",
				sbrc);
	}
	if (held)
		f->flash_i2c_client.i2c_func_tbl->i2c_util(
			&f->flash_i2c_client, MSM_CCI_RELEASE);
	hill_nvm_rc = sbrc ? sbrc : rc;
	/* TALKMAN E7: hand the NVM to the Windows flash profile (validated there) */
	hill_win_nvm_update(hill_nvm_buf, (!hill_nvm_rc ? hill_nvm_mask : 0), hill_nvm_nibble);
	pr_info("TALKMAN_HILL_NVM_DONE rc=%d pages=0x%x nibble=%s standby=%s\n",
		hill_nvm_rc, hill_nvm_mask,
		hill_nvm_nibble < 0 ? "n/a" : (hill_nvm_nibble ? "ok" : "BAD"),
		!wrote ? "untouched" : (sbrc ? "FAULT" : "ok"));
	mutex_unlock(f->flash_mutex);
	return hill_nvm_rc;
}

static const struct kernel_param_ops hill_nvm_dump_ops = {
	.set = hill_nvm_dump_set,
};
module_param_cb(hill_nvm_dump, &hill_nvm_dump_ops, NULL, 0200);

static int hill_nvm_get(char *buf, const struct kernel_param *kp)
{
	int n = scnprintf(buf, PAGE_SIZE - 2, "rc=%d pages=0x%x nibble=%s data=",
		hill_nvm_rc, hill_nvm_mask,
		hill_nvm_nibble < 0 ? "n/a" : (hill_nvm_nibble ? "ok" : "BAD"));

	if (n + 2 * (int)sizeof(hill_nvm_buf) + 1 > PAGE_SIZE - 2)
		return n;
	hill_nvm_hex(buf + n, hill_nvm_buf, sizeof(hill_nvm_buf));
	return n + 2 * sizeof(hill_nvm_buf);
}

static const struct kernel_param_ops hill_nvm_ops = {
	.get = hill_nvm_get,
};
module_param_cb(hill_nvm, &hill_nvm_ops, NULL, 0444);
/* ---- end TALKMAN E6d ------------------------------------------------------ */
