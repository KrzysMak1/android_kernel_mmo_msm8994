/* Copyright (c) 2026 the Talkman port authors.  GPL-2.0 only.
 *
 * hill_win.c -- Hill "Windows flash" profile (Talkman E7, LUKA 29).
 * Part of the TALKMAN_HILL_FLASH=1 variant only; own code, no code of Microsoft.
 * Logic in hill_win_core.h (host-tested against the Windows driver emulation).
 *
 * Off by default: hill_win_mode=0 leaves the E6 sequences untouched.
 *
 *   hill_win_mode   bit0 (1) CFG LOW   = Windows torch encoding, level hill_win_torch_level
 *                   bit1 (2) CFG HIGH  = Windows flash: per-LED currents from the table
 *                                        (nearest (RG,BG) to hill_win_target), 02..08 as
 *                                        qccamflash8992.sys 0x409b10, then 08=03 after the pulse
 *                   bit2 (4) CFG LOW   = preflash pulse train with the SAME currents
 *                                        (experimental, NOT 1:1: Windows preflash is per frame)
 *   flash_cap_ma_total  default 150, hard maximum 600 mA unless hill_win_ack
 *   hill_win_ack        write "WINDOWS-2400-ACK": cap may exceed 600 mA (<= 2400), torch levels > 2
 *   hill_win_table      write-only, text table from tools/hill_btable.py (validated)
 *   hill_win_target     "rg bg" (R/G*256, B/G*256) of the ambient light; "0 0" = Windows default row
 *   hill_win_status     read-only
 *
 * Safety (all NOT in Windows unless stated): table must belong to the NVM read this
 * boot (hill_nvm_dump, stage 0) or be the Windows-default-NVM table when the NVM nibble is
 * bad (Windows: built-in default NVM); total cap; battery budget and 420 ms/14.8 s cooldown
 * (Windows) AND the stricter E6 bucket; software OFF after every pulse; watchdogs of E6.
 */

#define pr_fmt(fmt) "%s:%d " fmt, __func__, __LINE__

#include <linux/module.h>
#include <linux/delay.h>
#include <linux/ktime.h>
#include <linux/mutex.h>
#include <linux/power_supply.h>
#include <linux/workqueue.h>
#include "msm_camera_dt_util.h"
#include "msm_cci.h"
#include "hill_win.h"
#include "hill_sensor.h"
#include "hill_win_core.h"

extern int talkman_hill_stage;
extern struct msm_flash_ctrl_t *talkman_hill_ctrl;

static int hill_win_sensor;
module_param(hill_win_sensor, int, 0644);

bool hill_sensor_enabled(void)
{
	return READ_ONCE(hill_win_sensor) == 1;
}

/* 41450c, single pulse with zero delay. 0136 is the Q8.8 external
 * clock programmed at stream setup. Never guess an unknown clock. */
static int hw_sensor_prepare(struct msm_camera_i2c_client *c, int ms)
{
	uint16_t stream = 0, cap = 0, clock = 0;
	unsigned int div = 1, freq, us = ms * 1000, width;
	int rc;

	rc = c->i2c_func_tbl->i2c_read(c, 0x0100, &stream, MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0 || stream != 1)
		return -ENODEV;
	rc = c->i2c_func_tbl->i2c_read(c, 0x1a02, &cap, MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0 || !(cap & 1) || cap > 3) {
		pr_err("TALKMAN_HILL_SMIA caps=%x rc=%d\n", cap, rc);
		return -ENODEV;
	}
	rc = c->i2c_func_tbl->i2c_read(c, 0x0136, &clock, MSM_CAMERA_I2C_WORD_DATA);
	if (rc < 0 || (clock != 0x1800 && clock != 0x099a)) {
		pr_err("TALKMAN_HILL_SMIA clock=%x rc=%d\n", clock, rc);
		return -EINVAL;
	}
	freq = clock == 0x1800 ? 2400 : 960;
	while (div * 0x63ff9c / freq < us)
		div *= 2;
	width = freq * us / (div * 100);
	pr_info("TALKMAN_HILL_SMIA caps=%x clock=%x div=%u width=%u us=%u\n",
		cap, clock, div, width, us);
	rc = c->i2c_func_tbl->i2c_write(c, 0x0c12, div, MSM_CAMERA_I2C_BYTE_DATA);
	if (rc >= 0)
		rc = c->i2c_func_tbl->i2c_write(c, 0x0c14, 0, MSM_CAMERA_I2C_WORD_DATA);
	if (rc >= 0)
		rc = c->i2c_func_tbl->i2c_write(c, 0x0c16, 0, MSM_CAMERA_I2C_WORD_DATA);
	if (rc >= 0)
		rc = c->i2c_func_tbl->i2c_write(c, 0x0c18, width, MSM_CAMERA_I2C_WORD_DATA);
	if (rc >= 0)
		rc = c->i2c_func_tbl->i2c_write(c, 0x0c1a, 0, MSM_CAMERA_I2C_BYTE_DATA);
	return rc < 0 ? rc : 0;
}

static int hill_win_mode;
module_param(hill_win_mode, int, 0644);
bool hill_win_main_enabled(void)
{
	return READ_ONCE(hill_win_mode) & 2;
}
MODULE_PARM_DESC(hill_win_mode, "bit0 torch Windows regs, bit1 flash Windows (HIGH), bit2 preflash train (0 = E6)");

static int flash_cap_ma_total = 150;
module_param(flash_cap_ma_total, int, 0644);
MODULE_PARM_DESC(flash_cap_ma_total, "total LED current cap in mA (default 150, max 600 without ack)");

static int hill_win_ms = 8;
module_param(hill_win_ms, int, 0644);
MODULE_PARM_DESC(hill_win_ms, "main flash pulse length ms (4..80)");

static int hill_win_prime = 1;
module_param(hill_win_prime, int, 0644);
MODULE_PARM_DESC(hill_win_prime, "1 = torch-mode level 0 write before 08=E7 (not Windows)");

static int hill_win_batt = 1;
module_param(hill_win_batt, int, 0644);
MODULE_PARM_DESC(hill_win_batt, "1 = Windows battery budget");

static int hill_win_therm = 1;
module_param(hill_win_therm, int, 0644);
MODULE_PARM_DESC(hill_win_therm, "1 = Windows leaky bucket cooldown (420 ms/event, 14.8 s)");

static int hill_win_torch_level = 1;
module_param(hill_win_torch_level, int, 0644);
MODULE_PARM_DESC(hill_win_torch_level, "torch level 1..7 for bit0 (Windows = 6, needs ack above 2)");

static int hill_win_require_nvm = 1;
module_param(hill_win_require_nvm, int, 0644);
MODULE_PARM_DESC(hill_win_require_nvm, "1 = table must match the NVM read this boot");

static int hill_pre_ms = 8;
module_param(hill_pre_ms, int, 0644);
static int hill_pre_period_ms = 66;
module_param(hill_pre_period_ms, int, 0644);
static int hill_pre_frames = 49;	/* Windows 0x64469c: 1.5*30+3 -> 49 frames */
module_param(hill_pre_frames, int, 0644);
MODULE_PARM_DESC(hill_pre_frames, "preflash train length in ticks (Windows timeout 1.5*fps+3)");

static DEFINE_MUTEX(hw_lock);
static struct hw_table hw_tab;	/* guarded by hw_lock */
static struct hw_batt hw_bat;
static struct hw_leaky hw_therm;
static int hw_ack;
static int hw_trg_rg, hw_trg_bg;
static u8 hw_nvm[64];
static int hw_nvm_state;	/* 0 unknown, 1 valid (nibble ok), -1 bad nibble */
static u32 hw_nvm_crc;
/* last event, for the status file */
static int hw_last_row = -1, hw_last_code, hw_last_total_ma, hw_last_rg, hw_last_bg;
static u8 hw_last_c[3];
static int hw_fired, hw_denied;
/* Protected by flash_mutex. Do not retry the normal profile after a Hill
 * fault even if reading 09 cleared the indication on the device. */
static bool hw_flash_fault;
/* NOT 1:1 with Windows. Keep ownership through a failed standby. */
static bool hw_photo_busy;

int talkman_photo_busy(void)
{
	return READ_ONCE(hw_photo_busy);
}

static struct msm_flash_ctrl_t *hw_pre_ctrl;
static bool hw_pre_active;
static int hw_pre_ticks;
static void hw_pre_tick(struct work_struct *w);
static DECLARE_DELAYED_WORK(hw_pre_work, hw_pre_tick);

static s64 hw_now_ms(void)
{
	return ktime_to_ms(ktime_get()) + 1;
}

static int hw_wr(struct msm_flash_ctrl_t *f, u8 reg, u8 val)
{
	int rc = -EIO, t;

	/* An enable NACK is ambiguous. Never retry a photo enable. */
	for (t = 0; t < 3; t++) {
		rc = f->flash_i2c_client.i2c_func_tbl->i2c_write(
			&f->flash_i2c_client, reg, val, MSM_CAMERA_I2C_BYTE_DATA);
		if (rc >= 0)
			return 0;
		if (reg == 8 && val != 3 && talkman_photo_busy())
			break;
		usleep_range(1000, 1500);
	}
	return rc < 0 ? rc : -EIO;
}

static int hw_seq(struct msm_flash_ctrl_t *f, const struct hw_reg *r, int n)
{
	int i, rc;

	for (i = 0; i < n; i++) {
		rc = hw_wr(f, r[i].reg, r[i].val);
		if (rc)
			return rc;
	}
	return 0;
}

/* L2 standby guard of the sensor path. The part has no hardware auto-off, so
 * this does not depend on the code that armed it: hw_armed is set before 08=E7
 * and cleared only by an acknowledged 08=03. */
#define HW_GUARD_MS	500	/* longer than the armed window */
#define HW_GUARD_FAST	30	/* tries 100 ms apart, then 1 s apart ... */
#define HW_GUARD_TRIES	90	/* ... about a minute in all */
static bool hw_armed;		/* written under flash_mutex */
static int hw_guard_tries;
static void hw_guard(struct work_struct *work);
static DECLARE_DELAYED_WORK(hw_guard_work, hw_guard);

/* standby; always tried, 3 times. */
static int hw_off(struct msm_flash_ctrl_t *f)
{
	int rc = hw_wr(f, 0x08, 0x03);

	if (rc)
		pr_err("TALKMAN_HILL_OFF_FAULT win pulse end rc %d\n", rc);
	else {
		hw_armed = false;
		WRITE_ONCE(hw_photo_busy, false);
	}
	return rc;
}

/* flash_mutex held. Works with the camera closed: brings CCI up itself.
 * Returns false while a standby is still owed. */
bool hill_win_standby(void)
{
	struct msm_flash_ctrl_t *f = talkman_hill_ctrl;
	struct msm_camera_i2c_client *c;
	bool held = false;

	if (!hw_armed)
		return true;
	c = &f->flash_i2c_client;
	if (!f->dt_cci_inited) {
		if (c->i2c_func_tbl->i2c_util(c, MSM_CCI_INIT) < 0)
			return false;
		held = true;
	}
	if (!hw_off(f))
		pr_info("TALKMAN_HILL_OFF reason=guard\n");
	if (held)
		c->i2c_func_tbl->i2c_util(c, MSM_CCI_RELEASE);
	return !hw_armed;
}

static void hw_guard(struct work_struct *work)
{
	struct msm_flash_ctrl_t *f = talkman_hill_ctrl;

	mutex_lock(f->flash_mutex);
	if (!hill_win_standby()) {
		if (++hw_guard_tries < HW_GUARD_TRIES)
			mod_delayed_work(system_wq, &hw_guard_work,
				msecs_to_jiffies(hw_guard_tries < HW_GUARD_FAST ?
						 100 : 1000));
		else
			pr_err("TALKMAN_HILL_OFF_FAULT gave up after %d tries, Hill may be armed: write flash-torch brightness 0 or cut power\n",
			       hw_guard_tries);
	}
	mutex_unlock(f->flash_mutex);
}

static void hw_guard_arm(void)
{
	hw_armed = true;
	hw_guard_tries = 0;
	mod_delayed_work(system_wq, &hw_guard_work,
			 msecs_to_jiffies(HW_GUARD_MS));
}

/* Any context: a new round of tries if a standby is still owed. */
void talkman_hill_off_kick(void)
{
	if (READ_ONCE(hw_armed)) {
		hw_guard_tries = 0;
		mod_delayed_work(system_wq, &hw_guard_work, 0);
	}
}

static int hw_batt_sample_ma(void)
{
	struct power_supply *psy = power_supply_get_by_name("battery");
	union power_supply_propval v;

	if (psy && psy->get_property &&
	    !psy->get_property(psy, POWER_SUPPLY_PROP_CURRENT_NOW, &v)) {
		int ma = v.intval / 1000;

		return ma < 0 ? -ma : ma;
	}
	return -1;
}

/* returns NULL when the table may be used with the NVM state, else the reason */
static const char *hw_check_table(bool strict)
{
	if (hw_tab.n < 1)
		return "no-table";
	if (!strict && !READ_ONCE(hill_win_require_nvm))
		return NULL;
	if (hw_nvm_state == 0)
		return "nvm-unknown (hill_nvm_dump at stage 0 first)";
	if (hw_nvm_state > 0)
		return (!hw_tab.nvm_default && hw_tab.nvm_crc == hw_nvm_crc) ?
			NULL : "table-nvm-mismatch";
	/* bad nibble: Windows uses its built-in default NVM */
	return hw_tab.nvm_default ? NULL : "nvm-bad-needs-default-table";
}

/*
 * One flash pulse with the Windows registers.  flash_mutex held.
 * pre: preflash tick (no thermal charge: the train is charged once at its start).
 * Returns 0 when it fired, or a negative errno; a denial (policy) is rc 0, fired=false.
 */
static int hw_flash_pulse(struct msm_flash_ctrl_t *f, bool pre, bool charge_therm,
	bool first, bool *off_failed, struct msm_camera_i2c_client *sensor)
{
	struct hw_reg r[16];
	const char *why;
	u8 c[3];
	int row, n, rc, code = 0, ma, cap, ms, trg_rg, trg_bg, total, ack;
	uint16_t status = 0;
	int off_rc;
	bool prime, triggered = false;
	bool photo = sensor && talkman_photo_pending();

	mutex_lock(&hw_lock);
	why = hw_check_table(sensor != NULL);
	if (why) {
		pr_info("TALKMAN_HILL_WIN_DENY reason=%s\n", why);
		goto deny;
	}
	trg_rg = hw_trg_rg;
	trg_bg = hw_trg_bg;
	/* The sensor path keeps Hill armed for a whole frame window, so the
	 * 2400 mA acknowledgement never applies to it: 600 mA at most. */
	ack = sensor ? 0 : hw_ack;
	row = hw_pick(&hw_tab, trg_rg, trg_bg);
	if (row < 0) {
		why = "empty-table";
		goto deny;
	}
	memcpy(c, hw_tab.e[row].c, 3);

	/* Windows battery budget: one fuel-gauge sample per event */
	if (READ_ONCE(hill_win_batt)) {
		ma = hw_batt_sample_ma();
		if (photo && ma < 0) {
			why = "photo-no-gauge";
			goto deny;
		}
		if (ma >= 0)
			hw_batt_add(&hw_bat, ma);
		/* no gauge: no sample -> history stays empty -> Windows start fallback 250 mA */
		code = hw_batt_apply(&hw_bat, c, 1);
		if (code == HW_BATT_BLOCK) {
			pr_info("TALKMAN_HILL_WIN_DENY reason=battery-block (load sample %d mA >= 5000)\n", ma);
			why = "battery-block";
			goto deny;
		}
	}

	/* our total cap is the last word */
	cap = hw_cap_ma(READ_ONCE(flash_cap_ma_total), ack);
	hw_cap_counts(c, cap / HW_MA_PER_COUNT);
	total = (c[0] + c[1] + c[2]) * HW_MA_PER_COUNT;
	if (!total) {
		why = "zero-after-cap";
		goto deny;
	}

	ms = pre ? READ_ONCE(hill_pre_ms) : READ_ONCE(hill_win_ms);
	if (photo && (cap != 50 || ms != 8 || !talkman_photo_enabled() ||
	    talkman_photo_blocked() || !READ_ONCE(hill_win_batt) ||
	    !READ_ONCE(hill_win_therm) || !READ_ONCE(hill_win_require_nvm))) {
		why = "photo-settings";
		goto deny;
	}
	if (ms < 4)
		ms = 4;
	if (ms > 80)
		ms = 80;

	if (charge_therm) {
		if (READ_ONCE(hill_win_therm) &&
		    !hw_leaky_charge(&hw_therm, hw_now_ms(), 420, 14000)) {
			why = "windows-cooldown";
			goto deny;
		}
		/* A frame-synchronous shot is charged for its whole window. */
		if (!talkman_hill_e6_charge(
				(sensor ? TALKMAN_HILL_HOLD_MS : ms) + 4)) {
			why = "e6-cooldown";
			goto deny;
		}
	}
	hw_last_row = row;
	hw_last_rg = hw_tab.e[row].rg;
	hw_last_bg = hw_tab.e[row].bg;
	hw_last_code = code;
	hw_last_total_ma = total;
	memcpy(hw_last_c, c, 3);
	mutex_unlock(&hw_lock);

	/* qccamflash 40924c (called at 409bae) reads 09 before programming.
	 * Bit 1 selects an alternate current path and 08=07 in Windows.
	 * We have no validated cap for that path. Do not arm it. */
	if (hw_flash_fault) {
		why = "hill-fault-latched";
		goto fault;
	}
	rc = f->flash_i2c_client.i2c_func_tbl->i2c_read(
		&f->flash_i2c_client, 0x09, &status, MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0 || (status & 2)) {
		pr_err("TALKMAN_HILL_WIN status09=%02x rc=%d\n", status, rc);
		hw_flash_fault = rc >= 0;
		why = rc < 0 ? "status-read" : "hill-fault";
		goto fault;
	}

	if (sensor) {
		rc = hw_sensor_prepare(sensor, ms);
		if (rc < 0)
			return rc;
	}
	prime = !sensor && READ_ONCE(hill_win_prime);
	rc = 0;
	if (prime) {
		n = hw_build_prime(r);
		rc = hw_seq(f, r, n);
	}
	if (!rc) {
		if (sensor) {
			if (photo)
				WRITE_ONCE(hw_photo_busy, true);
			hw_guard_arm();
		}
		n = hw_build_flash(r, c, ms, 0, pre && first);
		rc = hw_seq(f, r, n);
	}
	if (!rc && photo && talkman_photo_blocked())
		rc = -ECANCELED;
	if (!rc && sensor) {
		triggered = true; /* even a NACK can leave the line asserted */
		rc = sensor->i2c_func_tbl->i2c_write(sensor, 0x0c1b, 1,
			MSM_CAMERA_I2C_BYTE_DATA);
		if (rc >= 0)
			rc = 0;
	}
	if (!rc) {
		if (sensor) {
			talkman_photo_window(-1);
			talkman_strobe_hold(ms + 2);
			talkman_photo_window(0xff);
			if (photo && talkman_photo_blocked())
				rc = -ECANCELED;
		} else
			msleep(ms + 2);
	}
	/* Even a partially completed sequence may have armed the chip. */
	off_rc = hw_off(f);
	if (off_rc) {
		/* The bench trigger has no CFG_FLASH_HIGH watchdog. */
		usleep_range(1000, 1500);
		if (hw_off(f)) {
			hw_flash_fault = true;
			if (off_failed)
				*off_failed = true;
		}
		rc = off_rc;
	}
	if (triggered) {
		uint16_t strobe = 0;

		/* Diagnostic only (CCS bit 0 = retimed), no proof of light. */
		if (sensor->i2c_func_tbl->i2c_read(sensor, 0x0c1c, &strobe,
				MSM_CAMERA_I2C_BYTE_DATA) < 0)
			strobe = 0xff;
		talkman_photo_window(strobe);
		pr_info("TALKMAN_HILL_SMIA strobe_status=%02x\n", strobe);
		if (sensor->i2c_func_tbl->i2c_write(sensor, 0x0c1b, 0,
				MSM_CAMERA_I2C_BYTE_DATA) < 0) {
			pr_err("TALKMAN_HILL_OFF_FAULT SMIA stop\n");
			hw_flash_fault = true;
			rc = -EIO;
		}
	}
	pr_info("TALKMAN_HILL_WIN %s c02=%d c03=%d c04=%d total=%dmA cap=%dmA ms=%d row=%d target=%d,%d batt_code=%d rc=%d status09=%02x prime=%d\n",
		pre ? "preflash" : "flash", c[0], c[1], c[2], total, cap, ms,
		row, trg_rg, trg_bg, code, rc, status, prime);
	if (!rc)
		hw_fired++;
	return rc;

fault:
	mutex_lock(&hw_lock);
	hw_denied++;
	mutex_unlock(&hw_lock);
	pr_err("TALKMAN_HILL_WIN_DENY reason=%s\n", why);
	return -EIO;

deny:
	hw_denied++;
	mutex_unlock(&hw_lock);
	pr_info("TALKMAN_HILL_WIN_DENY reason=%s\n", why ? why : "?");
	return sensor ? -EPERM : 0;
}

static void hw_pre_tick(struct work_struct *w)
{
	struct msm_flash_ctrl_t *f = hw_pre_ctrl;

	if (!f)
		return;
	mutex_lock(f->flash_mutex);
	if (hill_sensor_enabled())
		hw_pre_active = false;
	if (hw_pre_active && f->flash_state == MSM_CAMERA_FLASH_INIT) {
		if (hw_pre_ticks >= READ_ONCE(hill_pre_frames)) {
			hw_pre_active = false;
			pr_info("TALKMAN_HILL_WIN preflash timeout after %d ticks (Windows 1.5*fps+3 frames)\n",
				hw_pre_ticks);
		} else {
			int before = hw_fired;

			hw_pre_ticks++;
			if (hw_flash_pulse(f, true, false, false, NULL, NULL) < 0 ||
			    hw_fired == before)
				hw_pre_active = false;
			else
				mod_delayed_work(system_wq, &hw_pre_work,
					msecs_to_jiffies(
					  clamp(READ_ONCE(hill_pre_period_ms), 20, 500)));
		}
	}
	mutex_unlock(f->flash_mutex);
}

void hill_win_cancel(void)
{
	hw_pre_active = false;
	cancel_delayed_work(&hw_pre_work);
}

/* Caller holds flash_mutex. The session token must predate the SOF. */
static int hw_sensor_pulse(struct msm_flash_ctrl_t *f, unsigned int id,
		bool pre)
{
	struct msm_camera_i2c_client *c;
	int rc = -ENODEV;

	if (talkman_photo_busy() || (talkman_photo_enabled() &&
	    (!talkman_photo_pending() || talkman_photo_blocked() ||
	     READ_ONCE(flash_cap_ma_total) != 50 || READ_ONCE(hill_win_ms) != 8)))
		return -EPERM;
	if (!hill_sensor_enabled() || READ_ONCE(talkman_hill_stage) != 2 ||
	    !(READ_ONCE(hill_win_mode) & (pre ? 4 : 2)) ||
	    !READ_ONCE(hill_win_require_nvm) || !READ_ONCE(hill_win_batt) ||
	    !READ_ONCE(hill_win_therm) || !talkman_hill_e6_enabled())
		return -EPERM;
	if (!talkman_torch_idle())
		return -EBUSY;
	c = talkman_strobe_get(id);
	if (c) {
		rc = hw_flash_pulse(f, pre, true, true, NULL, c);
		talkman_strobe_put();
	}
	talkman_torch_unlock();
	return rc;
}

/* NOT 1:1 with Windows. Bounded assist only. No preflash train, no
 * inferred torch-to-mA conversion. Charge both budgets before I/O. */
static int hw_photo_low(struct msm_flash_ctrl_t *f)
{
	struct hw_reg r[8];
	uint16_t status = 0;
	int ma, rc = -EPERM, ms = talkman_photo_timeout();
	u8 counts[3] = { 1, 0, 0 };

	if (ms <= 0 || !hill_sensor_enabled() || talkman_photo_blocked() ||
	    !f->dt_id_valid || !talkman_strobe_session() ||
	    talkman_hill_stage != 2 || !hill_win_main_enabled() ||
	    READ_ONCE(hill_win_torch_level) < 1 ||
	    READ_ONCE(flash_cap_ma_total) != 50 || READ_ONCE(hill_win_ms) != 8 ||
	    !READ_ONCE(hill_win_require_nvm) || !READ_ONCE(hill_win_batt) ||
	    !READ_ONCE(hill_win_therm) || !talkman_hill_e6_enabled() ||
	    hw_flash_fault || hw_armed || !talkman_torch_idle())
		return -EPERM;
	mutex_lock(&hw_lock);
	if (!hw_check_table(true)) {
		ma = hw_batt_sample_ma();
		if (ma >= 0)
			hw_batt_add(&hw_bat, ma);
		if (ma > 0 && hw_batt_apply(&hw_bat, counts, 1) == 1 &&
		    counts[0] && hw_leaky_charge(&hw_therm, hw_now_ms(), 420, 14000) &&
		    talkman_hill_e6_charge(ms + 4))
			rc = 0;
	}
	mutex_unlock(&hw_lock);
	if (rc)
		goto out;
	rc = f->flash_i2c_client.i2c_func_tbl->i2c_read(
		&f->flash_i2c_client, 9, &status, MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0 || (status & 2)) {
		hw_flash_fault = rc >= 0;
		rc = -EIO;
		goto out;
	}
	WRITE_ONCE(hw_photo_busy, true);
	hw_guard_arm();
	mod_delayed_work(system_wq, &hw_guard_work, msecs_to_jiffies(ms));
	rc = hw_seq(f, r, hw_build_torch(r, min(1, HW_TORCH_NOACK_LEVEL)));
	if (rc && hw_off(f))
		hw_flash_fault = true;
	pr_info("TALKMAN_HILL_PHOTO assist=1 timeout=%d rc=%d\n", ms, rc);
out:
	talkman_torch_unlock();
	return rc;
}

int hill_win_cfg(struct msm_flash_ctrl_t *f, uint32_t cfg_type, int *rc)
{
	int mode = READ_ONCE(hill_win_mode);

	if (talkman_photo_enabled() && (cfg_type == CFG_FLASH_LOW ||
	    cfg_type == CFG_FLASH_HIGH)) {
		hill_win_cancel();
		*rc = cfg_type == CFG_FLASH_LOW ? hw_photo_low(f) : -EPERM;
		return 1;
	}
	if (hill_sensor_enabled() && cfg_type == CFG_FLASH_LOW && !(mode & 4)) {
		/* Do not light the DT torch while awaiting a sensor main. */
		*rc = -EPERM;
		return 1;
	}
	if (hill_sensor_enabled() && (cfg_type == CFG_FLASH_HIGH ||
	    (cfg_type == CFG_FLASH_LOW && (mode & 4)))) {
		unsigned int id = talkman_strobe_session();

		hill_win_cancel();
		*rc = id ? talkman_strobe_wait() : -ENODEV;
		if (!*rc)
			*rc = hw_sensor_pulse(f, id, cfg_type == CFG_FLASH_LOW);
		return 1;
	}
	if (cfg_type == CFG_FLASH_HIGH && (mode & 2)) {
		hill_win_cancel();
		*rc = hw_flash_pulse(f, false, true, true, NULL, NULL);
		return 1;
	}
	if (cfg_type == CFG_FLASH_LOW && (mode & 4)) {
		int before = hw_fired;

		hill_win_cancel();
		hw_pre_ctrl = f;
		hw_pre_ticks = 1;
		*rc = hw_flash_pulse(f, true, true, true, NULL, NULL);
		if (*rc >= 0 && hw_fired != before) {
			hw_pre_active = true;
			mod_delayed_work(system_wq, &hw_pre_work,
				msecs_to_jiffies(clamp(READ_ONCE(hill_pre_period_ms), 20, 500)));
		}
		return 1;
	}
	if (cfg_type == CFG_FLASH_LOW && (mode & 1)) {
		struct hw_reg r[8];
		int lvl = READ_ONCE(hill_win_torch_level), n;

		mutex_lock(&hw_lock);
		if (lvl > HW_TORCH_NOACK_LEVEL && !hw_ack)
			lvl = HW_TORCH_NOACK_LEVEL;
		mutex_unlock(&hw_lock);
		n = hw_build_torch(r, lvl);
		*rc = hw_seq(f, r, n);
		pr_info("TALKMAN_HILL_WIN torch level=%d rc=%d\n", lvl, *rc);
		return 1;
	}
	return 0;
}

/* ---------------------------------------------------------------- NVM */
void hill_win_nvm_update(const u8 *nvm, unsigned int mask, int nibble)
{
	mutex_lock(&hw_lock);
	if (mask == 0xf && nibble >= 0) {
		memcpy(hw_nvm, nvm, 64);
		hw_nvm_crc = hw_crc32(hw_nvm, 64);
		hw_nvm_state = nibble ? 1 : -1;
	} else {
		hw_nvm_state = 0;
	}
	pr_info("TALKMAN_HILL_WIN nvm state=%d crc=%08x\n", hw_nvm_state, hw_nvm_crc);
	mutex_unlock(&hw_lock);
}

/* ------------------------------------------------------------- params */
static int hw_table_set(const char *val, const struct kernel_param *kp)
{
	static struct hw_table tmp;	/* guarded by hw_lock */
	int rc;

	mutex_lock(&hw_lock);
	rc = hw_table_parse(&tmp, val, strlen(val));
	if (rc) {
		pr_err("TALKMAN_HILL_WIN table rejected rc=%d (table unchanged)\n", rc);
		mutex_unlock(&hw_lock);
		return -EINVAL;
	}
	hw_tab = tmp;
	pr_info("TALKMAN_HILL_WIN table loaded n=%d nvm=%s%08x\n", hw_tab.n,
		hw_tab.nvm_default ? "DEFAULT" : "", hw_tab.nvm_default ? 0 : hw_tab.nvm_crc);
	mutex_unlock(&hw_lock);
	return 0;
}
static const struct kernel_param_ops hw_table_ops = { .set = hw_table_set };
module_param_cb(hill_win_table, &hw_table_ops, NULL, 0200);

static int hw_target_set(const char *val, const struct kernel_param *kp)
{
	int rg, bg;

	if (sscanf(val, "%d %d", &rg, &bg) != 2 || rg < 0 || rg > 1023 || bg < 0 || bg > 1023)
		return -EINVAL;
	hw_trg_rg = rg;
	hw_trg_bg = bg;
	return 0;
}
static int hw_target_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "%d %d\n", hw_trg_rg, hw_trg_bg);
}
static const struct kernel_param_ops hw_target_ops = {
	.set = hw_target_set, .get = hw_target_get };
module_param_cb(hill_win_target, &hw_target_ops, NULL, 0644);

static int hw_ack_set(const char *val, const struct kernel_param *kp)
{
	hw_ack = !strncmp(val, "WINDOWS-2400-ACK", 16);
	pr_info("TALKMAN_HILL_WIN ack=%d\n", hw_ack);
	return 0;
}
static int hw_ack_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "%d\n", hw_ack);
}
static const struct kernel_param_ops hw_ack_ops = {
	.set = hw_ack_set, .get = hw_ack_get };
module_param_cb(hill_win_ack, &hw_ack_ops, NULL, 0644);

/* (RG,BG) of the last mixture, R/G*256 and B/G*256 of the table row (for AWB) */
static int hw_mix_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "%d %d\n", hw_last_rg, hw_last_bg);
}
static const struct kernel_param_ops hw_mix_ops = { .get = hw_mix_get };
module_param_cb(hill_win_mix, &hw_mix_ops, NULL, 0444);

static int hw_status_get(char *buf, const struct kernel_param *kp)
{
	int n;

	mutex_lock(&hw_lock);
	n = scnprintf(buf, PAGE_SIZE,
		"mode=%d stage=%d table_n=%d table_nvm=%s%08x nvm_state=%d nvm_crc=%08x ack=%d cap_ma=%d "
		"target=%d,%d batt_samples=%d therm_load_ms=%lld therm_latched=%d fired=%d denied=%d "
		"last_row=%d last_c=%d/%d/%d last_total_ma=%d last_batt_code=%d\n",
		READ_ONCE(hill_win_mode), talkman_hill_stage, hw_tab.n,
		hw_tab.nvm_default ? "DEFAULT" : "", hw_tab.nvm_default ? 0 : hw_tab.nvm_crc,
		hw_nvm_state, hw_nvm_crc, hw_ack,
		hw_cap_ma(READ_ONCE(flash_cap_ma_total),
			  hill_sensor_enabled() ? 0 : hw_ack), hw_trg_rg, hw_trg_bg,
		hw_bat.n, (long long)hw_therm.load, hw_therm.latched, hw_fired, hw_denied,
		hw_last_row, hw_last_c[0], hw_last_c[1], hw_last_c[2], hw_last_total_ma,
		hw_last_code);
	mutex_unlock(&hw_lock);
	return n;
}
static const struct kernel_param_ops hw_status_ops = { .get = hw_status_get };
module_param_cb(hill_win_status, &hw_status_ops, NULL, 0444);

/* ------------------------------------------------ bench helpers (E7 procedure)
 * hill_win_fire  write 1: ONE flash pulse through the same code as CFG_FLASH_HIGH (stage >= 2 and
 *                hill_win_mode bit1 required; table/NVM/cap/battery/cooldown all apply), no camera needed.
 * hill_win_regs  read-only: regs 02..08 and 0c (read only; CCI is brought up and released if needed). */
static int hw_bench_up(struct msm_flash_ctrl_t *f, int *held)
{
	uint16_t id = 0;
	int rc;

	*held = 0;
	if (!f->dt_cci_inited) {
		rc = f->flash_i2c_client.i2c_func_tbl->i2c_util(&f->flash_i2c_client, MSM_CCI_INIT);
		if (rc < 0)
			return rc;
		*held = 1;
	}
	rc = f->flash_i2c_client.i2c_func_tbl->i2c_read(&f->flash_i2c_client,
		f->dt_id_reg, &id, MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0 || (id & 0xff) != f->dt_id_val || f->dt_id_val != 0x16) {
		if (*held)
			f->flash_i2c_client.i2c_func_tbl->i2c_util(&f->flash_i2c_client, MSM_CCI_RELEASE);
		*held = 0;
		return rc < 0 ? rc : -ENODEV;
	}
	return 0;
}

/* HAL torch-only boards have no open flash subdevice. Verify the
 * DT ID and own exactly one CCI reference, as on the bench. */
int hill_win_sensor_fire(struct msm_flash_ctrl_t *f, unsigned int id)
{
	int rc, held;

	if (!id || !f || !f->dt_id_valid)
		return -ENODEV;
	rc = hw_bench_up(f, &held);
	if (!rc) {
		hill_win_cancel();
		rc = hw_sensor_pulse(f, id, false);
		/* a failed standby is the guard's job, with its own CCI use */
		if (held)
			f->flash_i2c_client.i2c_func_tbl->i2c_util(
				&f->flash_i2c_client, MSM_CCI_RELEASE);
	}
	return rc;
}

static int hw_fire_sensor_set(const char *val, const struct kernel_param *kp)
{
	struct msm_flash_ctrl_t *f = talkman_hill_ctrl;
	unsigned int id = talkman_strobe_session();
	int v, rc;

	if (kstrtoint(val, 0, &v) || v != 1)
		return -EINVAL;
	if (talkman_photo_enabled() || !hill_sensor_enabled() || !f || !id)
		return -ENODEV;
	mutex_lock(f->flash_mutex);
	rc = talkman_strobe_wait();
	if (!rc)
		rc = hill_win_sensor_fire(f, id);
	mutex_unlock(f->flash_mutex);
	pr_info("TALKMAN_HILL_SMIA bench session=%u rc=%d\n", id, rc);
	return rc;
}
static const struct kernel_param_ops hw_sensor_ops = { .set = hw_fire_sensor_set };
module_param_cb(hill_win_fire_sensor, &hw_sensor_ops, NULL, 0200);

static int hw_fire_set(const char *val, const struct kernel_param *kp)
{
	struct msm_flash_ctrl_t *f = talkman_hill_ctrl;
	int v, rc, held;
	bool off_failed = false;

	if (kstrtoint(val, 0, &v) || v != 1)
		return -EINVAL;
	if (!f || !f->dt_id_valid)
		return -ENODEV;
	if (talkman_photo_enabled() || hill_sensor_enabled() ||
	    talkman_hill_stage < 2 || !(READ_ONCE(hill_win_mode) & 2)) {
		pr_info("TALKMAN_HILL_WIN_DENY reason=fire needs stage>=2 and hill_win_mode&2 (stage=%d mode=%d)\n",
			talkman_hill_stage, hill_win_mode);
		return -EPERM;
	}
	mutex_lock(f->flash_mutex);
	rc = hw_bench_up(f, &held);
	if (!rc) {
		hill_win_cancel();
		rc = hw_flash_pulse(f, false, true, true, &off_failed, NULL);
		/* Retain CCI only if standby could not be restored. */
		if (held && !off_failed)
			f->flash_i2c_client.i2c_func_tbl->i2c_util(&f->flash_i2c_client, MSM_CCI_RELEASE);
	}
	mutex_unlock(f->flash_mutex);
	return rc;
}
static const struct kernel_param_ops hw_fire_ops = { .set = hw_fire_set };
module_param_cb(hill_win_fire, &hw_fire_ops, NULL, 0200);

static int hw_regs_get(char *buf, const struct kernel_param *kp)
{
	struct msm_flash_ctrl_t *f = talkman_hill_ctrl;
	static const u8 rl[] = { 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0c };
	uint16_t d;
	int rc, held = 0, i, n = 0;

	if (!f || !f->dt_id_valid)
		return scnprintf(buf, PAGE_SIZE, "no-flash-node\n");
	mutex_lock(f->flash_mutex);
	rc = hw_bench_up(f, &held);
	if (rc) {
		n = scnprintf(buf, PAGE_SIZE, "unavailable rc=%d\n", rc);
	} else {
		for (i = 0; i < (int)sizeof(rl); i++) {
			d = 0xffff;
			f->flash_i2c_client.i2c_func_tbl->i2c_read(&f->flash_i2c_client, rl[i], &d,
				MSM_CAMERA_I2C_BYTE_DATA);
			n += scnprintf(buf + n, PAGE_SIZE - n, "%02x=%02x ", rl[i], d & 0xff);
		}
		n += scnprintf(buf + n, PAGE_SIZE - n, "\n");
		if (held)
			f->flash_i2c_client.i2c_func_tbl->i2c_util(&f->flash_i2c_client, MSM_CCI_RELEASE);
	}
	mutex_unlock(f->flash_mutex);
	return n;
}
static const struct kernel_param_ops hw_regs_ops = { .get = hw_regs_get };
module_param_cb(hill_win_regs, &hw_regs_ops, NULL, 0444);
