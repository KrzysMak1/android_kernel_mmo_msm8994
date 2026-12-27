/*
 * Talkman variant provenance (compiled only with TALKMAN_HILL_FLASH=1):
 * this file is giannoccarol's hill.c (github.com/giannoccarol/
 * android_kernel_mmo_msm8994, branch lineage-23-cityman, commit
 * 3efa8fbada481eaad36808374a65dae25260c3b5, GPL-2.0 only), which is
 * hraj9258's hill.c (github.com/hraj9258/android_kernel_mmo_msm8994, branch
 * talkman-cam-clean, commit bb9466cbe5d10c71171ac884356499c0c7cebf81,
 * GPL-2.0 only) plus the part-ID check (b33387258375a7df02b726e9c10ff4d3f95c2463)
 * and the credits header.  Copied unchanged except for the blocks marked
 * "TALKMAN E6" (stage gate, level cap, torch auto-off) and one #include.
 * Original header follows.
 */
/*
 * "Hill" -- the Lumia 950's triple-LED camera flash.
 *
 * Copyright (c) 2013-2014, The Linux Foundation. All rights reserved.
 * Register map recovered from this phone's own Windows Phone driver.
 *
 * Credits: hraj9258 (Himanshu Raj,
 * github.com/hraj9258/android_kernel_mmo_msm8994, talkman-cam-clean, bb9466c):
 * the Hill register map and the LED class torch.
 * Full list in Documentation/arm64/cityman-credits.txt.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 and
 * only version 2 as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 *
 * Where this comes from
 * ---------------------
 * The phone's WP flash KMD (qccamflash8992.sys) is Nokia's
 * WhiteLEDFlashDriver, which supports six different flash parts named after
 * F1 drivers -- Hill, Prost, Hakkinen, Mansell, Rosberg -- plus a fallback
 * onto the PMIC's own flash block.  It picks one by reading register 0 at
 * 8-bit I2C address 0x60, then 0x50, and switching on the byte
 * ("Camflashdrv: IC support found for flash device context %d, id 0x%x"):
 * 0x16 is Hill, and 0x16 is what this phone returns.
 *
 * Hill is a three-channel inductive driver -- its own fault strings name
 * SW1/SW2/SW3 and "all three inductors reported faulty - check output
 * capacitor" -- which is what the 950's triple-LED "natural flash" needs, and
 * more channels than the PMIC's two.  That is why the PMI8994 qpnp-flash-led
 * nodes this kernel inherits from the Qualcomm reference DT accept a
 * brightness write and light nothing: their current outputs are not connected
 * to these LEDs.
 *
 * It hangs off **CCI master 0**, not a BLSP I2C bus and not the rear sensor's
 * master 1.  Every /dev/i2c-N was swept for 0x30/0x28 and neither is there;
 * master 1 NACKs both; master 0 answers 0x16 at 0x30.  WP reaches it the same
 * way, through the camera platform driver's I2C function table
 * (qccamplatform8992.sys is the CCI driver), which is also why ACPI declares
 * the flash device (QCOM244B) with no I2C resource of its own.
 *
 *
 * Register map
 * ------------
 *   0x00  chip id, 0x16
 *   0x01  revision, 0x02 here
 *   0x02  LED1 current      \
 *   0x03  LED2 current       > torch (08=06): [7:5] = level, 0..7; low five
 *   0x04  LED3 current      /  bits do not set torch brightness. In the Windows
 *         flash profile (05=d9,08=e7) the driver sends mA/50 in [4:0].
 *   0x05  mode.  Powers up 0xcc; WP writes 0 to power the part on, 4 to power
 *         it off, and 0x19 / 0xd9 / 0x99 for its three flash modes (bits
 *         [7:6] select, the rest is constant).  0x19 is the one used here.
 *   0x06  VPH_PWR droop compensation.  WP computes it by banding the summed
 *         current against 1750 / 1900 / 2050 mA and leaves it 0 below that,
 *         which is where an assist light sits.
 *   0x07  safety-timer code, five bits: WP computes (ms - 4) / 4 + 1 and
 *         clamps to 0x1f, so ~128 ms is the longest it can express
 *   0x08  enable, three bits: 3 standby, 6 torch, 7 flash
 *   0x20  0x6a, 0x22  0x1c -- untouched, unknown
 *
 * The three channels are independent, and not identical: driven alone at the
 * same level, LED1/LED2/LED3 gave preview exposures of 228 / 175 / 378 lines,
 * so LED3 is the warm phosphor of the "natural flash" pair.  Mixing them to a
 * measured illuminant is what WP's "B algorithm" and its RGBC sensor are for;
 * this driver just drives all three together.
 *
 * Levels are measured, not assumed.  With AEC live and pinned at its maximum
 * 3292 lines in a dark room, raising the level dropped the exposure it settled
 * on -- which is the only remote way to see the light:
 *
 *   level    0    1    2    4    5    6    7
 *   lines  3292  197  127   77   54   34   20
 *
 * In torch mode nothing below level 1 (raw 0x20) emits.
 *
 * Enable 7 (flash) reverts itself to 3 after a couple of seconds, which is the
 * safety timer expiring against register 0x07 -- so the high setting carries a
 * duration.  Enable 6 (torch) is continuous and is what the LED class device
 * below uses.
 */
#include <linux/module.h>
#include <linux/export.h>
#include <linux/leds.h>
#include <linux/mutex.h>
#include "msm_led_flash.h"
#include "hill_sensor.h"
#include "msm_cci.h"
#include <linux/workqueue.h>

#define FLASH_NAME "qcom,led-flash-hill"

#undef CDBG
#ifdef CONFIG_MSMB_CAMERA_DEBUG
#define CDBG(fmt, args...) pr_err(fmt, ##args)
#else
#define CDBG(fmt, args...) do { } while (0)
#endif

#define HILL_REG_CURRENT1	0x02
#define HILL_REG_CURRENT2	0x03
#define HILL_REG_CURRENT3	0x04
#define HILL_REG_MODE		0x05
#define HILL_REG_DROOP		0x06
#define HILL_REG_DURATION	0x07
#define HILL_REG_ENABLE		0x08

#define HILL_MODE_NORMAL	0x19
#define HILL_MODE_POWER_ON	0x00
#define HILL_MODE_POWER_OFF	0x04

#define HILL_EN_STANDBY		0x03
#define HILL_EN_TORCH		0x06
#define HILL_EN_FLASH		0x07

#define HILL_LEVEL_MAX		7
#define HILL_CUR(level)		((uint8_t)((level) << 5))

static struct msm_led_flash_ctrl_t fctrl;
static struct i2c_driver hill_i2c_driver;

/*
 * Per-LED level for the two operating points, 0..7.  Runtime-settable because
 * neither has a calibrated source: WP takes its currents from the B algorithm
 * against the module's own NVM, which this port does not read.  4 is a bright
 * flashlight; 7 is the part's maximum and what a still capture should want.
 */
static int hill_torch_level = 4;
module_param_named(torch_level, hill_torch_level, int, 0644);
MODULE_PARM_DESC(torch_level, "per-LED current level for torch/assist light, 0..7 (0 = off)");

static int hill_flash_level = HILL_LEVEL_MAX;
module_param_named(flash_level, hill_flash_level, int, 0644);
MODULE_PARM_DESC(flash_level, "per-LED current level for a flash pulse, 0..7");

/*
 * Register 0x07 is a safety timer whose code Windows computes as
 * `(ms - 4) / 4 + 1`, clamped to 0x1f (qccamflash8992.sys 0x00408450) -- a
 * five-bit field.  0xff, which this used to default to, is not a legal code
 * and also set three unknown bits above it.  0x19 is 100 ms.
 */
static int hill_flash_duration = 0x19;
module_param_named(flash_duration, hill_flash_duration, int, 0644);
MODULE_PARM_DESC(flash_duration, "register 0x07, the flash safety-timer code (5 bits, (ms-4)/4+1); enable 7 reverts to standby when it expires");

/*
 * WP powers the part on by writing mode 0, before it reads the LED module's
 * calibration over the part's one-wire interface.  Nothing here needs that
 * calibration, so this is the whole of it.
 */
static struct msm_camera_i2c_reg_array hill_init_array[] = {
	{HILL_REG_MODE, HILL_MODE_POWER_ON},
};

static struct msm_camera_i2c_reg_array hill_off_array[] = {
	{HILL_REG_ENABLE, HILL_EN_STANDBY},
};

/* WP's power-off order: standby first, then drop the mode. */
static struct msm_camera_i2c_reg_array hill_release_array[] = {
	{HILL_REG_ENABLE, HILL_EN_STANDBY},
	{HILL_REG_MODE,   HILL_MODE_POWER_OFF},
};

/*
 * Torch and flash differ only in the enable byte and the duration, so both
 * arrays are the same shape and are patched from the level params before each
 * use.  The order is WP's: currents, mode, droop, duration, then enable --
 * enable last, so the part never runs a frame with a stale current.
 */
static struct msm_camera_i2c_reg_array hill_low_array[] = {
	{HILL_REG_CURRENT1, 0},
	{HILL_REG_CURRENT2, 0},
	{HILL_REG_CURRENT3, 0},
	{HILL_REG_MODE,     HILL_MODE_NORMAL},
	{HILL_REG_DROOP,    0},
	{HILL_REG_DURATION, 0},
	{HILL_REG_ENABLE,   HILL_EN_TORCH},
};

static struct msm_camera_i2c_reg_array hill_high_array[] = {
	{HILL_REG_CURRENT1, 0},
	{HILL_REG_CURRENT2, 0},
	{HILL_REG_CURRENT3, 0},
	{HILL_REG_MODE,     HILL_MODE_NORMAL},
	{HILL_REG_DROOP,    0},
	{HILL_REG_DURATION, 0},
	{HILL_REG_ENABLE,   HILL_EN_FLASH},
};

/*
 * ---- TALKMAN E6 additions (own code, NOT from hraj9258/giannoccarol) ------
 * Safety layer for the Talkman bench variant:
 *  - the shared bench stage of msm_flash_hill.c (talkman_hill_stage) gates the
 *    torch too: stage 0 never writes to the part;
 *  - max_level caps the level the LED class torch may ask for (default 1, the
 *    lowest level that emits, per hraj9258's measurement), whatever the
 *    brightness written to sysfs is;
 *  - torch_timeout_ms switches the torch off in software (Hill has no
 *    hardware auto-off); it also covers the v4l2 subdev (group 11) path;
 *  - the subdev path (flash_led_init/low/high) is gated like the LED class:
 *    INIT/LOW need stage 1, HIGH needs stage 2, levels are capped.
 *    msm_flash_hill.c and this file drive the same part with no shared
 *    lock: use ONE path at a time on the bench.
 * NOT 1:1 with Windows: this is a heuristic of this port.
 */
extern int talkman_hill_stage;

static int hill_max_level = 1;
module_param_named(max_level, hill_max_level, int, 0644);
MODULE_PARM_DESC(max_level, "cap on the level the LED class torch may use, 1..7");

static int hill_torch_timeout_ms = 60000;
module_param_named(torch_timeout_ms, hill_torch_timeout_ms, int, 0644);
MODULE_PARM_DESC(torch_timeout_ms, "software auto-off of the LED class torch, ms (0 = none)");

/* a write may have reached the part (set before the attempt, cleared by a good OFF) */
static bool hill_torch_dirty;
static int hill_off_retries;
static void hill_torch_off_fn(struct work_struct *work);
static DECLARE_DELAYED_WORK(hill_torch_off_work, hill_torch_off_fn);
/* ---- end TALKMAN E6 ------------------------------------------------------ */

static void hill_fill(struct msm_camera_i2c_reg_array *a, int level,
		      int duration)
{
	if (level < 0)
		level = 0;
	if (level > HILL_LEVEL_MAX)
		level = HILL_LEVEL_MAX;
	a[0].reg_data = HILL_CUR(level);
	a[1].reg_data = HILL_CUR(level);
	a[2].reg_data = HILL_CUR(level);
	a[5].reg_data = (uint8_t)duration;
}

static int hill_cap(int level)
{
	if (hill_max_level < 1)
		hill_max_level = 1;
	return level > hill_max_level ? hill_max_level : level;
}

static void hill_arm_off(void)
{
	int t = READ_ONCE(hill_torch_timeout_ms);

	mod_delayed_work(system_wq, &hill_torch_off_work,
			 t > 0 ? msecs_to_jiffies(t) : HZ * 60);
}

/* TALKMAN E6: subdev (group 11) path gated like the LED class */
static int32_t hill_led_init(struct msm_led_flash_ctrl_t *f)
{
	if (talkman_hill_stage < 1) {
		pr_err("TALKMAN_HILL_DENY subdev init stage=%d\n", talkman_hill_stage);
		return -EPERM;
	}
	return msm_flash_led_init(f);
}

static int32_t hill_led_low(struct msm_led_flash_ctrl_t *f)
{
	int32_t rc;

	/* NOT 1:1 with Windows. No parallel legacy subdevice enables. */
	if (talkman_photo_enabled())
		return -EPERM;
	if (talkman_hill_stage < 1) {
		pr_err("TALKMAN_HILL_DENY subdev low stage=%d\n", talkman_hill_stage);
		return -EPERM;
	}
	hill_fill(hill_low_array, hill_cap(hill_torch_level), 0);
	hill_torch_dirty = true;
	rc = msm_flash_led_low(f);
	hill_arm_off();		/* armed even on failure: the part may be lit */
	return rc;
}

static int32_t hill_led_high(struct msm_led_flash_ctrl_t *f)
{
	int32_t rc;

	if (talkman_photo_enabled())
		return -EPERM;
	if (talkman_hill_stage < 2) {
		pr_err("TALKMAN_HILL_DENY subdev high stage=%d\n", talkman_hill_stage);
		return -EPERM;
	}
	hill_fill(hill_high_array, hill_cap(hill_flash_level), hill_flash_duration);
	hill_torch_dirty = true;
	rc = msm_flash_led_high(f);
	hill_arm_off();
	return rc;
}

/*
 * A plain flashlight, as /sys/class/leds/flash-torch.
 *
 * The camera daemon reaches the same hardware through the v4l2 subdev below,
 * but only while a camera session is open, and this kernel's I2C flash
 * framework -- unlike its PMIC one -- never creates an LED class device
 * (msm_led_torch_create_classdev is only wired into msm_led_trigger.c).  So
 * there is nothing for a torch app, or for a bench measurement, to write.
 *
 * Brightness maps onto the part's eight levels rather than being thrown away:
 * 1..255 spans levels 1..7, so the sysfs default of 255 is the maximum and
 * anything non-zero lights.  CCI has to be initialised before the first write
 * and released after the last, and the daemon may already have done it -- so
 * this only initialises when it finds the part idle, and only releases what it
 * initialised itself.  Driven from sysfs, i.e. process context, so the I2C
 * write here may sleep; do not wire this classdev to an LED trigger.
 */
static DEFINE_MUTEX(hill_torch_lock);
static bool hill_torch_did_init;


/*
 * Read the ID register from qcom,slave-id before lighting anything, so a
 * board whose flash is not Hill (Windows' driver also knows four other parts)
 * is reported rather than written to.  Checked once per boot when it passes.
 */
static bool hill_id_ok;

static int hill_check_id(void)
{
	struct msm_camera_slave_info *si;
	uint16_t id = 0;
	int rc;

	if (hill_id_ok)
		return 0;
	if (!fctrl.flashdata || !fctrl.flashdata->slave_info)
		return 0;	/* no qcom,slave-id, nothing to check */
	si = fctrl.flashdata->slave_info;

	rc = fctrl.flash_i2c_client->i2c_func_tbl->i2c_read(
		fctrl.flash_i2c_client, si->sensor_id_reg_addr, &id,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0) {
		pr_err("hill: no answer at 8-bit 0x%02x on cci master %d (rc %d)\n",
		       si->sensor_slave_addr, fctrl.cci_i2c_master, rc);
		return -ENODEV;
	}
	if (id != si->sensor_id) {
		pr_err("hill: 8-bit 0x%02x reg 0x%02x reads 0x%02x, expected 0x%02x\n",
		       si->sensor_slave_addr, si->sensor_id_reg_addr, id,
		       si->sensor_id);
		return -ENODEV;
	}
	pr_info("hill: id 0x%02x at 8-bit 0x%02x on cci master %d\n", id,
		si->sensor_slave_addr, fctrl.cci_i2c_master);
	hill_id_ok = true;
	return 0;
}

static int hill_level_from_brightness(enum led_brightness b)
{
	int level;

	if (b == LED_OFF)
		return 0;
	level = 1 + ((int)b - 1) * (HILL_LEVEL_MAX - 1) / (LED_FULL - 1);
	if (level > HILL_LEVEL_MAX)
		level = HILL_LEVEL_MAX;
	return level;
}

static void hill_torch_off_locked(void)
{
	int rc;

	cancel_delayed_work(&hill_torch_off_work);
	if (hill_torch_dirty) {
		rc = msm_flash_led_off(&fctrl);
		if (rc < 0) {
			pr_err("TALKMAN_HILL_OFF_FAULT torch rc %d, retry %d\n",
			       rc, hill_off_retries);
			if (hill_off_retries++ < 30)
				mod_delayed_work(system_wq, &hill_torch_off_work, HZ);
			return;	/* keep dirty + CCI until it worked */
		}
		hill_torch_dirty = false;
	}
	if (hill_torch_did_init) {
		fctrl.func_tbl->flash_led_release(&fctrl);
		hill_torch_did_init = false;
	}
}

static void hill_torch_brightness_set(struct led_classdev *cdev,
				      enum led_brightness value)
{
	int rc = 0;

	if (value == LED_OFF)
		talkman_hill_off_kick();	/* L2: standby still owed? */
	if (!fctrl.func_tbl || !fctrl.flash_i2c_client) {
		pr_err("hill: no flash controller\n");
		return;
	}

	mutex_lock(&hill_torch_lock);
	/* NOT 1:1 with Windows. Never overwrite an assist or unpaid OFF. */
	if (value != LED_OFF && talkman_photo_busy())
		goto out;
	if (value != LED_OFF && talkman_hill_stage < 1) {
		pr_err("TALKMAN_HILL_DENY torch stage=%d (stage 0 writes nothing)\n",
		       talkman_hill_stage);
		goto out;
	}
	if (value != LED_OFF) {
		/*
		 * Identify before flash_led_init(), which already writes the
		 * init sequence and raises the enable GPIO.  CCI is refcounted,
		 * so this short hold nests inside any other user.
		 */
		if (!hill_id_ok) {
			struct msm_camera_i2c_client *c = fctrl.flash_i2c_client;

			rc = c->i2c_func_tbl->i2c_util(c, MSM_CCI_INIT);
			if (rc < 0) {
				pr_err("hill: cci init failed %d\n", rc);
				goto out;
			}
			rc = hill_check_id();
			c->i2c_func_tbl->i2c_util(c, MSM_CCI_RELEASE);
			if (rc < 0)
				goto out;
		}
		if (fctrl.led_state != MSM_CAMERA_LED_INIT) {
			hill_torch_dirty = true;	/* init writes the part */
			rc = fctrl.func_tbl->flash_led_init(&fctrl);
			if (rc < 0) {
				pr_err("hill: torch init failed %d\n", rc);
				hill_arm_off();
				goto out;
			}
			hill_torch_did_init = true;
		}
		{
			int level = hill_level_from_brightness(value);

			/* TALKMAN E6: level cap */
			if (hill_max_level < 1)
				hill_max_level = 1;
			if (level > hill_max_level)
				level = hill_max_level;
			hill_fill(hill_low_array, level, 0);
			pr_info("TALKMAN_HILL_TORCH level=%d (brightness %d, cap %d)\n",
				level, value, hill_max_level);
		}
		hill_torch_dirty = true;
		hill_off_retries = 0;
		rc = msm_flash_led_low(&fctrl);
		if (rc < 0)
			pr_err("hill: torch on failed %d\n", rc);
		hill_arm_off();		/* armed even on failure: the part may be lit */
	} else {
		hill_torch_off_locked();
	}
out:
	mutex_unlock(&hill_torch_lock);
}

static struct led_classdev hill_torch_classdev;

static void hill_torch_off_fn(struct work_struct *work)
{
	pr_err("TALKMAN_HILL_OFF reason=torch-timeout %d ms\n",
	       hill_torch_timeout_ms);
	hill_torch_classdev.brightness = LED_OFF;
	hill_torch_brightness_set(&hill_torch_classdev, LED_OFF);
}

static struct led_classdev hill_torch_classdev = {
	.name		= "flash-torch",
	.brightness_set	= hill_torch_brightness_set,
	.brightness	= LED_OFF,
	.max_brightness	= LED_FULL,
};

static void __exit msm_flash_hill_i2c_remove(void)
{
	i2c_del_driver(&hill_i2c_driver);
	return;
}

static const struct of_device_id hill_trigger_dt_match[] = {
	{.compatible = FLASH_NAME, .data = &fctrl},
	{}
};

MODULE_DEVICE_TABLE(of, hill_trigger_dt_match);

static const struct i2c_device_id hill_i2c_id[] = {
	{FLASH_NAME, (kernel_ulong_t)&fctrl},
	{ }
};

static int msm_flash_hill_i2c_probe(struct i2c_client *client,
		const struct i2c_device_id *id)
{
	if (!id) {
		pr_err("msm_flash_hill_i2c_probe: id is NULL");
		id = hill_i2c_id;
	}

	return msm_flash_i2c_probe(client, id);
}

static struct i2c_driver hill_i2c_driver = {
	.id_table = hill_i2c_id,
	.probe  = msm_flash_hill_i2c_probe,
	.remove = __exit_p(msm_flash_hill_i2c_remove),
	.driver = {
		.name = FLASH_NAME,
		.owner = THIS_MODULE,
		.of_match_table = hill_trigger_dt_match,
	},
};

/* Keep torch I/O out of a strobe transaction. */
int talkman_torch_idle(void)
{
	mutex_lock(&hill_torch_lock);
	if (!hill_torch_dirty)
		return 1;
	/* NOT 1:1 with Windows. Extinguish the tile, but still refuse
	 * this attempt. A dirty torch never passes the idle gate. */
	if (talkman_photo_enabled()) {
		hill_torch_classdev.brightness = LED_OFF;
		hill_torch_off_locked();
	}
	mutex_unlock(&hill_torch_lock);
	return 0;
}

void talkman_torch_unlock(void)
{
	mutex_unlock(&hill_torch_lock);
}

static ssize_t hill_sensor_arm_store(struct device *dev,
		struct device_attribute *attr, const char *buf, size_t count)
{
	int on, rc;

	if (kstrtoint(buf, 0, &on) || on < 0 ||
	    (on > 1 && !talkman_photo_enabled()))
		return -EINVAL;
	rc = talkman_hill_arm(on);
	if (rc)
		return rc;
	return count;
}
static DEVICE_ATTR(hill_sensor_arm, 0200, NULL, hill_sensor_arm_store);

static int msm_flash_hill_platform_probe(struct platform_device *pdev)
{
	const struct of_device_id *match;
	int rc;

	match = of_match_device(hill_trigger_dt_match, &pdev->dev);
	if (!match)
		return -EFAULT;
	rc = msm_flash_probe(pdev, match->data);
	if (rc < 0)
		return rc;

	rc = led_classdev_register(&pdev->dev, &hill_torch_classdev);
	if (rc < 0)
		pr_err("hill: led_classdev_register failed %d\n", rc);
	else
		pr_err("hill: flash at 8-bit 0x%02x on cci master %d, /sys/class/leds/%s\n",
		       fctrl.flashdata && fctrl.flashdata->slave_info ?
			       fctrl.flashdata->slave_info->sensor_slave_addr : 0,
		       fctrl.cci_i2c_master, hill_torch_classdev.name);
	if (!rc && device_create_file(hill_torch_classdev.dev,
			&dev_attr_hill_sensor_arm))
		pr_err("hill: sensor arm unavailable\n");
	return 0;
}

static struct platform_driver hill_platform_driver = {
	.probe = msm_flash_hill_platform_probe,
	.driver = {
		.name = FLASH_NAME,
		.owner = THIS_MODULE,
		.of_match_table = hill_trigger_dt_match,
	},
};

static int __init msm_flash_hill_init_module(void)
{
	int32_t rc = 0;

	rc = platform_driver_register(&hill_platform_driver);
	if (!rc)
		return rc;
	pr_debug("%s:%d rc %d\n", __func__, __LINE__, rc);
	return i2c_add_driver(&hill_i2c_driver);
}

static void __exit msm_flash_hill_exit_module(void)
{
	if (fctrl.pdev)
		platform_driver_unregister(&hill_platform_driver);
	else
		i2c_del_driver(&hill_i2c_driver);
}

static struct msm_camera_i2c_client hill_i2c_client = {
	.addr_type = MSM_CAMERA_I2C_BYTE_ADDR,
};

static struct msm_camera_i2c_reg_setting hill_init_setting = {
	.reg_setting = hill_init_array,
	.size = ARRAY_SIZE(hill_init_array),
	.addr_type = MSM_CAMERA_I2C_BYTE_ADDR,
	.data_type = MSM_CAMERA_I2C_BYTE_DATA,
	.delay = 0,
};

static struct msm_camera_i2c_reg_setting hill_off_setting = {
	.reg_setting = hill_off_array,
	.size = ARRAY_SIZE(hill_off_array),
	.addr_type = MSM_CAMERA_I2C_BYTE_ADDR,
	.data_type = MSM_CAMERA_I2C_BYTE_DATA,
	.delay = 0,
};

static struct msm_camera_i2c_reg_setting hill_release_setting = {
	.reg_setting = hill_release_array,
	.size = ARRAY_SIZE(hill_release_array),
	.addr_type = MSM_CAMERA_I2C_BYTE_ADDR,
	.data_type = MSM_CAMERA_I2C_BYTE_DATA,
	.delay = 0,
};

static struct msm_camera_i2c_reg_setting hill_low_setting = {
	.reg_setting = hill_low_array,
	.size = ARRAY_SIZE(hill_low_array),
	.addr_type = MSM_CAMERA_I2C_BYTE_ADDR,
	.data_type = MSM_CAMERA_I2C_BYTE_DATA,
	.delay = 0,
};

static struct msm_camera_i2c_reg_setting hill_high_setting = {
	.reg_setting = hill_high_array,
	.size = ARRAY_SIZE(hill_high_array),
	.addr_type = MSM_CAMERA_I2C_BYTE_ADDR,
	.data_type = MSM_CAMERA_I2C_BYTE_DATA,
	.delay = 0,
};

static struct msm_led_flash_reg_t hill_regs = {
	.init_setting = &hill_init_setting,
	.off_setting = &hill_off_setting,
	.low_setting = &hill_low_setting,
	.high_setting = &hill_high_setting,
	.release_setting = &hill_release_setting,
};

static struct msm_flash_fn_t hill_func_tbl = {
	.flash_get_subdev_id = msm_led_i2c_trigger_get_subdev_id,
	.flash_led_config = msm_led_i2c_trigger_config,
	.flash_led_init = hill_led_init,
	.flash_led_release = msm_flash_led_release,
	.flash_led_off = msm_flash_led_off,
	.flash_led_low = hill_led_low,
	.flash_led_high = hill_led_high,
};

static struct msm_led_flash_ctrl_t fctrl = {
	.flash_i2c_client = &hill_i2c_client,
	.reg_setting = &hill_regs,
	.func_tbl = &hill_func_tbl,
};

module_init(msm_flash_hill_init_module);
module_exit(msm_flash_hill_exit_module);
MODULE_DESCRIPTION("Hill triple-LED camera flash");
MODULE_LICENSE("GPL v2");
