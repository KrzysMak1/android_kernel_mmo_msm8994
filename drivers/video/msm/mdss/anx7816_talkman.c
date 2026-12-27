/*
 * Microsoft Lumia 950 (talkman) Analogix ANX7816 HDMI-to-DP bridge probe driver
 *
 * New code written from scratch for talkman (MSM8992), following the standard
 * Linux GPL-2.0 Analogix SlimPort/ANX78xx I2C bridge driver structure.
 * Hardware power sequencing matches talkman ACPI PEP \_SB.CPSW PSTATE 0-3
 * (DIV_CLK3 19.2 MHz, PMI8994 GPIO 6 PD active-high, PMI8994 GPIO 7 RESET_N
 * active-low, I2C11 slave 0x39 = 8-bit 0x72).
 *
 * Stage 2 groundwork only: OFF by default behind anx7816_talkman.probe=0.
 * When probe=1, powers the bridge up, reads the chip ID, logs it, and powers
 * the bridge back down unconditionally (including on every error path).
 * Does not enter DisplayPort Alternate Mode, touch HD3SS460, or change VBUS.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 and
 * only version 2 as published by the Free Software Foundation.
 */

#ifdef __KERNEL__
#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/gpio.h>
#include <linux/i2c.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/of_gpio.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
#ifndef ARRAY_SIZE
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#endif
#endif

#define ANX7816_I2C_ADDR_TX_P2		0x39	/* 8-bit 0x72 */
#define ANX7816_REG_DEV_IDL		0x02
#define ANX7816_REG_DEV_IDH		0x03
#define ANX7816_REG_POWERD_CTRL		0x05

/* Talkman ACPI PEP \_SB.CPSW delays */
#define ANX7816_CLK_DELAY_MS		1
#define ANX7816_PD_DELAY_MS		20
/* NOT 1:1 with Windows: settle delay after RESET_N high before first I2C access */
#define ANX7816_RESET_SETTLE_MS		10

struct anx7816_talkman_ops {
	int (*clk_enable)(void *ctx);
	void (*clk_disable)(void *ctx);
	int (*pd_set)(void *ctx, int val);	/* 1 = power down, 0 = on */
	int (*reset_set)(void *ctx, int val);	/* 0 = reset, 1 = release */
	void (*msleep)(void *ctx, unsigned int ms);
	int (*reg_write)(void *ctx, u8 reg, u8 val);
	int (*reg_read)(void *ctx, u8 reg, u8 *val);
};

/* Accepted ANX78xx family IDs (matches hdmidpi.sys table) */
static const u16 anx7816_known_ids[] = {
	0x7818,
	0x7816,
	0x7812,
	0x7810,
	0x7806,
	0x7802,
};

static bool anx7816_chip_id_known(u16 id)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(anx7816_known_ids); i++) {
		if (anx7816_known_ids[i] == id)
			return true;
	}
	return false;
}

/*
 * Power up ANX7816 in \_SB.CPSW order, wake internal blocks (0x39:0x05=0x00),
 * read chip ID (0x39:0x02/0x03), validate against known ANX78xx IDs, and
 * unconditionally power down in exact reverse order on both success and error.
 */
static int anx7816_talkman_probe_gated(bool do_probe,
				       const struct anx7816_talkman_ops *ops,
				       void *ctx, u16 *chip_id_out)
{
	bool clk_on = false;
	bool pd_low = false;
	bool reset_high = false;
	u8 idl = 0;
	u8 idh = 0;
	u16 id = 0;
	int rc = 0;

	if (chip_id_out)
		*chip_id_out = 0;

	if (!do_probe)
		return 0;

	if (!ops || !ops->clk_enable || !ops->clk_disable ||
	    !ops->pd_set || !ops->reset_set || !ops->msleep ||
	    !ops->reg_write || !ops->reg_read)
		return -EINVAL;

	/* 1. Enable 19.2 MHz DIV_CLK3 and wait 1 ms */
	rc = ops->clk_enable(ctx);
	if (rc)
		goto out_power_down;
	clk_on = true;
	ops->msleep(ctx, ANX7816_CLK_DELAY_MS);

	/* 2. Deassert PD (PMI8994 GPIO 6 = LOW) and wait 20 ms */
	rc = ops->pd_set(ctx, 0);
	if (rc)
		goto out_power_down;
	pd_low = true;
	ops->msleep(ctx, ANX7816_PD_DELAY_MS);

	/* 3. Release RESET_N (PMI8994 GPIO 7 = HIGH) */
	rc = ops->reset_set(ctx, 1);
	if (rc)
		goto out_power_down;
	reset_high = true;

	/* NOT 1:1 with Windows: allow I2C block to settle after reset release */
	ops->msleep(ctx, ANX7816_RESET_SETTLE_MS);

	/* 4. Wake internal blocks (SP_POWERD_CTRL_REG = 0x00) */
	rc = ops->reg_write(ctx, ANX7816_REG_POWERD_CTRL, 0x00);
	if (rc)
		goto out_power_down;

	/* 5. Read chip ID low and high bytes */
	rc = ops->reg_read(ctx, ANX7816_REG_DEV_IDL, &idl);
	if (rc)
		goto out_power_down;

	rc = ops->reg_read(ctx, ANX7816_REG_DEV_IDH, &idh);
	if (rc)
		goto out_power_down;

	id = ((u16)idh << 8) | idl;
	if (chip_id_out)
		*chip_id_out = id;

	if (!anx7816_chip_id_known(id))
		rc = -ENODEV;

out_power_down:
	/*
	 * Reverse power-down order (\_SB.CPSW PSTATE 0/1):
	 * RESET_N = 0 -> delay 20 ms -> PD = 1 -> DIV_CLK3 OFF.
	 */
	if (reset_high || pd_low) {
		(void)ops->reset_set(ctx, 0);
		ops->msleep(ctx, ANX7816_PD_DELAY_MS);
		(void)ops->pd_set(ctx, 1);
	} else if (clk_on) {
		/* Best-effort ensure PD remains asserted if pd_set(0) failed */
		(void)ops->pd_set(ctx, 1);
	}

	if (clk_on)
		ops->clk_disable(ctx);

	return rc;
}

#ifdef __KERNEL__

static bool probe;
module_param(probe, bool, 0444);
MODULE_PARM_DESC(probe,
	"Power up ANX7816 once during probe, read chip ID, and power down (default: 0)");

struct anx7816_talkman_ctx {
	struct i2c_client *client;
	struct clk *xtal_clk;
	int pd_gpio;
	int reset_gpio;
};

static int anx7816_hw_clk_enable(void *p)
{
	struct anx7816_talkman_ctx *ctx = p;

	return clk_prepare_enable(ctx->xtal_clk);
}

static void anx7816_hw_clk_disable(void *p)
{
	struct anx7816_talkman_ctx *ctx = p;

	clk_disable_unprepare(ctx->xtal_clk);
}

static int anx7816_hw_pd_set(void *p, int val)
{
	struct anx7816_talkman_ctx *ctx = p;

	gpio_set_value_cansleep(ctx->pd_gpio, val ? 1 : 0);
	return 0;
}

static int anx7816_hw_reset_set(void *p, int val)
{
	struct anx7816_talkman_ctx *ctx = p;

	gpio_set_value_cansleep(ctx->reset_gpio, val ? 1 : 0);
	return 0;
}

static void anx7816_hw_msleep(void *p, unsigned int ms)
{
	(void)p;
	msleep(ms);
}

static int anx7816_hw_reg_write(void *p, u8 reg, u8 val)
{
	struct anx7816_talkman_ctx *ctx = p;

	return i2c_smbus_write_byte_data(ctx->client, reg, val);
}

static int anx7816_hw_reg_read(void *p, u8 reg, u8 *val)
{
	struct anx7816_talkman_ctx *ctx = p;
	int ret;

	ret = i2c_smbus_read_byte_data(ctx->client, reg);
	if (ret < 0)
		return ret;
	*val = (u8)ret;
	return 0;
}

static const struct anx7816_talkman_ops anx7816_talkman_hw_ops = {
	.clk_enable	= anx7816_hw_clk_enable,
	.clk_disable	= anx7816_hw_clk_disable,
	.pd_set		= anx7816_hw_pd_set,
	.reset_set	= anx7816_hw_reset_set,
	.msleep		= anx7816_hw_msleep,
	.reg_write	= anx7816_hw_reg_write,
	.reg_read	= anx7816_hw_reg_read,
};

static int anx7816_talkman_i2c_probe(struct i2c_client *client,
				     const struct i2c_device_id *id)
{
	struct device *dev = &client->dev;
	struct device_node *np = dev->of_node;
	struct anx7816_talkman_ctx *ctx;
	u16 chip_id = 0;
	int rc;

	(void)id;

	if (!probe) {
		dev_info(dev, "idle (anx7816_talkman.probe=0)\n");
		return 0;
	}

	if (!np)
		return -ENODEV;

	if (!i2c_check_functionality(client->adapter,
				     I2C_FUNC_SMBUS_BYTE_DATA)) {
		dev_err(dev, "I2C adapter lacks SMBus byte data support\n");
		return -EIO;
	}

	if (client->addr != ANX7816_I2C_ADDR_TX_P2)
		dev_warn(dev, "unexpected I2C address 0x%02x (expected 0x%02x)\n",
			 client->addr, ANX7816_I2C_ADDR_TX_P2);

	ctx = devm_kzalloc(dev, sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	ctx->client = client;
	ctx->xtal_clk = devm_clk_get(dev, "xtal");
	if (IS_ERR(ctx->xtal_clk)) {
		rc = PTR_ERR(ctx->xtal_clk);
		dev_err(dev, "failed to get xtal clock (%d)\n", rc);
		return rc;
	}

	ctx->pd_gpio = of_get_named_gpio(np, "analogix,pd-gpio", 0);
	if (!gpio_is_valid(ctx->pd_gpio)) {
		dev_err(dev, "invalid analogix,pd-gpio (%d)\n", ctx->pd_gpio);
		return -EINVAL;
	}

	ctx->reset_gpio = of_get_named_gpio(np, "analogix,reset-gpio", 0);
	if (!gpio_is_valid(ctx->reset_gpio)) {
		dev_err(dev, "invalid analogix,reset-gpio (%d)\n",
			ctx->reset_gpio);
		return -EINVAL;
	}

	/* Request both GPIOs in powered-down state (PD=1, RESET_N=0) */
	rc = devm_gpio_request_one(dev, ctx->pd_gpio, GPIOF_OUT_INIT_HIGH,
				   "anx7816-pd");
	if (rc) {
		dev_err(dev, "failed to request pd-gpio %d (%d)\n",
			ctx->pd_gpio, rc);
		return rc;
	}

	rc = devm_gpio_request_one(dev, ctx->reset_gpio, GPIOF_OUT_INIT_LOW,
				   "anx7816-reset");
	if (rc) {
		dev_err(dev, "failed to request reset-gpio %d (%d)\n",
			ctx->reset_gpio, rc);
		return rc;
	}

	i2c_set_clientdata(client, ctx);

	/* NOT 1:1 with Windows: probe-only check; always powers down afterwards */
	rc = anx7816_talkman_probe_gated(probe, &anx7816_talkman_hw_ops,
					 ctx, &chip_id);
	if (rc) {
		dev_err(dev, "probe failed (%d, raw id=0x%04x); powered down\n",
			rc, chip_id);
		return rc;
	}

	dev_info(dev, "detected ANX%04x; powered down\n", chip_id);
	return 0;
}

static int anx7816_talkman_i2c_remove(struct i2c_client *client)
{
	/* Bridge is never left powered on by this probe-only driver. */
	(void)client;
	return 0;
}

static const struct i2c_device_id anx7816_talkman_id[] = {
	{ "anx7816-talkman", 0 },
	{ }
};
MODULE_DEVICE_TABLE(i2c, anx7816_talkman_id);

static const struct of_device_id anx7816_talkman_of_match[] = {
	{ .compatible = "analogix,anx7816-talkman" },
	{ }
};
MODULE_DEVICE_TABLE(of, anx7816_talkman_of_match);

static struct i2c_driver anx7816_talkman_driver = {
	.driver = {
		.name		= "anx7816_talkman",
		.owner		= THIS_MODULE,
		.of_match_table	= anx7816_talkman_of_match,
	},
	.probe		= anx7816_talkman_i2c_probe,
	.remove		= anx7816_talkman_i2c_remove,
	.id_table	= anx7816_talkman_id,
};

module_i2c_driver(anx7816_talkman_driver);

MODULE_DESCRIPTION("Lumia 950 (talkman) ANX7816 bridge probe driver");
MODULE_LICENSE("GPL v2");

#endif /* __KERNEL__ */
