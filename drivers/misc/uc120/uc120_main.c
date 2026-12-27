/*
 * UC120 Type-C PHY (Lattice iCE5LP2K on SPI), Lumia 950 / 950 XL: kernel
 * side of the state machine in uc120_core.c.
 *
 * Everything is off until the module parameter "mode" is raised:
 *   0  nothing: no SPI traffic, no clock, no interrupt
 *   1  read the PHY and log the CC state (no register writes; with
 *      monitor_init=1 the PHY is initialised so that it reports events)
 *   2  input current limit from the partner's Rp
 *   3  VBUS and USB host for a sink
 *   4  USB Power Delivery (role swaps)
 * The multiplexer (HD3SS460) only carries SuperSpeed and DisplayPort and is
 * never touched: USB 2.0 does not go through it.
 *
 * DT: "microsoft,uc120" on SPI, see
 * Documentation/devicetree/bindings/misc/microsoft-uc120.txt
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2.
 */

#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/freezer.h>
#include <linux/gpio.h>
#include <linux/interrupt.h>
#include <linux/jiffies.h>
#include <linux/kthread.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/of_gpio.h>
#include <linux/suspend.h>
#include <linux/power_supply.h>
#include <linux/qpnp/qpnp-adc.h>
#include <linux/regulator/consumer.h>
#include <linux/slab.h>
#include <linux/spi/spi.h>
#include <linux/spinlock.h>
#include <linux/usb.h>
#include <linux/usb/dwc3-msm.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "uc120_core.h"
#include "uc120_mux.h"
#include "../../usb/dwc3/talkman-mux.h"

/* VBUS goes off by itself if the state machine stops looking for this long */
#define UC120_WATCHDOG_MS	3000

static struct uc120_params params = {
	.max_input_ma = UC120_INPUT_MA_DEFAULT,
	.source_recheck_s = 30,
	.present_fault = true,
};

struct uc120 {
	struct spi_device *spi;
	struct uc120_core core;
	struct uc120_mux mux;
	u32 host_start;
	bool host_trial, host_failed;
	struct mutex lock;		/* the core */
	struct mutex vbus_lock;		/* the OTG boost, watchdog too */
	struct task_struct *thread;
	wait_queue_head_t wq;
	bool kick;

	struct clk *xtal;
	bool xtal_on;
	int irq_gpio, irq;
	bool irq_on;

	struct power_supply *usb_psy;
	struct qpnp_vadc_chip *vadc;
	struct regulator *vbus, *vconn;
	struct regulator *vbus_switch;	/* got on first use */
	bool vbus_enabled, vconn_enabled, switch_enabled;	/* by us */
	int saved_ua;			/* usb CURRENT_MAX before host_charge */
	bool host_dirty;		/* dwc3 was asked to switch */
	struct notifier_block pm_nb;
	struct delayed_work watchdog;

	u8 *tx, *rx;			/* DMA safe */
};

static struct uc120 *uc120_dev;
static DEFINE_SPINLOCK(uc120_dev_lock);

static void uc120_wake(void)
{
	struct uc120 *uc;
	unsigned long flags;

	spin_lock_irqsave(&uc120_dev_lock, flags);
	uc = uc120_dev;
	if (uc) {
		uc->kick = true;
		wake_up(&uc->wq);
	}
	spin_unlock_irqrestore(&uc120_dev_lock, flags);
}

static int uc120_set_mode_param(const char *val, const struct kernel_param *kp)
{
	int rc = param_set_uint(val, kp);

	if (!rc)
		uc120_wake();
	return rc;
}

static struct kernel_param_ops uc120_mode_ops = {
	.set = uc120_set_mode_param,
	.get = param_get_uint,
};

module_param_cb(mode, &uc120_mode_ops, &params.mode, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(mode, "0 off, 1 read CC, 2 input current limit, 3 USB host, 4 USB PD");
module_param_named(monitor_init, params.monitor_init, bool, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(monitor_init, "mode 1 also initialises the PHY (volatile registers)");
module_param_array_named(calibration, params.cal, byte, &params.cal_count,
			 S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(calibration, "10 bytes for this PHY (DPP: MMO/ice5lp_2k_cal.bin, bytes 1-10), used at the next init; without them no input current limit");
module_param_named(max_input_ma, params.max_input_ma, uint, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(max_input_ma, "ceiling of the input current limit, at most 3000");
module_param_named(vconn, params.vconn, bool, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(vconn, "supply VCONN to e-marked cables and adapters (unconfirmed path)");
module_param_named(vbus_switch, params.vbus_switch, bool, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(vbus_switch, "also enable usb_otg_vreg (PMI8994 GPIO 5) while source, as Windows; only if VBUS is missing without it");
module_param_named(present_fault, params.present_fault, bool, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(present_fault, "VBUS off when the charger reports external power while source");
module_param_named(source_recheck_s, params.source_recheck_s, uint,
		   S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(source_recheck_s, "mode 3, sink that never enumerated: VBUS off and detect again after this long, 0 = never");
module_param_named(pr_swap, params.pr_swap, bool, S_IRUGO | S_IWUSR);
module_param_named(ask_pr_swap, params.ask_pr_swap, bool, S_IRUGO | S_IWUSR);
module_param_named(dr_swap, params.dr_swap, bool, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(pr_swap, "mode 4: accept a swap to power sink");
MODULE_PARM_DESC(ask_pr_swap, "mode 4: ask a powered partner to supply us");
MODULE_PARM_DESC(dr_swap, "mode 4, as power sink: ask for the host role");

/* ---- the ops of the core ---- */

static int uc120_op_xfer(void *ctx, const u8 *tx, u8 *rx, int len)
{
	struct uc120 *uc = ctx;
	struct spi_transfer t = {
		.tx_buf = uc->tx,
		.rx_buf = uc->rx,
		.len = len,
	};
	struct spi_message m;
	int rc;

	if (len > UC120_FRAME)
		return -EINVAL;
	memcpy(uc->tx, tx, len);
	memset(uc->rx, 0, len);
	spi_message_init(&m);
	spi_message_add_tail(&t, &m);
	rc = spi_sync(uc->spi, &m);
	memcpy(rx, uc->rx, len);
	return rc;
}

static irqreturn_t uc120_irq(int irq, void *data)
{
	struct uc120 *uc = data;

	uc->kick = true;
	wake_up(&uc->wq);
	return IRQ_HANDLED;
}

static int uc120_op_power(void *ctx, bool on)
{
	struct uc120 *uc = ctx;
	int rc;

	if (on) {
		if (uc->xtal && !uc->xtal_on) {
			rc = clk_prepare_enable(uc->xtal);
			if (rc)
				return rc;
			uc->xtal_on = true;
			msleep(10);
		}
		if (uc->irq && !uc->irq_on) {
			rc = request_irq(uc->irq, uc120_irq,
					 IRQF_TRIGGER_FALLING, "uc120", uc);
			if (rc)
				dev_warn(&uc->spi->dev, "no IRQ (%d), polling\n",
					 rc);
			else
				uc->irq_on = true;
		}
		return 0;
	}
	if (uc->irq_on) {
		free_irq(uc->irq, uc);
		uc->irq_on = false;
	}
	if (uc->xtal_on) {
		clk_disable_unprepare(uc->xtal);
		uc->xtal_on = false;
	}
	return 0;
}

static struct power_supply *uc120_usb_psy(struct uc120 *uc)
{
	if (!uc->usb_psy)
		uc->usb_psy = power_supply_get_by_name("usb");
	return uc->usb_psy;
}

static int uc120_usb_get(struct uc120 *uc, enum power_supply_property psp)
{
	struct power_supply *psy = uc120_usb_psy(uc);
	union power_supply_propval v = { .intval = 0 };
	int rc;

	if (!psy || !psy->get_property)
		return -ENODEV;
	rc = psy->get_property(psy, psp, &v);
	if (rc)
		return rc;
	return v.intval < 0 ? -EIO : v.intval;
}

static int uc120_usb_set(struct uc120 *uc, enum power_supply_property psp,
			 int val)
{
	struct power_supply *psy = uc120_usb_psy(uc);
	union power_supply_propval v = { .intval = val };

	if (!psy || !psy->set_property)
		return -ENODEV;
	return psy->set_property(psy, psp, &v);
}

static int uc120_op_usb_present(void *ctx)
{
	int v = uc120_usb_get(ctx, POWER_SUPPLY_PROP_PRESENT);

	return v < 0 ? v : !!v;
}

static int uc120_op_vbus_uv(void *ctx)
{
	struct uc120 *uc = ctx;
	struct qpnp_vadc_result res;
	int rc;

	/* not the VOLTAGE_NOW property: that one reads 0 on error */
	if (!uc->vadc) {
		struct qpnp_vadc_chip *vadc = qpnp_get_vadc(&uc->spi->dev,
							    "usbin");

		if (IS_ERR(vadc))
			return PTR_ERR(vadc);
		uc->vadc = vadc;
	}
	rc = qpnp_vadc_read(uc->vadc, USBIN, &res);
	if (rc)
		return rc < 0 ? rc : -EIO;
	if (res.physical > INT_MAX)
		return INT_MAX;
	return res.physical < 0 ? 0 : (int)res.physical;
}

static int uc120_op_get_cc_limit(void *ctx)
{
	return uc120_usb_get(ctx, POWER_SUPPLY_PROP_INPUT_CURRENT_MAX);
}

static int uc120_op_set_cc_limit(void *ctx, int ma)
{
	return uc120_usb_set(ctx, POWER_SUPPLY_PROP_INPUT_CURRENT_MAX, ma);
}

static int uc120_op_draw_ma(void *ctx)
{
	int ua = uc120_usb_get(ctx, POWER_SUPPLY_PROP_CURRENT_MAX);

	return ua < 0 ? ua : ua / 1000;
}

/* vbus_lock held */
static int __uc120_vbus_off(struct uc120 *uc)
{
	int rc;

	if (!uc->vbus_enabled)
		return 0;
	rc = regulator_disable(uc->vbus);
	if (rc) {
		dev_err(&uc->spi->dev, "VBUS OFF FAILED: %d\n", rc);
		return rc;
	}
	uc->vbus_enabled = false;
	dev_info(&uc->spi->dev, "VBUS off\n");
	return 0;
}

static int uc120_op_vbus_set(void *ctx, bool on)
{
	struct uc120 *uc = ctx;
	int rc = 0;

	mutex_lock(&uc->vbus_lock);
	if (!on) {
		rc = __uc120_vbus_off(uc);
	} else if (!uc->vbus) {
		rc = -ENODEV;
	} else if (!uc->vbus_enabled) {
		if (regulator_is_enabled(uc->vbus) != 0) {
			/* somebody else drives it, or its state is unknown */
			rc = -EBUSY;
		} else {
			rc = regulator_enable(uc->vbus);
			if (!rc) {
				uc->vbus_enabled = true;
				dev_info(&uc->spi->dev, "VBUS on\n");
			}
		}
	}
	mutex_unlock(&uc->vbus_lock);
	return rc;
}

/* vbus_lock held */
static int __uc120_switch_off(struct uc120 *uc)
{
	int rc;

	if (!uc->switch_enabled)
		return 0;
	rc = regulator_disable(uc->vbus_switch);
	if (!rc)
		uc->switch_enabled = false;
	return rc;
}

static void uc120_watchdog_work(struct work_struct *work)
{
	struct uc120 *uc = container_of(work, struct uc120, watchdog.work);
	int rc;

	mutex_lock(&uc->vbus_lock);
	if (uc->vbus_enabled || uc->switch_enabled) {
		dev_err(&uc->spi->dev, "watchdog: VBUS still on\n");
		rc = __uc120_vbus_off(uc);
		if (__uc120_switch_off(uc) || rc)
			queue_delayed_work(system_nrt_wq, &uc->watchdog,
					   msecs_to_jiffies(500));
	}
	mutex_unlock(&uc->vbus_lock);
}

static void uc120_op_watchdog(void *ctx, bool on)
{
	struct uc120 *uc = ctx;

	if (on)
		mod_delayed_work(system_nrt_wq, &uc->watchdog,
				 msecs_to_jiffies(UC120_WATCHDOG_MS));
	else
		cancel_delayed_work(&uc->watchdog);
}

/*
 * usb_otg_vreg, the switch on PMI8994 GPIO 5. Its supply is the external OTG
 * regulator of the charger, which suspends the input while on.
 */
static int uc120_op_vbus_switch(void *ctx, bool on)
{
	struct uc120 *uc = ctx;
	struct regulator *r;
	int rc = 0;

	mutex_lock(&uc->vbus_lock);
	if (!on) {
		rc = __uc120_switch_off(uc);
		goto out;
	}
	if (uc->switch_enabled)
		goto out;
	if (!uc->vbus_switch) {
		/* never a dummy regulator */
		if (!of_find_property(uc->spi->dev.of_node,
				      "vbus-switch-supply", NULL)) {
			rc = -ENODEV;
			goto out;
		}
		r = devm_regulator_get(&uc->spi->dev, "vbus-switch");
		if (IS_ERR(r)) {
			rc = PTR_ERR(r);
			goto out;
		}
		uc->vbus_switch = r;
	}
	if (regulator_is_enabled(uc->vbus_switch) != 0) {
		/* somebody else drives it, or its state is unknown */
		rc = -EBUSY;
	} else {
		rc = regulator_enable(uc->vbus_switch);
		if (!rc)
			uc->switch_enabled = true;
	}
out:
	mutex_unlock(&uc->vbus_lock);
	return rc;
}

static int uc120_op_vconn_supply(void *ctx, bool on)
{
	struct uc120 *uc = ctx;
	int rc;

	if (uc->vconn_enabled == on)
		return 0;
	if (!uc->vconn)
		return -ENODEV;
	rc = on ? regulator_enable(uc->vconn) : regulator_disable(uc->vconn);
	if (rc)
		dev_err(&uc->spi->dev, "VCONN supply %s failed: %d\n",
			on ? "on" : "off", rc);
	else
		uc->vconn_enabled = on;
	return rc;
}

static int uc120_op_set_host(void *ctx, bool on)
{
	struct uc120 *uc = ctx;

	uc->host_dirty = true;
	/*
	 * 2 = host without the boost (dwc3): VBUS is ours to switch, after
	 * the checks in uc120_source.c
	 */
	return uc120_usb_set(uc, POWER_SUPPLY_PROP_USB_OTG, on ? 2 : 0);
}

/*
 * -1 gives back the value found before the first call, unless the source of
 * it is gone: then the "usb" supply is left with no current at all.
 */
static int uc120_op_host_charge(void *ctx, int ma)
{
	struct uc120 *uc = ctx;
	int ua, rc;

	if (ma < 0) {
		if (uc->saved_ua < 0)
			return 0;
		ua = uc120_op_usb_present(uc) == 1 ? uc->saved_ua : 0;
	} else {
		if (uc->saved_ua < 0) {
			rc = uc120_usb_get(uc, POWER_SUPPLY_PROP_CURRENT_MAX);
			if (rc < 0)
				return rc;
			uc->saved_ua = rc;
		}
		ua = ma * 1000;
	}
	rc = uc120_usb_set(uc, POWER_SUPPLY_PROP_ONLINE, ua > 0);
	if (!rc)
		rc = uc120_usb_set(uc, POWER_SUPPLY_PROP_CURRENT_MAX, ua);
	if (!rc && ma < 0)
		uc->saved_ua = -1;
	return rc;
}

/*
 * USB devices straight on the port of the dwc3 controller: the partner. What
 * comes and goes behind its hub says nothing about it.
 */
static atomic_t uc120_usb_count = ATOMIC_INIT(0);
static atomic_t uc120_ss_count = ATOMIC_INIT(0);

static bool uc120_on_our_port(struct usb_device *udev)
{
	struct device *d;

	if (!udev->parent || udev->parent->parent)
		return false;		/* a root hub, or behind a hub */
	for (d = udev->bus->controller; d; d = d->parent)
		if (d->of_node && of_device_is_compatible(d->of_node,
							  "qcom,dwc-usb3-msm"))
			return true;
	return false;
}

static int uc120_usb_notify(struct notifier_block *nb, unsigned long action,
			    void *data)
{
	if ((action != USB_DEVICE_ADD && action != USB_DEVICE_REMOVE) ||
	    !uc120_on_our_port(data))
		return NOTIFY_DONE;
	if (action == USB_DEVICE_ADD)
		atomic_inc(&uc120_usb_count);
	else
		atomic_dec(&uc120_usb_count);
	if (((struct usb_device *)data)->speed == USB_SPEED_SUPER)
		atomic_add(action == USB_DEVICE_ADD ? 1 : -1, &uc120_ss_count);
	uc120_wake();
	return NOTIFY_OK;
}

static struct notifier_block uc120_usb_nb = {
	.notifier_call = uc120_usb_notify,
};

static int uc120_op_usb_devices(void *ctx)
{
	return atomic_read(&uc120_usb_count);
}

static void uc120_op_sleep_ms(void *ctx, int ms)
{
	msleep(ms);
}

static void uc120_op_delay_us(void *ctx, int us)
{
	usleep_range(us, us + us / 4 + 10);
}

/* not jiffies_to_msecs(): that wraps five minutes after boot */
static u32 uc120_op_now_ms(void *ctx)
{
	return (u32)ktime_to_ms(ktime_get());
}

static void uc120_op_log(void *ctx, const char *fmt, ...)
{
	struct uc120 *uc = ctx;
	struct va_format vaf;
	va_list args;

	va_start(args, fmt);
	vaf.fmt = fmt;
	vaf.va = &args;
	dev_info(&uc->spi->dev, "%pV", &vaf);
	va_end(args);
}

/* NOT 1:1 with Windows. Leave gate 5 and all power policy to the core. */
static void uc120_op_mux_off(void *ctx)
{
	struct uc120 *uc = ctx;

	uc120_mux_off(&uc->mux);
	if (uc->mux.dirty)
		dev_err(&uc->spi->dev, "mux EN low failed\n");
	uc->host_trial = uc->host_failed = false;
}

static bool uc120_mux_pending(void *ctx)
{
	struct uc120 *uc = ctx;
	int status;

	/* Observe only. The normal event loop owns the acknowledgement. */
	if (ACCESS_ONCE(uc->kick) || ACCESS_ONCE(uc->core.abort))
		return true;
	status = uc120_rd(&uc->core, UC120_INT);
	return status < 0 || (status & 0x3c);
}

static void uc120_mux_step(struct uc120 *uc)
{
	struct uc120_core *c = &uc->core;
	bool allow, fault = uc->mux.fault;

	if (!uc->mux.ready)
		return;
	allow = dwc3_msm_ss_allowed(uc120_usb_psy(uc), c->host_on);
	if (!c->host_on) {
		uc->host_trial = uc->host_failed = false;
	} else if (uc->host_trial && !atomic_read(&uc120_ss_count) &&
		   (u32)(uc120_op_now_ms(uc) - uc->host_start) >= 3000) {
		/* xHCI's USB2 companion port stays live. No power cycle. */
		uc->host_failed = true;
	}
	uc120_mux_update(&uc->mux, c, allow && !uc->host_failed,
			 uc120_mux_pending);
	if (!fault && uc->mux.fault)
		dev_err(&uc->spi->dev, "mux write failed, USB2 only\n");
	if (c->host_on && uc->mux.orient && !uc->host_trial) {
		uc->host_start = uc120_op_now_ms(uc);
		uc->host_trial = true;
	}
}

static void uc120_mux_probe(struct uc120 *uc)
{
	struct device *dev = &uc->spi->dev;
	struct device_node *np = dev->of_node;
	struct uc120_mux *m = &uc->mux;

	if (!of_find_property(np, "microsoft,mux-en-gpio", NULL))
		return;
	m->en = of_get_named_gpio(np, "microsoft,mux-en-gpio", 0);
	m->pol = of_get_named_gpio(np, "microsoft,mux-pol-gpio", 0);
	m->amsel = of_get_named_gpio(np, "microsoft,mux-amsel-gpio", 0);
	if (!gpio_is_valid(m->en) || !gpio_is_valid(m->pol) ||
	    !gpio_is_valid(m->amsel) ||
	    devm_gpio_request(dev, m->en, "uc120-en") ||
	    devm_gpio_request(dev, m->pol, "uc120-pol") ||
	    devm_gpio_request(dev, m->amsel, "uc120-amsel")) {
		dev_warn(dev, "mux unavailable, USB2 only\n");
		return;
	}
	m->ready = true;
}

static const struct uc120_ops uc120_ops = {
	.xfer		= uc120_op_xfer,
	.power		= uc120_op_power,
	.usb_present	= uc120_op_usb_present,
	.vbus_uv	= uc120_op_vbus_uv,
	.get_cc_limit	= uc120_op_get_cc_limit,
	.set_cc_limit	= uc120_op_set_cc_limit,
	.draw_ma	= uc120_op_draw_ma,
	.vbus_set	= uc120_op_vbus_set,
	.vbus_switch	= uc120_op_vbus_switch,
	.vconn_supply	= uc120_op_vconn_supply,
	.set_host	= uc120_op_set_host,
	.host_charge	= uc120_op_host_charge,
	.usb_devices	= uc120_op_usb_devices,
	.watchdog	= uc120_op_watchdog,
	.mux_off	= uc120_op_mux_off,
	.sleep_ms	= uc120_op_sleep_ms,
	.delay_us	= uc120_op_delay_us,
	.now_ms		= uc120_op_now_ms,
	.log		= uc120_op_log,
};

/* ---- thread, sysfs, probe ---- */

static int uc120_thread(void *data)
{
	struct uc120 *uc = data;
	int ms = 0;

	set_freezable();
	while (!kthread_should_stop()) {
		wait_event_freezable_timeout(uc->wq,
			uc->kick || kthread_should_stop(),
			ms ? msecs_to_jiffies(ms) : MAX_SCHEDULE_TIMEOUT);
		uc->kick = false;
		if (kthread_should_stop())
			break;
		mutex_lock(&uc->lock);
		ms = uc120_core_step(&uc->core);
		uc120_mux_step(uc);
		mutex_unlock(&uc->lock);
	}
	return 0;
}

static ssize_t uc120_status_show(struct device *dev,
				 struct device_attribute *attr, char *buf)
{
	struct uc120 *uc = dev_get_drvdata(dev);
	ssize_t n;

	mutex_lock(&uc->lock);
	n = uc120_core_status(&uc->core, buf, PAGE_SIZE);
	mutex_unlock(&uc->lock);
	return n;
}
static DEVICE_ATTR(status, S_IRUGO, uc120_status_show, NULL);

/*
 * The parameter wins over the device tree. Without either the PHY gets
 * nominal values, which count as no calibration (cal_count stays short).
 */
static void uc120_calibration(struct device_node *np)
{
	static const u8 nominal[10] = { 0x0d, 0x7d, 0x32, 0x5f, 0x9e,
					0x0d, 0x7d, 0x32, 0x5f, 0x9e };

	if (params.cal_count == sizeof(params.cal))
		return;
	if (!of_property_read_u8_array(np, "microsoft,calibration", params.cal,
				       sizeof(params.cal)))
		params.cal_count = sizeof(params.cal);
	else
		memcpy(params.cal, nominal, sizeof(params.cal));
}

#define UC120_HOST_OFF_MS	3000

/*
 * Before anything is suspended: VBUS off and host off, then wait until dwc3
 * has taken the host down. It does that in work items that keep running
 * while devices suspend. Gives up the suspend when that takes too long.
 */
static int uc120_sleep_prepare(struct uc120 *uc)
{
	struct power_supply *psy;
	unsigned long end;

	/* a PD negotiation may hold the lock for seconds: cut it short */
	uc->core.abort = true;
	mutex_lock(&uc->lock);
	uc->core.abort = false;
	uc120_op_mux_off(uc);
	uc120_core_suspend(&uc->core);
	mutex_unlock(&uc->lock);

	if (!uc->host_dirty)
		return 0;
	psy = uc120_usb_psy(uc);
	end = jiffies + msecs_to_jiffies(UC120_HOST_OFF_MS);
	while (psy && !dwc3_msm_host_stopped(psy)) {
		if (time_after(jiffies, end)) {
			dev_err(&uc->spi->dev,
				"USB host still up, no suspend now\n");
			return -EBUSY;
		}
		msleep(20);
	}
	uc->host_dirty = false;
	return 0;
}

static void uc120_sleep_done(struct uc120 *uc)
{
	mutex_lock(&uc->lock);
	uc120_core_resume(&uc->core);
	mutex_unlock(&uc->lock);
	uc->kick = true;
	wake_up(&uc->wq);
}

/* PM_POST_* comes after a failed or refused PM_*_PREPARE too */
static int uc120_pm_notify(struct notifier_block *nb, unsigned long action,
			   void *data)
{
	struct uc120 *uc = container_of(nb, struct uc120, pm_nb);

	switch (action) {
	case PM_SUSPEND_PREPARE:
	case PM_HIBERNATION_PREPARE:
		return uc120_sleep_prepare(uc) ? NOTIFY_BAD : NOTIFY_OK;
	case PM_POST_SUSPEND:
	case PM_POST_HIBERNATION:
		uc120_sleep_done(uc);
		return NOTIFY_OK;
	}
	return NOTIFY_DONE;
}

static int uc120_probe(struct spi_device *spi)
{
	struct device_node *np = spi->dev.of_node;
	struct uc120 *uc;
	unsigned long flags;
	int rc, gpio;

	if (!np)
		return -ENODEV;
	uc = devm_kzalloc(&spi->dev, sizeof(*uc), GFP_KERNEL);
	if (!uc)
		return -ENOMEM;
	uc->tx = devm_kzalloc(&spi->dev, UC120_FRAME, GFP_KERNEL | GFP_DMA);
	uc->rx = devm_kzalloc(&spi->dev, UC120_FRAME, GFP_KERNEL | GFP_DMA);
	if (!uc->tx || !uc->rx)
		return -ENOMEM;
	uc->spi = spi;
	uc->saved_ua = -1;
	mutex_init(&uc->lock);
	mutex_init(&uc->vbus_lock);
	init_waitqueue_head(&uc->wq);
	INIT_DELAYED_WORK(&uc->watchdog, uc120_watchdog_work);
	spi_set_drvdata(spi, uc);

	spi->mode = SPI_MODE_0;
	spi->bits_per_word = 8;
	rc = spi_setup(spi);
	if (rc)
		return rc;

	uc120_calibration(np);

	uc->xtal = devm_clk_get(&spi->dev, "xtal");
	if (IS_ERR(uc->xtal)) {
		if (PTR_ERR(uc->xtal) == -EPROBE_DEFER)
			return -EPROBE_DEFER;
		uc->xtal = NULL;
		dev_warn(&spi->dev, "no xtal clock in DT\n");
	}

	/* never a dummy regulator: without the supply there is no VBUS */
	if (of_find_property(np, "vbus-supply", NULL)) {
		uc->vbus = devm_regulator_get(&spi->dev, "vbus");
		if (IS_ERR(uc->vbus))
			return PTR_ERR(uc->vbus);
	}
	if (of_find_property(np, "vconn-supply", NULL)) {
		uc->vconn = devm_regulator_get(&spi->dev, "vconn");
		if (IS_ERR(uc->vconn))
			return PTR_ERR(uc->vconn);
	}

	gpio = of_get_named_gpio(np, "microsoft,irq-gpio", 0);
	if (gpio == -EPROBE_DEFER)
		return -EPROBE_DEFER;
	if (gpio_is_valid(gpio) && !devm_gpio_request_one(&spi->dev, gpio,
						GPIOF_IN, "uc120-irq")) {
		uc->irq_gpio = gpio;
		rc = gpio_to_irq(gpio);
		uc->irq = rc > 0 ? rc : 0;
	}

	uc120_mux_probe(uc);
	uc120_core_init(&uc->core, &uc120_ops, uc, &params);
	rc = device_create_file(&spi->dev, &dev_attr_status);
	if (rc)
		return rc;

	uc->thread = kthread_run(uc120_thread, uc, "uc120");
	if (IS_ERR(uc->thread)) {
		device_remove_file(&spi->dev, &dev_attr_status);
		return PTR_ERR(uc->thread);
	}
	spin_lock_irqsave(&uc120_dev_lock, flags);
	uc120_dev = uc;
	spin_unlock_irqrestore(&uc120_dev_lock, flags);
	usb_register_notify(&uc120_usb_nb);
	uc->pm_nb.notifier_call = uc120_pm_notify;
	register_pm_notifier(&uc->pm_nb);
	uc120_wake();
	dev_info(&spi->dev, "UC120 Type-C PHY, mode %u\n", params.mode);
	return 0;
}

static void uc120_quiesce(struct uc120 *uc, const char *why)
{
	unsigned long flags;

	/* Withdraw before existing worker and hardware teardown. */
	spin_lock_irqsave(&uc120_dev_lock, flags);
	if (uc120_dev == uc)
		uc120_dev = NULL;
	spin_unlock_irqrestore(&uc120_dev_lock, flags);
	uc->core.abort = true;
	kthread_stop(uc->thread);
	mutex_lock(&uc->lock);
	uc120_op_mux_off(uc);
	uc120_core_stop(&uc->core, why);
	uc->core.suspended = true;
	mutex_unlock(&uc->lock);
	cancel_delayed_work_sync(&uc->watchdog);
	mutex_lock(&uc->vbus_lock);
	__uc120_vbus_off(uc);
	__uc120_switch_off(uc);
	mutex_unlock(&uc->vbus_lock);
}

static int uc120_remove(struct spi_device *spi)
{
	struct uc120 *uc = spi_get_drvdata(spi);

	unregister_pm_notifier(&uc->pm_nb);
	usb_unregister_notify(&uc120_usb_nb);
	uc120_quiesce(uc, "remove");
	uc120_op_vconn_supply(uc, false);
	device_remove_file(&spi->dev, &dev_attr_status);
	return 0;
}

/* reboot and power off: the PMIC would keep the boost on */
static void uc120_shutdown(struct spi_device *spi)
{
	uc120_quiesce(spi_get_drvdata(spi), "shutdown");
}

static const struct of_device_id uc120_of_match[] = {
	{ .compatible = "microsoft,uc120" },
	{ }
};
MODULE_DEVICE_TABLE(of, uc120_of_match);

static struct spi_driver uc120_driver = {
	.driver = {
		.name = "uc120",
		.owner = THIS_MODULE,
		.of_match_table = uc120_of_match,
	},
	.probe = uc120_probe,
	.remove = uc120_remove,
	.shutdown = uc120_shutdown,
};
module_spi_driver(uc120_driver);

MODULE_DESCRIPTION("Microsoft UC120 USB Type-C PD PHY");
MODULE_LICENSE("GPL v2");
