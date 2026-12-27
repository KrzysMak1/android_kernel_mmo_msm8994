/*
 * UC120 Type-C PHY: PHY access, events, attach/detach and the input current
 * from the partner's Rp. See uc120_core.h for the origin of the code.
 *
 * Rules the whole driver follows:
 *  - anything unknown (SPI error, a PHY that answers nonsense, a property
 *    that cannot be read) ends with VBUS and VCONN off and the input
 *    current as without this driver;
 *  - the input current is only ever set from an Rp that advertises it, read
 *    with the calibration of this PHY, and never above UC120_INPUT_MA_MAX;
 *  - no write reaches the FPGA configuration memory: only run time
 *    registers, lost at power off.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2.
 */

#include "uc120_core.h"

#define uc120_log(c, ...)	((c)->ops->log((c)->ctx, __VA_ARGS__))

static const char * const state_names[] = { "detached", "sink", "source" };

unsigned int uc120_mode(const struct uc120_core *c)
{
	unsigned int mode = c->p->mode;

	if (mode > UC120_MODE_PD)
		return UC120_MODE_OFF;	/* not a value we know */
	return mode;
}

/* mode 1 only reads, unless asked to let the PHY report what is plugged in */
static bool uc120_writes(struct uc120_core *c)
{
	return uc120_mode(c) > UC120_MODE_MONITOR || c->p->monitor_init;
}

/* ---- SPI ---- */

int uc120_xfer(struct uc120_core *c, int len)
{
	int rc = c->ops->xfer(c->ctx, c->tx, c->rx, len);

	if (rc) {
		if (!c->io_err)
			uc120_log(c, "SPI error %d\n", rc);
		c->io_err = true;
	}
	return rc;
}

int uc120_rd(struct uc120_core *c, int reg)
{
	int rc;

	memset(c->tx, 0, 3);
	c->tx[0] = reg << 3;
	rc = uc120_xfer(c, 3);
	return rc ? (rc < 0 ? rc : -EIO) : c->rx[2];
}

int uc120_wr(struct uc120_core *c, int reg, u8 val)
{
	c->tx[0] = reg << 3 | 1;
	c->tx[1] = val;
	return uc120_xfer(c, 2);
}

/* a dead or unpowered PHY answers 00 or ff, both fail this */
int uc120_rd_role(struct uc120_core *c)
{
	int v = uc120_rd(c, UC120_ROLE);

	if (v < 0)
		return v;
	if ((v & ROLE_FIXED_MASK) != ROLE_FIXED) {
		if (!c->io_err)
			uc120_log(c, "PHY stopped making sense, role %02x\n", v);
		c->io_err = true;
		return -EIO;
	}
	return v;
}

int uc120_set_role(struct uc120_core *c, u8 set, u8 clr)
{
	int v = uc120_rd_role(c);

	if (v < 0)
		return v;	/* never write back a guess */
	c->role = (v & ~(clr | ROLE_RESET)) | set;
	return uc120_wr(c, UC120_ROLE, c->role);
}

int uc120_set_ctrl(struct uc120_core *c, u8 set, u8 clr)
{
	c->ctrl = (c->ctrl & ~clr) | set;
	return uc120_wr(c, UC120_CTRL, c->ctrl);
}

/* ---- events ---- */

/* what one read of UC120_INT said; false when the PHY did not answer */
static bool uc120_events(struct uc120_core *c, int s)
{
	int s1, r7, ev, code, len;

	if (s & 0x03) {
		s1 = uc120_rd(c, UC120_STATUS);
		if (s1 < 0)
			return false;
		code = s1 >> 5;
		len = s1 & 0x1f;
		if ((s & 2) && (code == 0 || code == 7) && len >= 2 &&
		    len <= 30) {
			if (c->pd.on)
				uc120_pd_rx(c, len);
			if (code == 7)
				c->pd.tx_status = 6;
		}
		if ((s & 2) && code == 5 && c->pd.on) {
			uc120_log(c, "hard reset received\n");
			c->pd.hard_reset_rx = true;
		}
		if ((s & 2) && code == 6)
			c->pd.tx_status = 6;
		if ((s & 1) && c->pd.tx_status < 0)
			c->pd.tx_status = code;
	}
	if (s & 0xfc) {
		ev = (s >> 2) & 0xf;
		r7 = uc120_rd(c, UC120_CONN);
		if (r7 < 0)
			return false;
		c->rp = (r7 >> 4) & 3;
		if (ev)
			c->orient = (r7 & 0x40) ? 2 : 1;
		switch (ev) {
		case TC_DETACH:
		case TC_DETACH2:
			if (c->pd.swapping)
				break;	/* the Rp/Rd change of the swap */
			c->ev_detach = true;
			c->ev_attach = 0;
			/* VBUS first, the bookkeeping can wait */
			uc120_vbus_drop(c);
			if (c->ops->mux_off)
				c->ops->mux_off(c->ctx);
			break;
		case TC_DFP_UFP:
		case TC_DFP_CABLE_UFP:
		case TC_UFP_DFP:
			if (c->pd.swapping)
				break;
			c->ev_attach = ev;
			if (ev == TC_UFP_DFP)
				uc120_vbus_drop(c);	/* a source now */
			break;
		case 0:
			if (s & 0xc0)
				c->ev_rp = true;
			break;
		default:
			uc120_log(c, "unknown Type-C event %d\n", ev);
			break;
		}
		uc120_log(c, "int %02x conn %02x: event %d, rp %d, CC%d\n",
			  s, r7, ev, c->rp, c->orient);
	}
	return true;
}

/*
 * Acknowledge only the bits that were read, so that an event arriving in
 * between (a detach while a message is being handled) is still there, and
 * read again at once. How the PHY clears is not known: clear it all only
 * when that read shows the write did nothing, to a bit that has never been
 * seen going away by such a write. Equal values are otherwise two events.
 */
void uc120_poll(struct uc120_core *c)
{
	int s, t, i;

	s = uc120_rd(c, UC120_INT);
	for (i = 0; i < UC120_INT_ROUNDS; i++) {
		if (s <= 0 || !uc120_events(c, s))
			return;
		if (uc120_wr(c, UC120_INT, s))
			return;
		t = uc120_rd(c, UC120_INT);
		if (t < 0)
			return;
		c->int_acked |= s & ~t;
		if (t == s && (s & ~c->int_acked)) {
			uc120_wr(c, UC120_INT, 0xff);
			t = uc120_rd(c, UC120_INT);
		}
		s = t;
	}
}

/* ---- input current ---- */

int uc120_rp_ma(int rp)
{
	/* default USB power (1) and unknown (0) change nothing */
	return rp == 3 ? 3000 : rp == 2 ? 1500 : 0;
}

int uc120_max_ma(const struct uc120_core *c)
{
	unsigned int ma = c->p->max_input_ma;

	return ma > UC120_INPUT_MA_MAX ? UC120_INPUT_MA_MAX : ma;
}

static int uc120_wanted_limit(struct uc120_core *c)
{
	int ma, max;

	if (uc120_mode(c) < UC120_MODE_CURRENT || c->suspended || !c->hw_ok ||
	    c->state != ST_SINK || c->host_on ||
	    c->ops->usb_present(c->ctx) != 1)
		return 0;
	/* with guessed thresholds the Rp read may be the wrong one */
	if (!c->calibrated) {
		if (!c->cal_warned)
			uc120_log(c, "no calibration of this PHY: input current left alone (parameter \"calibration\")\n");
		c->cal_warned = true;
		return 0;
	}
	max = uc120_max_ma(c);
	ma = uc120_rp_ma(c->rp);
	if (ma > max)
		ma = max;
	/*
	 * A PD contract can only lower it. Where Rp says nothing that is
	 * measured against what charger detection takes, which may be more
	 * than was agreed and must not be raised to the contract either.
	 */
	if (!c->limit_ma)
		c->draw_prev = c->ops->draw_ma(c->ctx);
	if (c->pd.contract && c->pd.sink_ma > 0 &&
	    c->pd.sink_ma < (ma ? ma : c->draw_prev))
		ma = c->pd.sink_ma;
	return ma;
}

void uc120_apply_limit(struct uc120_core *c)
{
	int ma = uc120_wanted_limit(c), back = 0, rc;

	if (ma == c->limit_ma)
		return;
	if (!c->limit_ma) {
		rc = c->ops->get_cc_limit(c->ctx);
		c->limit_prev = rc < 0 ? 0 : rc;
	}
	/* what was there before belongs to a partner: gone, so is its limit */
	if (!ma && c->ops->usb_present(c->ctx) == 1)
		back = c->limit_prev;
	rc = c->ops->set_cc_limit(c->ctx, ma ? ma : back);
	if (rc) {
		uc120_log(c, "input current limit not set: %d\n", rc);
		return;		/* try again at the next step */
	}
	uc120_log(c, ma ? "input current limit %d mA (Rp %d)\n" :
		  "input current limit as without Type-C (was %d, Rp %d)\n",
		  ma ? ma : c->limit_ma, c->rp);
	c->limit_ma = ma;
}

/* ---- attach and detach ---- */

/* forget the partner; everything that powers it goes off first */
static void uc120_forget(struct uc120_core *c)
{
	uc120_source_off(c);
	uc120_host_stop(c);
	if (c->ops->mux_off)
		c->ops->mux_off(c->ctx);
	uc120_pd_reset(c);
	c->state = ST_DETACHED;
	c->ev_attach = 0;
	c->ev_detach = false;
	c->ev_rp = false;
	uc120_apply_limit(c);
}

static void uc120_detach(struct uc120_core *c)
{
	uc120_forget(c);
	c->blocked = false;
	/*
	 * With a boost that would not switch off, keep presenting Rp: a
	 * charger plugged in now must not drive VBUS against it.
	 */
	if (c->off_failed)
		return;
	uc120_set_ctrl(c, CTRL_UNATTACHED, CTRL_PD_EN);
	uc120_set_role(c, 0, ROLE_SOURCE | ROLE_DFP | ROLE_VCONN |
		       ROLE_VBUS_IN);
	uc120_log(c, "detached\n");
}

/*
 * No register of the PHY is known to say "a sink is still there", so a lost
 * detach event would leave VBUS on a bare connector. While we are the source
 * the partner shows itself by a USB device on our port: when that stays away
 * for UC120_USB_GONE_MS, or none shows up for source_recheck_s, VBUS goes
 * off and the PHY has to report the sink again.
 */
static void uc120_source_presence(struct uc120_core *c)
{
	u32 now;

	if (c->state != ST_SOURCE || !c->vbus_on || c->off_failed ||
	    c->pd.swapping)
		return;
	now = c->ops->now_ms(c->ctx);
	if (c->ops->usb_devices(c->ctx) > 0) {
		c->usb_seen = true;
		c->usb_gone = false;
		return;
	}
	if (c->usb_seen) {
		if (!c->usb_gone) {
			c->usb_gone = true;
			c->usb_gone_at = now;
		}
		if ((u32)(now - c->usb_gone_at) < UC120_USB_GONE_MS)
			return;
	} else if (!c->p->source_recheck_s ||
		   (u32)(now - c->verified) / 1000 < c->p->source_recheck_s) {
		return;
	}
	uc120_log(c, "%s: checking the sink is still there\n",
		  c->usb_seen ? "USB device gone" : "no USB device");
	uc120_detach(c);
}

static void uc120_attach_sink(struct uc120_core *c)
{
	uc120_source_off(c);
	uc120_pd_reset(c);	/* data role UFP until a DR_Swap */
	c->state = ST_SINK;
	uc120_set_ctrl(c, 0, CTRL_UNATTACHED);
	uc120_log(c, "source attached on CC%d, Rp %d%s\n", c->orient, c->rp,
		  uc120_mode(c) < UC120_MODE_CURRENT ? " (log only)" : "");
	if (uc120_mode(c) >= UC120_MODE_PD)
		uc120_pd_sink_attach(c);
}

/*
 * The FPGA cannot see VBUS. As the Windows driver does on the PMIC USBIN
 * interrupts, tell it when an external source powers VBUS (needed for the
 * sink attach), and treat VBUS going away as the sink detach.
 */
static void uc120_vbus_in(struct uc120_core *c)
{
	int present;

	if (c->vbus_on || c->state == ST_SOURCE)
		return;
	present = c->ops->usb_present(c->ctx);
	if (present < 0 || present == !!(c->role & ROLE_VBUS_IN))
		return;
	/* power role swap: the charger has not seen the new VBUS yet */
	if (!present && c->pd.vbus_grace &&
	    (u32)(c->ops->now_ms(c->ctx) - c->pd.vbus_grace_at) <
			UC120_GRACE_MS)
		return;
	uc120_log(c, "external VBUS %s\n", present ? "on" : "off");
	if (present) {
		uc120_set_role(c, ROLE_VBUS_IN, 0);
	} else {
		uc120_set_role(c, 0, ROLE_VBUS_IN);
		if (c->state == ST_SINK)
			c->ev_detach = true;
	}
}

static void uc120_handle(struct uc120_core *c)
{
	int ev;

	if (c->ev_detach) {
		/* a new attach may already be waiting behind it */
		ev = c->ev_attach;
		if (c->state != ST_DETACHED || c->blocked)
			uc120_detach(c);
		c->ev_detach = false;
		c->ev_attach = ev;
	}
	ev = c->ev_attach;
	c->ev_attach = 0;
	switch (ev) {
	case TC_DFP_UFP:
	case TC_DFP_CABLE_UFP:
		if (c->state == ST_DETACHED)
			uc120_source_attach(c, ev == TC_DFP_CABLE_UFP);
		break;
	case TC_UFP_DFP:
		/* partner turned into a source without a detach */
		if (c->state == ST_SOURCE) {
			uc120_detach(c);
			c->ev_attach = ev;
		} else if (c->state == ST_DETACHED) {
			uc120_attach_sink(c);
		}
		break;
	}
	if (c->ev_rp) {
		c->ev_rp = false;
		if (c->state == ST_SINK)
			uc120_log(c, "Rp changed to %d\n", c->rp);
	}
}

/* ---- PHY init ---- */

static void uc120_dump(struct uc120_core *c, const char *when)
{
	int s1 = uc120_rd(c, UC120_STATUS), mask = uc120_rd(c, UC120_INT_MASK);
	int ctrl = uc120_rd(c, UC120_CTRL), role = uc120_rd(c, UC120_ROLE);
	int conn = uc120_rd(c, UC120_CONN);

	uc120_log(c, "%s: status %02x mask %02x ctrl %02x role %02x conn %02x\n",
		  when, s1 & 0xff, mask & 0xff, ctrl & 0xff, role & 0xff,
		  conn & 0xff);
}

/* the sequence of the Windows ice5lp_2k.sys */
static int uc120_hw_init(struct uc120_core *c)
{
	static const u8 calreg[10] = { 18, 19, 20, 21, 26, 22, 23, 24, 25, 27 };
	int i, v;

	c->io_err = false;
	c->calibrated = c->p->cal_count == sizeof(c->p->cal);
	c->cal_warned = false;
	uc120_wr(c, UC120_CTRL, CTRL_BASE);
	uc120_wr(c, UC120_ROLE, ROLE_RESET | ROLE_FIXED);
	uc120_wr(c, UC120_CFG13, 0x02);
	for (i = 0; i < 10; i++)
		uc120_wr(c, calreg[i], c->p->cal[i]);
	uc120_wr(c, UC120_INT, 0xff);
	uc120_wr(c, UC120_INT_MASK, 0xff);
	c->ctrl = CTRL_BASE | CTRL_IRQ_EN;
	uc120_wr(c, UC120_CTRL, c->ctrl);
	c->role = ROLE_FIXED;
	uc120_wr(c, UC120_ROLE, c->role);
	v = uc120_rd_role(c);
	if (v < 0 || c->io_err)
		return -ENODEV;
	c->role = v;
	return 0;
}

/* something is wrong: drop everything and start over */
static void uc120_fail(struct uc120_core *c)
{
	bool sourced = c->vbus_on || c->state == ST_SOURCE;

	c->hw_ok = false;
	c->hw_tries = 0;
	c->role = 0;	/* what was written no longer says anything */
	uc120_forget(c);
	c->io_err = false;
	if (sourced && ++c->source_faults >= UC120_SOURCE_FAULTS)
		uc120_log(c, "%d faults while source: no more VBUS until mode 0\n",
			  c->source_faults);
}

/* mode 1: look, do not write. Registers with read side effects stay alone. */
static int uc120_passive(struct uc120_core *c)
{
	int ctrl = uc120_rd(c, UC120_CTRL), role = uc120_rd(c, UC120_ROLE);
	int conn = uc120_rd(c, UC120_CONN);

	if (!c->io_err && (ctrl != c->ctrl || role != c->role ||
			   conn != c->seen_conn)) {
		c->ctrl = ctrl;
		c->role = role;
		c->seen_conn = conn;
		uc120_dump(c, "read only");
	}
	c->io_err = false;
	return 1000;
}

/* ---- main step ---- */

static int uc120_start(struct uc120_core *c)
{
	int rc = c->ops->power(c->ctx, true);

	if (rc) {
		uc120_log(c, "no PHY clock: %d\n", rc);
		return rc;
	}
	c->active = true;
	c->hw_ok = false;
	c->hw_tries = 0;
	c->io_err = false;
	c->state = ST_DETACHED;
	c->ctrl = 0;
	c->role = 0;
	c->seen_conn = 0;
	c->dumped = false;
	return 0;
}

void uc120_core_stop(struct uc120_core *c, const char *why)
{
	if (!c->active)
		return;
	uc120_log(c, "stop: %s\n", why);
	uc120_source_off(c);
	uc120_host_stop(c);
	if (c->ops->mux_off)
		c->ops->mux_off(c->ctx);
	uc120_pd_reset(c);
	c->state = ST_DETACHED;
	uc120_apply_limit(c);
	if (c->hw_ok) {
		/* Rp stays beside a boost that would not switch off */
		uc120_set_role(c, 0, c->vbus_on ? ROLE_VCONN :
			       ROLE_SOURCE | ROLE_DFP | ROLE_VCONN);
		uc120_set_ctrl(c, CTRL_UNATTACHED, CTRL_PD_EN | CTRL_IRQ_EN);
	}
	c->hw_ok = false;
	c->io_err = false;
	c->ev_attach = 0;
	c->ev_detach = false;
	c->active = false;
	c->ops->power(c->ctx, false);
}

int uc120_core_step(struct uc120_core *c)
{
	int i;

	if (c->suspended)
		return 1000;
	c->step_start = c->ops->now_ms(c->ctx);
	c->step_msgs = 0;
	if (uc120_mode(c) == UC120_MODE_OFF) {
		uc120_core_stop(c, "mode 0");
		c->source_faults = 0;
		c->blocked = false;
		return 0;
	}
	if (!c->active && uc120_start(c))
		return 2000;
	/* the mode may have been lowered under a partner */
	if (uc120_mode(c) < UC120_MODE_HOST &&
	    (c->vbus_on || c->state == ST_SOURCE || c->host_on)) {
		if (c->state == ST_SOURCE)
			uc120_detach(c);
		uc120_source_off(c);
		uc120_host_stop(c);
	}
	if (uc120_mode(c) < UC120_MODE_PD && c->pd.on) {
		uc120_host_stop(c);
		uc120_pd_reset(c);
		uc120_set_ctrl(c, 0, CTRL_PD_EN);
		if (c->state == ST_SOURCE)
			c->pd.dfp = true;
		else
			uc120_set_role(c, 0, ROLE_DFP);
	}
	if (!c->dumped) {
		uc120_dump(c, "as found");
		c->dumped = true;
		c->io_err = false;
	}
	if (!uc120_writes(c)) {
		if (c->hw_ok) {		/* monitor_init taken back */
			uc120_core_stop(c, "read only from now");
			return 100;
		}
		return uc120_passive(c);
	}
	if (!c->hw_ok && c->vbus_on) {
		/* the init writes Rd: not before the boost is off */
		uc120_vbus_drop(c);
		if (c->vbus_on)
			return 500;
	}
	if (!c->hw_ok) {
		if (c->hw_tries >= UC120_HW_TRIES)
			return 0;	/* until mode 0 or resume */
		c->hw_tries++;
		if (uc120_hw_init(c)) {
			c->io_err = false;
			if (c->hw_tries >= UC120_HW_TRIES)
				uc120_log(c, "PHY does not answer, giving up\n");
			return 2000;
		}
		c->hw_ok = true;
		uc120_log(c, "PHY initialised (try %d), mode %u\n",
			  c->hw_tries, uc120_mode(c));
	}

	/* every step: does the PHY still answer as we left it? */
	i = uc120_rd_role(c);
	if (i >= 0)
		c->role = i;
	if (c->io_err)
		goto fail;
	if (c->refresh) {
		c->refresh = false;
		i = uc120_rd(c, UC120_CONN);
		if (i >= 0 && c->state == ST_SINK)
			c->rp = (i >> 4) & 3;
	}
	uc120_source_check(c);
	uc120_vbus_in(c);
	uc120_poll(c);
	for (i = 0; i < 8 && !c->io_err &&
	     (c->ev_detach || c->ev_attach || c->ev_rp); i++) {
		uc120_handle(c);
		uc120_poll(c);
	}
	if (!c->io_err)
		uc120_pd_run(c);
	if (!c->io_err && c->pd.on && uc120_pd_spent(c)) {
		uc120_log(c, "PD partner does not stop talking: PD off\n");
		uc120_pd_off(c);
	}
	if (c->io_err)
		goto fail;
	uc120_source_presence(c);
	uc120_apply_limit(c);
	uc120_host_update(c);
	if (c->vbus_on) {
		/* not for a boost that would not switch off */
		if (!c->off_failed)
			c->ops->watchdog(c->ctx, true);
		return 100;
	}
	if (c->pd.dr_ask)
		return 100;
	return c->state == ST_DETACHED ? 1000 : 500;

fail:
	uc120_fail(c);
	return 2000;
}

/*
 * Suspend keeps the PHY as it is (a re-init would drop Rd and the source
 * would cut VBUS), but nothing stays powered by us and the input current is
 * the one without this driver: nobody watches the CC pins until resume.
 */
void uc120_core_suspend(struct uc120_core *c)
{
	if (c->suspended)
		return;
	c->suspended = true;
	if (!c->active || !c->hw_ok)
		return;
	if (c->state == ST_SOURCE || c->vbus_on || c->host_on) {
		bool blocked = c->blocked;

		uc120_detach(c);
		c->blocked = blocked;	/* a fault is not slept off */
	} else {
		uc120_apply_limit(c);
	}
	c->io_err = false;
}

void uc120_core_resume(struct uc120_core *c)
{
	if (!c->suspended)
		return;
	c->suspended = false;
	c->refresh = true;
}

void uc120_core_init(struct uc120_core *c, const struct uc120_ops *ops,
		     void *ctx, const struct uc120_params *p)
{
	memset(c, 0, sizeof(*c));
	c->ops = ops;
	c->ctx = ctx;
	c->p = p;
	c->orient = 1;
	c->host_ma = -1;
}

int uc120_core_status(struct uc120_core *c, char *buf, int len)
{
	return scnprintf(buf, len,
		"mode=%u phy=%s cal=%d state=%s cc=CC%d rp=%d role=%02x ctrl=%02x vbus=%d vconn=%d host=%d limit_ma=%d pd=%d contract=%d sink_ma=%d data=%s faults=%d blocked=%d\n",
		c->p->mode, !c->active ? "off" : c->hw_ok ? "ok" : "no-init",
		c->calibrated, state_names[c->state], c->orient, c->rp,
		c->role, c->ctrl,
		c->vbus_on, c->vconn_on, c->host_on, c->limit_ma, c->pd.on,
		c->pd.contract, c->pd.sink_ma, c->pd.dfp ? "dfp" : "ufp",
		c->source_faults, c->blocked);
}
