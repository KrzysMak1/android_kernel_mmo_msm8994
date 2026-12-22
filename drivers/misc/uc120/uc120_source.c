/*
 * UC120: VBUS, VCONN and the USB host role.
 *
 * VBUS is switched here and nowhere else (the USB controller runs the host
 * without its boost). It is only enabled for a sink the PHY has just
 * reported, with the charger seeing no external power and USBIN measured
 * below vSafe0V, and it goes off on detach, on any doubt, and by the
 * watchdog of uc120_main.c if this code stops running.
 */

#include "uc120_core.h"

#define uc120_log(c, ...)	((c)->ops->log((c)->ctx, __VA_ARGS__))

/* how long a discharging VBUS may take before we give up on a sink */
#define UC120_DISCHARGE_MS	1000

/* why VBUS must stay off, NULL when it may be enabled */
static const char *uc120_vbus_refuse(struct uc120_core *c)
{
	int v;

	if (uc120_mode(c) < UC120_MODE_HOST || c->suspended)
		return "mode";
	if (c->vbus_on)
		return "boost still on";
	if (!c->hw_ok || c->io_err)
		return "PHY not trusted";
	if (c->blocked || c->source_faults >= UC120_SOURCE_FAULTS)
		return "blocked after a fault";
	/* a fresh answer: the PHY may have died since the event */
	v = uc120_rd_role(c);
	if (v < 0)
		return "PHY does not answer";
	if (v & ROLE_VBUS_IN)
		return "external VBUS reported to the PHY";
	v = c->ops->usb_present(c->ctx);
	if (v < 0)
		return "charger state unknown";
	if (v)
		return "charger sees external power";
	v = c->ops->vbus_uv(c->ctx);
	if (v < 0)
		return "USBIN voltage unknown";
	if (v >= UC120_VSAFE0V_UV)
		return "USBIN not at 0 V";
	return NULL;
}

/* boost off and nothing else: no SPI, so it works with a dead PHY */
/* the boost and, where it is used, the switch behind it */
void uc120_vbus_drop(struct uc120_core *c)
{
	int rc;

	if (!c->vbus_on && !c->switch_on)
		return;
	if (c->vbus_on) {
		rc = c->ops->vbus_set(c->ctx, false);
		if (rc) {
			/* retried every step, and left to the watchdog */
			uc120_log(c, "VBUS off failed: %d\n", rc);
			c->off_failed = true;
		} else {
			c->off_failed = false;
			c->vbus_on = false;
		}
	}
	/* also beside a boost that stays on: it cuts the connector off */
	if (c->switch_on && !c->ops->vbus_switch(c->ctx, false))
		c->switch_on = false;
	if (!c->vbus_on && !c->switch_on)
		c->ops->watchdog(c->ctx, false);
}

void uc120_source_off(struct uc120_core *c)
{
	uc120_vbus_drop(c);
	if (c->vconn_on) {
		if (!c->ops->vconn_supply(c->ctx, false))
			c->vconn_on = false;
		uc120_set_role(c, 0, ROLE_VCONN);
	}
}

/*
 * Not a source any more: give up Rp and look for partners again. Never
 * beside a boost that is still on: a charger plugged in would see no Rp
 * from us and drive VBUS against it.
 */
void uc120_source_release(struct uc120_core *c)
{
	if (c->vbus_on)
		return;
	uc120_set_ctrl(c, CTRL_UNATTACHED, CTRL_PD_EN);
	uc120_set_role(c, 0, ROLE_SOURCE | ROLE_DFP | ROLE_VCONN);
}

/* give up on a sink: everything off, look for partners again */
static void uc120_source_abort(struct uc120_core *c, const char *why)
{
	uc120_log(c, "no VBUS: %s\n", why);
	uc120_source_off(c);
	c->state = ST_DETACHED;
	c->pd.dfp = false;
	uc120_source_release(c);
}

static bool uc120_gone(struct uc120_core *c)
{
	uc120_poll(c);
	/* a dead PHY reads "no events": ask it something with an answer */
	if (!c->io_err)
		uc120_rd_role(c);
	return c->io_err || c->ev_detach || c->ev_attach == TC_UFP_DFP;
}

void uc120_source_attach(struct uc120_core *c, bool cable)
{
	const char *why;
	int ms, uv, v;

	uc120_log(c, "sink attached on CC%d%s%s\n", c->orient,
		  cable ? ", Ra" : "",
		  uc120_mode(c) < UC120_MODE_HOST ? " (log only)" : "");
	if (uc120_mode(c) < UC120_MODE_HOST)
		return;

	/* a replug: VBUS of the last session may still be discharging */
	for (ms = 0; ; ms += 100) {
		why = uc120_vbus_refuse(c);
		uv = c->ops->vbus_uv(c->ctx);
		if (!why || uv < UC120_VSAFE0V_UV || ms >= UC120_DISCHARGE_MS)
			break;
		c->ops->sleep_ms(c->ctx, 100);
		if (uc120_gone(c))
			return;
	}
	if (why) {
		uc120_log(c, "no VBUS: %s\n", why);
		return;
	}

	c->state = ST_SOURCE;
	c->pd.dfp = true;
	uc120_set_ctrl(c, 0, CTRL_UNATTACHED);
	uc120_set_role(c, ROLE_SOURCE | ROLE_DFP, 0);
	if (c->io_err)
		return;		/* uc120_fail() cleans up */

	if (c->p->vconn && cable) {
		if (c->ops->vconn_supply(c->ctx, true)) {
			uc120_source_abort(c, "VCONN supply");
			return;
		}
		c->vconn_on = true;
		uc120_set_role(c, ROLE_VCONN, 0);
	}
	c->ops->sleep_ms(c->ctx, 100);
	if (uc120_gone(c)) {
		if (!c->io_err)
			uc120_source_abort(c, "partner gone");
		return;
	}

	/* the last look before the boost */
	why = uc120_vbus_refuse(c);
	if (why) {
		uc120_source_abort(c, why);
		return;
	}
	c->ops->watchdog(c->ctx, true);
	/*
	 * Only now: the supply of the switch takes the charger input down,
	 * the look above would see less with it on.
	 */
	if (c->p->vbus_switch) {
		if (c->ops->vbus_switch(c->ctx, true)) {
			c->ops->watchdog(c->ctx, false);
			uc120_source_abort(c, "VBUS switch");
			return;
		}
		c->switch_on = true;
	}
	if (c->ops->vbus_set(c->ctx, true)) {
		c->ops->watchdog(c->ctx, false);
		uc120_source_abort(c, "OTG boost");
		return;
	}
	c->vbus_on = true;
	c->vbus_low = false;
	c->usb_seen = false;
	c->usb_gone = false;
	c->verified = c->ops->now_ms(c->ctx);
	c->ops->sleep_ms(c->ctx, 100);
	if (uc120_gone(c)) {
		uc120_vbus_drop(c);
		return;
	}
	v = c->ops->usb_present(c->ctx);
	uv = c->ops->vbus_uv(c->ctx);
	uc120_log(c, "VBUS enabled: %d uV on USBIN, usb present %d\n", uv, v);
	/* power that arrived while the boost came up */
	uc120_source_check(c);
	if (c->vbus_on && uc120_mode(c) >= UC120_MODE_PD)
		uc120_pd_source(c);
}

static bool uc120_vbus_collapsed(struct uc120_core *c, int uv)
{
	u32 now;

	if (uv >= UC120_VBUS_MIN_UV) {
		c->vbus_low = false;
		return false;
	}
	now = c->ops->now_ms(c->ctx);
	if (!c->vbus_low) {
		c->vbus_low = true;
		c->low_since = now;
	}
	return (u32)(now - c->low_since) >= UC120_VBUS_LOW_MS;
}

/* every step while we drive VBUS */
void uc120_source_check(struct uc120_core *c)
{
	const char *why = NULL;
	int v, uv;

	if (!c->vbus_on)
		return;
	if (c->off_failed) {
		uc120_vbus_drop(c);
		/* the PHY stayed source meanwhile, see uc120_detach() */
		if (c->state == ST_DETACHED && c->hw_ok)
			uc120_source_release(c);
		return;
	}
	v = c->ops->usb_present(c->ctx);
	uv = c->ops->vbus_uv(c->ctx);
	if (v < 0 || uv < 0)
		why = "charger or voltage unreadable";
	else if (uv > UC120_VBUS_MAX_UV)
		why = "overvoltage";
	else if (v && c->p->present_fault)
		/*
		 * Also what we would see if the charger counted our own
		 * boost as external power: unconfirmed, and there is no
		 * telling the two apart, so this errs towards off.
		 */
		why = "external power";
	else if (uc120_vbus_collapsed(c, uv))
		why = "VBUS not held up";
	if (!why)
		return;
	uc120_log(c, "VBUS off: %s (%d uV, usb present %d)\n", why, uv, v);
	uc120_vbus_drop(c);
	c->blocked = true;
	c->source_faults++;
	uc120_host_stop(c);
}

static void uc120_host_charge(struct uc120_core *c);

/* data role: host while DFP, on our VBUS or on the partner's (DR_Swap) */
void uc120_host_update(struct uc120_core *c)
{
	bool want = uc120_mode(c) >= UC120_MODE_HOST && !c->suspended &&
		    !c->pd.swapping &&
		    c->pd.dfp &&
		    ((c->state == ST_SOURCE && c->vbus_on) ||
		     c->state == ST_SINK);
	int rc;

	if (c->pd.swapping)
		return;		/* the xHCI and its devices stay up */
	if (!want) {
		uc120_host_stop(c);
		return;
	}
	if (!c->host_on) {
		rc = c->ops->set_host(c->ctx, true);
		if (rc) {
			uc120_log(c, "USB host not started: %d\n", rc);
			return;
		}
		c->host_on = true;
		uc120_log(c, "USB host\n");
	}
	uc120_host_charge(c);
}

/*
 * Host on the partner's VBUS (DR_Swap or PR_Swap with a powered dock): the
 * USB controller runs no charger detection as host, so nobody else tells
 * the charger what it may draw. The contract current, or the USB default.
 */
static void uc120_host_charge(struct uc120_core *c)
{
	int ma = -1;

	if (c->state == ST_SINK) {
		ma = c->pd.contract ? c->pd.sink_ma : 500;
		if (ma > uc120_max_ma(c))
			ma = uc120_max_ma(c);
	}
	if (ma == c->host_ma)
		return;
	if (c->ops->host_charge(c->ctx, ma))
		return;
	c->host_ma = ma;
	uc120_log(c, ma < 0 ? "charge current as before\n" :
		  "charging up to %d mA as host\n", ma);
}

void uc120_host_stop(struct uc120_core *c)
{
	int rc;

	if (c->host_ma >= 0 && !c->ops->host_charge(c->ctx, -1))
		c->host_ma = -1;
	if (!c->host_on)
		return;
	rc = c->ops->set_host(c->ctx, false);
	if (rc) {
		uc120_log(c, "USB host not stopped: %d\n", rc);
		return;
	}
	c->host_on = false;
	uc120_log(c, "USB host off\n");
}
