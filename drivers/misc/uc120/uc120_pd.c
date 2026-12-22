/*
 * UC120: USB Power Delivery 2.0 (mode 4): a 5 V contract in both power
 * roles, data role swap and power role swap towards sink.
 *
 * What this never does: ask for or offer anything but 5 V, become the power
 * source by a swap, send a hard reset (a tester's UC120 stopped answering
 * after those), or answer a VDM (no alternate modes: no DisplayPort here).
 */

#include "uc120_core.h"

#define uc120_log(c, ...)	((c)->ops->log((c)->ctx, __VA_ARGS__))

#define PD_CTRL_GOTOMIN		2
#define PD_CTRL_ACCEPT		3
#define PD_CTRL_REJECT		4
#define PD_CTRL_PS_RDY		6
#define PD_CTRL_GET_SRC_CAP	7
#define PD_CTRL_GET_SINK_CAP	8
#define PD_CTRL_DR_SWAP		9
#define PD_CTRL_PR_SWAP		10
#define PD_CTRL_VCONN_SWAP	11
#define PD_CTRL_WAIT		12
#define PD_CTRL_SOFT_RESET	13
#define PD_CTRL_NOT_SUPPORTED	16
#define PD_DATA_SRC_CAP		1
#define PD_DATA_REQUEST		2
#define PD_DATA_SINK_CAP	4
#define PD_DATA_VDM		15
/* fixed 5 V 500 mA: dual role, USB suspend, USB comm, data role swap */
#define PD_SRC_PDO		0x36019032
/* fixed 5 V 1.5 A, the input current ceiling */
#define PD_SNK_PDO		0x26019096
#define PD_PDO_EXT_POWER	BIT(27)

#define PD_SRC_CAP_TRIES	25
#define PD_SWAP_HOLDOFF_MS	30000

/* object 1, and no more current than the 500 mA it offers */
static bool uc120_request_ok(u32 rdo)
{
	int offered = PD_SRC_PDO & 0x3ff;
	int operating = (rdo >> 10) & 0x3ff, peak = rdo & 0x3ff;

	/* bit 26, capability mismatch: the maximum then says what it wants */
	return ((rdo >> 28) & 7) == 1 && operating <= offered &&
	       (peak <= offered || (rdo & BIT(26)));
}

static int msg_hdr(const struct uc120_msg *m)
{
	return m->b[0] | m->b[1] << 8;
}

static int msg_ndo(const struct uc120_msg *m)
{
	int nd = (msg_hdr(m) >> 12) & 7, have = (m->len - 2) / 4;

	return nd < have ? nd : have;
}

static u32 msg_do(const struct uc120_msg *m, int i)
{
	const u8 *d = m->b + 2 + 4 * i;

	return d[0] | d[1] << 8 | d[2] << 16 | (u32)d[3] << 24;
}

static bool msg_is(const struct uc120_msg *m, int type, bool data)
{
	return (msg_hdr(m) & 0xf) == type && (msg_ndo(m) > 0) == data;
}

void uc120_pd_reset(struct uc120_core *c)
{
	bool failed = c->pd.swap_failed;
	u32 at = c->pd.swap_failed_at;

	memset(&c->pd, 0, sizeof(c->pd));
	c->pd.swap_failed = failed;
	c->pd.swap_failed_at = at;
}

/* from uc120_poll(): a message is waiting in the RX FIFO */
void uc120_pd_rx(struct uc120_core *c, int len)
{
	struct uc120_msg *m = &c->pd.q[c->pd.qt % UC120_MSG_Q];

	if (c->pd.qt - c->pd.qh >= UC120_MSG_Q)
		return;
	memset(c->tx, 0, len + 2);
	c->tx[0] = UC120_RX_FIFO << 3;
	if (uc120_xfer(c, len + 2))
		return;
	memcpy(m->b, c->rx + 2, len);
	m->len = len;
	c->pd.qt++;
}

bool uc120_pd_spent(struct uc120_core *c)
{
	return c->step_msgs > UC120_PD_STEP_MSGS ||
	       (u32)(c->ops->now_ms(c->ctx) - c->step_start) >=
			UC120_PD_STEP_MS;
}

/* no more messages with this partner; what was agreed stays */
void uc120_pd_off(struct uc120_core *c)
{
	c->pd.on = false;
	c->pd.dr_ask = false;
	c->pd.qh = c->pd.qt;
	uc120_set_ctrl(c, 0, CTRL_PD_EN);
}

/*
 * Called inside every wait: a negotiation takes seconds, VBUS stays
 * watched meanwhile. False when it is pointless to go on.
 */
static bool uc120_pd_alive(struct uc120_core *c)
{
	/* a dead PHY reads "no events": ask it something with an answer */
	if (!c->io_err)
		uc120_rd_role(c);
	uc120_source_check(c);
	if (c->vbus_on && !c->off_failed)
		c->ops->watchdog(c->ctx, true);
	return !(c->abort || uc120_mode(c) < UC120_MODE_PD ||
		 uc120_pd_spent(c) ||
		 c->io_err || c->ev_detach || c->pd.hard_reset_rx ||
		 c->ev_attach == TC_UFP_DFP ||
		 (c->state == ST_SOURCE && !c->vbus_on));
}

static int uc120_send(struct uc120_core *c, u16 hdr, const u32 *dos, int nd)
{
	int len = 2 + 4 * nd, i, try;
	u32 start;

	/* PD 2.0, our data role (bit 5) and power role (bit 8) */
	hdr |= 0x0040 | (c->pd.dfp ? 0x0020 : 0) |
	       (c->state == ST_SOURCE ? 0x0100 : 0) |
	       (c->pd.tx_id << 9) | (nd << 12);
	for (try = 0; try < 3; try++) {
		c->pd.tx_status = -1;
		c->tx[0] = UC120_TX_FIFO << 3 | 1;
		c->tx[1] = hdr;
		c->tx[2] = hdr >> 8;
		for (i = 0; i < nd; i++) {
			c->tx[3 + 4 * i] = dos[i];
			c->tx[4 + 4 * i] = dos[i] >> 8;
			c->tx[5 + 4 * i] = dos[i] >> 16;
			c->tx[6 + 4 * i] = dos[i] >> 24;
		}
		if (uc120_xfer(c, len + 1) || uc120_wr(c, UC120_TX_CMD, len))
			return -EIO;
		start = c->ops->now_ms(c->ctx);
		while (c->pd.tx_status < 0 && !c->io_err &&
		       (u32)(c->ops->now_ms(c->ctx) - start) < 25) {
			c->ops->delay_us(c->ctx, 300);
			uc120_poll(c);
		}
		if (!c->pd.tx_status)
			break;
	}
	if (c->pd.tx_status)
		return -EIO;
	c->pd.tx_id = (c->pd.tx_id + 1) & 7;
	return 0;
}

static int uc120_recv(struct uc120_core *c, struct uc120_msg *m, int ms)
{
	u32 start = c->ops->now_ms(c->ctx);

	for (;;) {
		if (!uc120_pd_alive(c))
			return -ENODEV;
		if (c->pd.qh != c->pd.qt) {
			*m = c->pd.q[c->pd.qh % UC120_MSG_Q];
			c->pd.qh++;
			c->step_msgs++;
			return 1;
		}
		if ((u32)(c->ops->now_ms(c->ctx) - start) >= (u32)ms)
			return 0;
		c->ops->delay_us(c->ctx, 500);
		uc120_poll(c);
	}
}

/*
 * The message of that kind within ms altogether, others are skipped: however
 * much the partner sends, the deadline does not move.
 */
static int uc120_wait_msg(struct uc120_core *c, struct uc120_msg *m, int type,
			  bool data, int ms)
{
	u32 start = c->ops->now_ms(c->ctx);
	int left, rc;

	for (;;) {
		left = ms - (int)(u32)(c->ops->now_ms(c->ctx) - start);
		if (left <= 0)
			return 0;
		rc = uc120_recv(c, m, left);
		if (rc <= 0 || msg_is(m, type, data))
			return rc;
	}
}

/* the next control message within ms; data messages are skipped */
static int uc120_wait_ctrl(struct uc120_core *c, struct uc120_msg *m, int ms)
{
	u32 start = c->ops->now_ms(c->ctx);
	int left, rc;

	for (;;) {
		left = ms - (int)(u32)(c->ops->now_ms(c->ctx) - start);
		if (left <= 0)
			return 0;
		rc = uc120_recv(c, m, left);
		if (rc <= 0 || !msg_ndo(m))
			return rc;
	}
}

/* data role DFP: we are the USB host, VBUS ours or the partner's */
static void uc120_become_dfp(struct uc120_core *c)
{
	uc120_set_role(c, ROLE_DFP, 0);
	if (c->io_err)
		return;
	c->pd.dfp = true;
	uc120_log(c, "data role DFP\n");
	uc120_host_update(c);
}

/*
 * From power source to sink, the partner powers VBUS. Our boost goes off
 * first and VBUS has to fall to vSafe0V before we change to Rd.
 */
static void uc120_pr_swap_to_sink(struct uc120_core *c, bool asked)
{
	struct uc120_msg m;
	int i, uv, rc = -EIO;

	if (!asked && uc120_send(c, PD_CTRL_ACCEPT, NULL, 0))
		return;
	c->ops->sleep_ms(c->ctx, 30);		/* tSrcTransition */
	uc120_source_off(c);
	if (c->vbus_on)
		return;				/* it would not go off */
	c->pd.swapping = true;
	for (i = 0; ; i++) {
		uv = c->ops->vbus_uv(c->ctx);
		if (uv >= 0 && uv < UC120_VSAFE0V_UV)
			break;
		if (i == 50)
			goto fail;
		c->ops->sleep_ms(c->ctx, 10);
	}
	uc120_set_role(c, 0, ROLE_SOURCE);	/* Rd */
	uc120_set_role(c, ROLE_VBUS_IN, 0);
	if (c->io_err)
		goto fail;
	c->state = ST_SINK;
	c->pd.contract = false;
	c->pd.sink_ma = 0;
	c->pd.vbus_grace = true;
	c->pd.vbus_grace_at = c->ops->now_ms(c->ctx);
	if (uc120_send(c, PD_CTRL_PS_RDY, NULL, 0))
		goto fail;
	rc = uc120_wait_msg(c, &m, PD_CTRL_PS_RDY, false, 600); /* tPSSourceOn */
	if (rc > 0) {
		uc120_log(c, "power role swap done, now sink\n");
		goto out;
	}
fail:
	/* without VBUS from the partner, uc120_vbus_in() detaches us */
	uc120_log(c, "power role swap failed (%d)\n", rc);
	c->pd.swap_failed = true;
	c->pd.swap_failed_at = c->ops->now_ms(c->ctx);
	if (c->state == ST_SOURCE)
		c->ev_detach = true;
out:
	/* the PHY reports the Rp/Rd change as detach and attach */
	c->ops->sleep_ms(c->ctx, 20);
	uc120_poll(c);
	c->pd.swapping = false;
}

static bool uc120_swap_allowed(struct uc120_core *c)
{
	return c->p->pr_swap && c->state == ST_SOURCE && c->pd.contract &&
	       (!c->pd.swap_failed ||
		(u32)(c->ops->now_ms(c->ctx) - c->pd.swap_failed_at) >
			PD_SWAP_HOLDOFF_MS);
}

/* Source_Capabilities as sink: ask for object 1, always 5 V */
static void uc120_sink_request(struct uc120_core *c, struct uc120_msg *caps)
{
	struct uc120_msg m;
	u32 pdo = msg_do(caps, 0), rdo;
	int ma = (pdo & 0x3ff) * 10, rc = 0, i;

	/* a fixed supply at 100 * 50 mV, anything else is not PD */
	if ((pdo >> 30) || ((pdo >> 10) & 0x3ff) != 100) {
		uc120_log(c, "source offers no 5 V: %08x\n", pdo);
		return;
	}
	if (ma > uc120_max_ma(c))
		ma = uc120_max_ma(c);
	/* object 1, USB communications capable, no USB suspend */
	rdo = 1 << 28 | BIT(25) | BIT(24) | (ma / 10) << 10 | ma / 10;
	for (i = 0; i < 3; i++) {
		if (uc120_send(c, PD_DATA_REQUEST, &rdo, 1))
			return;
		rc = uc120_wait_ctrl(c, &m, 100);
		if (rc <= 0 || !msg_is(&m, PD_CTRL_WAIT, false))
			break;
		c->ops->sleep_ms(c->ctx, 100);
	}
	if (rc <= 0 || !msg_is(&m, PD_CTRL_ACCEPT, false)) {
		uc120_log(c, "PD request %08x not accepted (%d)\n", rdo, rc);
		return;
	}
	rc = uc120_wait_msg(c, &m, PD_CTRL_PS_RDY, false, 600);
	if (rc <= 0) {
		uc120_log(c, "no PS_RDY after the request (%d)\n", rc);
		return;
	}
	c->pd.sink_ma = ma;
	c->pd.contract = true;
	uc120_apply_limit(c);
	uc120_log(c, "PD sink contract 5 V %d mA, source %08x\n", ma, pdo);

	/*
	 * Give the dock time to swap by itself, then ask: from
	 * uc120_pd_run(), this function is called from the message handler.
	 */
	if (!c->pd.dfp && c->p->dr_swap && !c->pd.dr_asked) {
		c->pd.dr_asked = true;
		c->pd.dr_ask = true;
		c->pd.dr_at = c->ops->now_ms(c->ctx);
	}
}

static void uc120_ask_dr_swap(struct uc120_core *c)
{
	struct uc120_msg m;
	int rc;

	if (c->pd.dfp || c->state != ST_SINK || !c->pd.contract ||
	    !uc120_pd_alive(c) || uc120_send(c, PD_CTRL_DR_SWAP, NULL, 0))
		return;
	rc = uc120_wait_ctrl(c, &m, 100);
	if (rc > 0 && msg_is(&m, PD_CTRL_ACCEPT, false))
		uc120_become_dfp(c);
	else
		uc120_log(c, "DR_Swap refused (%d)\n", rc);
}

/* messages while PD is on */
static void uc120_handle_msg(struct uc120_core *c, struct uc120_msg *m)
{
	bool source = c->state == ST_SOURCE;
	u32 pdo;

	if (msg_is(m, PD_CTRL_SOFT_RESET, false)) {
		c->pd.tx_id = 0;
		uc120_send(c, PD_CTRL_ACCEPT, NULL, 0);
	} else if (msg_is(m, PD_DATA_SRC_CAP, true) && !source) {
		uc120_sink_request(c, m);
	} else if (msg_is(m, PD_CTRL_GET_SRC_CAP, false)) {
		pdo = PD_SRC_PDO;
		uc120_send(c, PD_DATA_SRC_CAP, &pdo, 1);
	} else if (msg_is(m, PD_CTRL_GET_SINK_CAP, false)) {
		pdo = PD_SNK_PDO;
		uc120_send(c, PD_DATA_SINK_CAP, &pdo, 1);
	} else if (msg_is(m, PD_DATA_REQUEST, true) && source) {
		if (!uc120_request_ok(msg_do(m, 0))) {
			uc120_send(c, PD_CTRL_REJECT, NULL, 0);
			return;
		}
		uc120_send(c, PD_CTRL_ACCEPT, NULL, 0);
		c->ops->sleep_ms(c->ctx, 30);
		uc120_send(c, PD_CTRL_PS_RDY, NULL, 0);
	} else if (msg_is(m, PD_CTRL_DR_SWAP, false) && !c->pd.dfp &&
		   !source) {
		uc120_log(c, "DR_Swap from the partner, accepted\n");
		if (!uc120_send(c, PD_CTRL_ACCEPT, NULL, 0))
			uc120_become_dfp(c);
	} else if (msg_is(m, PD_CTRL_PR_SWAP, false) && uc120_swap_allowed(c)) {
		uc120_pr_swap_to_sink(c, false);
	} else if (msg_is(m, PD_CTRL_DR_SWAP, false) ||
		   msg_is(m, PD_CTRL_PR_SWAP, false) ||
		   msg_is(m, PD_CTRL_VCONN_SWAP, false) ||
		   (msg_is(m, PD_CTRL_GOTOMIN, false) && source)) {
		uc120_log(c, "swap %d from the partner rejected\n",
			  msg_hdr(m) & 0xf);
		uc120_send(c, PD_CTRL_REJECT, NULL, 0);
	} else if (msg_is(m, PD_DATA_VDM, true) && (msg_do(m, 0) & BIT(15)) &&
		   !(msg_do(m, 0) & (3 << 6))) {
		/* structured VDM request: NAK, we have no modes */
		pdo = msg_do(m, 0) | 2 << 6;
		uc120_send(c, PD_DATA_VDM, &pdo, 1);
	}
}

/* a powered dock that attached as sink: ask it to supply us instead */
static void uc120_ask_pr_swap(struct uc120_core *c)
{
	struct uc120_msg m;
	u32 start, pdo;
	int left, rc;

	if (!c->p->ask_pr_swap || !uc120_swap_allowed(c) ||
	    uc120_send(c, PD_CTRL_GET_SRC_CAP, NULL, 0))
		return;
	start = c->ops->now_ms(c->ctx);
	for (;;) {
		left = 300 - (int)(u32)(c->ops->now_ms(c->ctx) - start);
		if (left <= 0)
			return;
		rc = uc120_recv(c, &m, left);
		if (rc <= 0 || c->state != ST_SOURCE)
			return;
		if (msg_is(&m, PD_DATA_SRC_CAP, true))
			break;
		if (msg_is(&m, PD_CTRL_REJECT, false) ||
		    (msg_hdr(&m) & 0x1f) == PD_CTRL_NOT_SUPPORTED)
			return;
		uc120_handle_msg(c, &m);
	}
	pdo = msg_do(&m, 0);
	uc120_log(c, "partner can source %08x\n", pdo);
	if (!(pdo & PD_PDO_EXT_POWER) ||
	    uc120_send(c, PD_CTRL_PR_SWAP, NULL, 0))
		return;
	rc = uc120_wait_ctrl(c, &m, 100);
	if (rc <= 0 || !msg_is(&m, PD_CTRL_ACCEPT, false)) {
		uc120_log(c, "PR_Swap refused (%d)\n", rc);
		return;
	}
	uc120_pr_swap_to_sink(c, true);
}

/* we supply VBUS: offer 5 V until the sink asks for it */
void uc120_pd_source(struct uc120_core *c)
{
	u32 pdo = PD_SRC_PDO;
	struct uc120_msg m;
	int i, rc;

	if (!c->vbus_on || c->state != ST_SOURCE)
		return;
	uc120_set_role(c, ROLE_SOURCE | ROLE_DFP, ROLE_VBUS_IN);
	uc120_set_ctrl(c, CTRL_PD_EN, 0);
	c->pd.on = true;
	c->ops->sleep_ms(c->ctx, 100);		/* VBUS ramp */
	for (i = 0; i < PD_SRC_CAP_TRIES; i++) {
		if (!uc120_pd_alive(c))
			return;
		c->pd.tx_id = 0;
		if (!uc120_send(c, PD_DATA_SRC_CAP, &pdo, 1))
			break;
		c->ops->sleep_ms(c->ctx, 150);
		uc120_poll(c);
	}
	if (i == PD_SRC_CAP_TRIES) {
		uc120_log(c, "no PD partner, USB only\n");
		return;
	}
	rc = uc120_wait_msg(c, &m, PD_DATA_REQUEST, true, 500);
	if (rc <= 0) {
		uc120_log(c, "no PD request (%d), USB only\n", rc);
		return;
	}
	if (!uc120_request_ok(msg_do(&m, 0))) {
		uc120_log(c, "PD request %08x rejected\n", msg_do(&m, 0));
		uc120_send(c, PD_CTRL_REJECT, NULL, 0);
		return;
	}
	if (uc120_send(c, PD_CTRL_ACCEPT, NULL, 0))
		return;
	c->ops->sleep_ms(c->ctx, 30);
	if (uc120_send(c, PD_CTRL_PS_RDY, NULL, 0))
		return;
	c->pd.contract = true;
	uc120_log(c, "PD contract 5 V, request %08x\n", msg_do(&m, 0));
	uc120_ask_pr_swap(c);
}

/* we are powered: listen for Source_Capabilities */
void uc120_pd_sink_attach(struct uc120_core *c)
{
	c->pd.on = true;
	uc120_set_ctrl(c, CTRL_PD_EN, 0);
}

static void uc120_pd_hard_reset(struct uc120_core *c)
{
	int resets = c->pd.hard_resets + 1;

	c->pd.hard_reset_rx = false;
	c->pd.contract = false;
	c->pd.sink_ma = 0;
	c->pd.tx_id = 0;
	c->pd.qh = c->pd.qt;
	if (c->state == ST_SINK) {
		/* the source takes VBUS away for a moment and starts over */
		c->pd.vbus_grace = true;
		c->pd.vbus_grace_at = c->ops->now_ms(c->ctx);
		uc120_host_stop(c);
		c->pd.dfp = false;
		c->pd.dr_asked = false;
		c->pd.dr_ask = false;
		uc120_set_role(c, 0, ROLE_DFP);
		uc120_apply_limit(c);
		return;
	}
	if (c->state != ST_SOURCE)
		return;
	/* as source: VBUS off for 660 ms, then all the checks again */
	uc120_host_stop(c);
	uc120_source_off(c);
	uc120_set_ctrl(c, 0, CTRL_PD_EN);
	c->pd.on = false;
	c->state = ST_DETACHED;
	c->pd.hard_resets = resets;
	if (resets > 3 || c->vbus_on) {
		uc120_log(c, "%d hard resets, no more VBUS\n", resets);
		c->blocked = true;
		uc120_source_release(c);
		return;
	}
	c->ops->sleep_ms(c->ctx, 660);
	uc120_source_attach(c, false);
	if (c->state != ST_SOURCE)
		uc120_source_release(c);	/* VBUS was refused */
}

void uc120_pd_run(struct uc120_core *c)
{
	struct uc120_msg m;
	int i;

	if (!c->pd.on)
		return;
	if (c->pd.hard_reset_rx) {
		uc120_pd_hard_reset(c);
		return;
	}
	for (i = 0; i < UC120_MSG_Q && c->pd.on && c->pd.qh != c->pd.qt; i++) {
		if (uc120_recv(c, &m, 0) <= 0)
			break;
		uc120_handle_msg(c, &m);
	}
	if (c->pd.on && c->pd.dr_ask &&
	    (u32)(c->ops->now_ms(c->ctx) - c->pd.dr_at) >= UC120_DR_SWAP_MS) {
		c->pd.dr_ask = false;
		uc120_ask_dr_swap(c);
	}
}
