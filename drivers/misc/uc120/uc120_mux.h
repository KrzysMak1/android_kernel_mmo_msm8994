/* SPDX-License-Identifier: GPL-2.0 */
/* NOT 1:1 with Windows. Break before make, USB only. Called under uc->lock. */
struct uc120_mux {
	int pol, amsel, en;
	bool ready, dirty, fault;
	int orient;
};

static void uc120_mux_off(struct uc120_mux *m)
{
	m->orient = 0;
	/* One immediate retry, including when there is no next thread step. */
	if (m->dirty && (!gpio_direction_output(m->en, 0) ||
			 !gpio_direction_output(m->en, 0)))
		m->dirty = false;
}

static int uc120_mux_write(struct uc120_mux *m, int gpio, int value)
{
	int ret = gpio_direction_output(gpio, value);

	if (ret)
		m->fault = true;
	return ret;
}

static void uc120_mux_update(struct uc120_mux *m, struct uc120_core *c,
			     bool allow, bool (*pending)(void *ctx))
{
	unsigned int mode = uc120_mode(c);
	bool host = c->pd.dfp;
	int cc = c->orient;

	if (!m->ready || m->fault || !allow || mode < UC120_MODE_CURRENT ||
	    !c->active || !c->hw_ok || c->suspended || c->abort ||
	    c->io_err || c->blocked || c->off_failed || c->ev_detach ||
	    c->ev_attach || c->pd.swapping || c->pd.swap_failed ||
	    (cc != 1 && cc != 2) || host != c->host_on ||
	    (host && mode < UC120_MODE_HOST) ||
	    (c->state != ST_SINK &&
	     !(host && c->state == ST_SOURCE && c->vbus_on))) {
		uc120_mux_off(m);
		return;
	}
	if (m->orient == cc)
		return;

	/* Use the error-returning GPIO operation, even for an output. */
	m->dirty = true;
	m->orient = 0;
	if (uc120_mux_write(m, m->en, 0) || pending(c->ctx) ||
	    uc120_mux_write(m, m->pol, cc == 2) || pending(c->ctx) ||
	    uc120_mux_write(m, m->amsel, 1) || pending(c->ctx) ||
	    uc120_mux_write(m, m->en, 1) || pending(c->ctx)) {
		uc120_mux_off(m);
		return;
	}
	m->orient = cc;
}
