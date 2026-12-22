/*
 * UC120: VBUS, VCONN and the USB host role. Not built yet: a sink that
 * attaches is only reported.
 */

#include "uc120_core.h"

void uc120_source_attach(struct uc120_core *c, bool cable)
{
	c->ops->log(c->ctx, "sink attached on CC%d%s, no VBUS\n", c->orient,
		    cable ? ", Ra" : "");
}

void uc120_source_off(struct uc120_core *c) { }
void uc120_source_check(struct uc120_core *c) { }
void uc120_host_update(struct uc120_core *c) { }
void uc120_host_partner(struct uc120_core *c) { }
void uc120_host_stop(struct uc120_core *c) { }
void uc120_vbus_drop(struct uc120_core *c) { }
