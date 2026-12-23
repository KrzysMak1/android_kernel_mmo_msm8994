/*
 * How Windows charges the Lumia 950 (RM-1104, battery BV-T5E), as read from
 * qcbattmngr8994.sys and its registry on the phone itself. Decisions only, no
 * hardware: qpnp-smbcharger applies them, the host test includes this file.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2.
 */
#ifndef _QPNP_SMBCHARGER_WIN_H
#define _QPNP_SMBCHARGER_WIN_H

#ifdef __KERNEL__
#include <linux/kernel.h>
#include <linux/types.h>
#else
#include <limits.h>
#include <stdbool.h>
#endif

/* StepCharging, used in the standard temperature zone */
#define WIN_CC1_MV		4220
#define WIN_CC1_MA		2500
#define WIN_CC1_TERM_MA		(1600 + 20)	/* CV1 taper that ends step 1 */
#define WIN_CC1_DONE_MV		(WIN_CC1_MV - 50)
#define WIN_CC1_BACK_MV		(WIN_CC1_MV - 100)
#define WIN_CC2_MA		1600		/* up to the profile voltage */
/* Jeita: outside the standard zone */
#define WIN_JEITA_MA		500
#define WIN_JEITA_MV		4100
/* temperature, 0.1 C */
#define WIN_TEMP_COLD		0		/* SafeMinTemp: stop */
#define WIN_TEMP_COOL		160		/* TempZone1 */
#define WIN_TEMP_WARM		480		/* TempZone3 */
#define OUR_TEMP_WARM		450		/* stricter than Windows */
#define OUR_TEMP_HOT		550		/* stricter than Windows (600) */
#define WIN_TEMP_HYST		40		/* TempHyst */
/* input */
#define WIN_USB_ICL_MA		1500		/* BC1.2 wall charger */
#define WIN_TYPEC_ICL_MA	3000		/* Type-C Rp 3 A */
/* msm_therm in C for 3 A input; Windows has no such limit (not 1:1) */
#define WIN3A_SKIN_START	42
#define WIN3A_SKIN_STOP		45

enum win_zone {
	WIN_ZONE_NORMAL,
	WIN_ZONE_COOL,
	WIN_ZONE_WARM,
	WIN_ZONE_COLD,		/* no charging */
	WIN_ZONE_HOT,		/* no charging */
};

enum win_step {
	WIN_STEP_UNKNOWN,	/* limits of step 1 */
	WIN_STEP_CC1,
	WIN_STEP_CC2,
};

struct win_limits {
	int fcc_ma;
	int float_mv;		/* ceiling, the profile may be lower */
	bool stop;
};

/*
 * Leaving a zone towards the standard one takes WIN_TEMP_HYST past the
 * boundary. "cold" .. "hot" are the hardware JEITA flags; what they saw also
 * counts for the hysteresis.
 */
static inline int win_zone_next(int prev, int temp, int warm_temp,
				bool cold, bool cool, bool warm, bool hot)
{
	bool was_cold = prev == WIN_ZONE_COLD;
	bool was_hot = prev == WIN_ZONE_HOT;

	if (cold || temp <= WIN_TEMP_COLD ||
	    (was_cold && temp < WIN_TEMP_COLD + WIN_TEMP_HYST))
		return WIN_ZONE_COLD;
	if (hot || temp >= OUR_TEMP_HOT ||
	    (was_hot && temp > OUR_TEMP_HOT - WIN_TEMP_HYST))
		return WIN_ZONE_HOT;
	if (cool || temp <= WIN_TEMP_COOL ||
	    ((was_cold || prev == WIN_ZONE_COOL) &&
	     temp < WIN_TEMP_COOL + WIN_TEMP_HYST))
		return WIN_ZONE_COOL;
	if (warm || temp >= warm_temp ||
	    ((was_hot || prev == WIN_ZONE_WARM) &&
	     temp > warm_temp - WIN_TEMP_HYST))
		return WIN_ZONE_WARM;
	return WIN_ZONE_NORMAL;
}

/* ichg_ma: current into the battery, negative while it discharges */
static inline int win_step_next(int step, bool v_ok, int vbat_mv,
				bool i_ok, int ichg_ma)
{
	if (!v_ok)
		return step;
	if (step == WIN_STEP_UNKNOWN)
		return vbat_mv < WIN_CC1_DONE_MV ? WIN_STEP_CC1
						 : WIN_STEP_CC2;
	if (step == WIN_STEP_CC1) {
		if (vbat_mv >= WIN_CC1_DONE_MV && i_ok &&
		    ichg_ma <= WIN_CC1_TERM_MA)
			return WIN_STEP_CC2;
		return WIN_STEP_CC1;
	}
	return vbat_mv < WIN_CC1_BACK_MV ? WIN_STEP_CC1 : WIN_STEP_CC2;
}

/* temp_ok false: the temperature cannot be read, charge as outside */
static inline struct win_limits win_limits(bool temp_ok, int zone, int step)
{
	struct win_limits l = { WIN_JEITA_MA, WIN_JEITA_MV, false };

	if (zone == WIN_ZONE_COLD || zone == WIN_ZONE_HOT) {
		l.stop = true;
		return l;
	}
	if (!temp_ok || zone != WIN_ZONE_NORMAL)
		return l;
	if (step == WIN_STEP_CC2) {
		l.fcc_ma = WIN_CC2_MA;
		l.float_mv = INT_MAX;
	} else {
		l.fcc_ma = WIN_CC1_MA;
		l.float_mv = WIN_CC1_MV;
	}
	return l;
}

/*
 * May the input take more than 1.5 A? Only asked for, from a dedicated
 * charger that says 3 A on CC, with everything else at rest.
 */
static inline bool win_3a_allowed(bool asked, bool active, bool dcp,
				  int cc_ma, bool temp_ok, int zone,
				  bool skin_ok, int skin, bool weak,
				  int therm_level)
{
	return asked && dcp && cc_ma >= WIN_TYPEC_ICL_MA && temp_ok &&
	       zone == WIN_ZONE_NORMAL && skin_ok &&
	       skin < (active ? WIN3A_SKIN_STOP : WIN3A_SKIN_START) &&
	       !weak && therm_level <= 0;
}

#endif
