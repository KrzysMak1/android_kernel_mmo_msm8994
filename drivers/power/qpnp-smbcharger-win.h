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
#define WIN_DC_ICL_MA		700		/* Platform\DCInputCurrent & Thermal\IwlcMax */
/* msm_therm in C for 3 A input; Windows has no such limit (NOT 1:1 with Windows) */
#define WIN3A_SKIN_START	42
#define WIN3A_SKIN_STOP		45
/* Skin-temp Ibat throttle proxy for Windows TZ63 (46.8 C -> IbatTherm 500 mA) (NOT 1:1 with Windows) */
#define WIN_IBAT_THERM_MA	500		/* DSDT BTHM IbatTherm */
#define WIN_SKIN_IBAT_START	43		/* NOT 1:1 with Windows */
#define WIN_SKIN_IBAT_STOP	46		/* NOT 1:1 with Windows */

/* RechargeMode (SYSTEM-charging.txt, qcbattmngr FUN_00415534 / FUN_00414754) */
#define WIN_RECH_DELTA_MV	250		/* DeltaVRechargeThreshold */
#define WIN_RECH_REDUCT_MV	200		/* DeltaVRechargeReduct */
#define WIN_RECH_DEBOUNCE	3		/* NOT 1:1 with Windows (Windows uses 5-sample avg) */

/*
 * Software progress-aware charging safety timer (NOT 1:1 with Windows:
 * Windows uses a 468 min WDF ChargerTimeoutTimer that is re-armed on poll
 * events; we require real SOC/voltage/CV-taper progress while charging so a
 * slow 500 mA USB / warm-zone / screen-on charge of a 3000 mAh pack is never
 * falsely stopped, while a stalled cell stops and latches until replug).
 */
#define WIN_SFT_STALL_S		(180 * 60)	/* 3 h without progress (NOT 1:1 with Windows) */
#define WIN_SFT_HARD_MAX_S	(18 * 3600)	/* 18 h absolute active-charge cap (NOT 1:1 with Windows) */
#define WIN_SFT_BAD_READ_GRACE_S (5 * 60)	/* 5 min consecutive bad reads grace (NOT 1:1 with Windows) */
#define WIN_SFT_PROG_SOC	1		/* >= 1% SOC rise resets stall */
#define WIN_SFT_PROG_MV		20		/* >= 20 mV Vbat rise resets stall */
#define WIN_SFT_CV_MARGIN_MV	100		/* within 100 mV of float = CV phase */
#define WIN_SFT_CV_TAPER_MA	50		/* >= 50 mA taper in CV resets stall */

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

/*
 * Skin-temp Ibat throttle (NOT 1:1 with Windows: msm_therm proxy for Windows
 * TZ63 46.8 C -> IbatTherm 500 mA). Strictly lowers FCC when warm.
 */
static inline bool win_skin_ibat_next(bool prev, bool skin_ok, int skin)
{
	if (!skin_ok)
		return prev;
	if (skin >= WIN_SKIN_IBAT_STOP)
		return true;
	if (skin < WIN_SKIN_IBAT_START)
		return false;
	return prev;
}

/*
 * PMI8994 float voltage code conversion (3600..4340 mV step 20, 4340..4360 mV
 * step 10, 4360..4500 mV step 20). Used to avoid warm-zone double subtraction
 * when hardware HOT_SL_FV_COMP is enabled (NOT 1:1 with Windows).
 * Never returns a value whose effective hardware voltage exceeds target_mv.
 */
static inline int win_vfloat_mv_to_code(int mv)
{
	if (mv <= 3600)
		return 0x05;
	if (mv <= 4340)
		return 0x05 + (mv - 3600) / 20;
	if (mv <= 4360)
		return 0x2A + (mv - 4340) / 10;
	if (mv >= 4500)
		return 0x33;
	return 0x2C + (mv - 4360) / 20;
}

static inline int win_vfloat_code_to_mv(int code)
{
	if (code <= 0x05)
		return 3600;
	if (code <= 0x2A)
		return 3600 + (code - 0x05) * 20;
	if (code <= 0x2C)
		return 4340 + (code - 0x2A) * 10;
	if (code >= 0x33)
		return 4500;
	return 4360 + (code - 0x2C) * 20;
}

static inline int win_warm_comp_mv(int target_mv, int comp_code,
				   int cfg_vfloat_mv, bool hw_hot_fv_comp,
				   bool batt_warm)
{
	int code, mv;

	if (!hw_hot_fv_comp || !batt_warm || comp_code <= 0)
		return target_mv;
	code = win_vfloat_mv_to_code(target_mv) + comp_code;
	mv = win_vfloat_code_to_mv(code);
	if (cfg_vfloat_mv > 0 && mv > cfg_vfloat_mv)
		mv = cfg_vfloat_mv;
	/* Never exceed 4350 mV when compensating 4100 mV + 13 steps */
	if (mv > 4350)
		mv = 4350;
	/* Verify hardware subtraction will not leave effective voltage > target_mv */
	if (win_vfloat_code_to_mv(win_vfloat_mv_to_code(mv) - comp_code) > target_mv)
		return target_mv;
	return mv;
}

/*
 * Windows RechargeMode state machine (qcbattmngr FUN_00415534 L15292-L15308
 * and FUN_00414754 L14536):
 *  - On full charge completion (at vfull_mv, e.g. 4400 mV), enter FULL and
 *    inhibit charging until Vbat <= vfull_mv - 250 mV (4150 mV).
 *  - In RECHARGE, lower target float voltage by 200 mV (4400 - 200 = 4200 mV).
 *  - If Vbat drops to <= (vfull_mv - 200) - 2*250 (3700 mV), return to NONE
 *    (full charge cycle up to 4400 mV).
 *  - Debounced over WIN_RECH_DEBOUNCE consecutive samples (NOT 1:1 with Windows).
 */
enum win_rech_mode {
	WIN_RECH_NONE = 0,
	WIN_RECH_FULL,
	WIN_RECH_ACTIVE,
};

struct win_rech_state {
	int mode;
	int vfull_mv;
	int low_cnt;
};

struct win_rech_decision {
	bool inhibit;		/* true while waiting in WIN_RECH_FULL */
	int float_mv;		/* ceiling (INT_MAX = no reduction) */
};

static inline void win_rech_reset(struct win_rech_state *r)
{
	r->mode = WIN_RECH_NONE;
	r->vfull_mv = 0;
	r->low_cnt = 0;
}

static inline struct win_rech_decision win_rech_update(struct win_rech_state *r,
						       bool enabled,
						       bool powered,
						       bool is_full,
						       int zone,
						       int base_float_mv,
						       bool v_ok, int vbat_mv)
{
	struct win_rech_decision d = { false, INT_MAX };
	int rech_float_mv;

	if (!enabled || !powered) {
		win_rech_reset(r);
		return d;
	}

	/* Leave recharge management if outside normal charging zone */
	if (zone != WIN_ZONE_NORMAL) {
		if (r->mode == WIN_RECH_FULL)
			d.inhibit = true;
		return d;
	}

	switch (r->mode) {
	case WIN_RECH_NONE:
		if (is_full && base_float_mv > WIN_RECH_REDUCT_MV + WIN_RECH_DELTA_MV) {
			r->mode = WIN_RECH_FULL;
			r->vfull_mv = base_float_mv;
			r->low_cnt = 0;
			d.inhibit = true;
			d.float_mv = r->vfull_mv - WIN_RECH_REDUCT_MV;
		}
		break;
	case WIN_RECH_FULL:
		if (v_ok && vbat_mv <= r->vfull_mv - WIN_RECH_DELTA_MV) {
			r->low_cnt++;
			if (r->low_cnt >= WIN_RECH_DEBOUNCE) {
				r->mode = WIN_RECH_ACTIVE;
				r->low_cnt = 0;
				d.inhibit = false;
				d.float_mv = r->vfull_mv - WIN_RECH_REDUCT_MV;
				break;
			}
		} else if (v_ok) {
			r->low_cnt = 0;
		}
		d.inhibit = true;
		d.float_mv = r->vfull_mv - WIN_RECH_REDUCT_MV;
		break;
	case WIN_RECH_ACTIVE:
		rech_float_mv = r->vfull_mv - WIN_RECH_REDUCT_MV;
		if (is_full) {
			r->mode = WIN_RECH_FULL;
			r->low_cnt = 0;
			d.inhibit = true;
			d.float_mv = rech_float_mv;
			break;
		}
		if (v_ok && vbat_mv <= rech_float_mv - 2 * WIN_RECH_DELTA_MV) {
			r->low_cnt++;
			if (r->low_cnt >= WIN_RECH_DEBOUNCE) {
				win_rech_reset(r);
				break;
			}
		} else if (v_ok) {
			r->low_cnt = 0;
		}
		d.float_mv = rech_float_mv;
		break;
	}
	return d;
}

/*
 * Progress-aware software charging safety timer (NOT 1:1 with Windows).
 * Uses real monotonic/boottime dt_s so suspend gaps are accounted accurately.
 */
struct win_sft_state {
	bool armed;
	bool tripped;
	bool has_soc;
	bool has_vbat;
	bool has_cv_ma;
	bool in_bad;
	bool counting;		/* the last look saw the battery charging */
	int ref_soc;
	int ref_vbat_mv;
	int ref_cv_ma;
	long long stall_s;
	long long total_s;
	long long bad_s;
};

static inline void win_sft_reset(struct win_sft_state *s)
{
	s->armed = false;
	s->tripped = false;
	s->has_soc = false;
	s->has_vbat = false;
	s->has_cv_ma = false;
	s->in_bad = false;
	s->counting = false;
	s->ref_soc = 0;
	s->ref_vbat_mv = 0;
	s->ref_cv_ma = 0;
	s->stall_s = 0;
	s->total_s = 0;
	s->bad_s = 0;
}

/*
 * Returns true if safety timer is tripped (charging must be disabled until
 * powered becomes false, i.e. physical replug, or enabled becomes false).
 */
static inline bool win_sft_update(struct win_sft_state *s, bool enabled,
				  bool powered, bool charging, bool is_full,
				  bool fresh, bool soc_ok, int soc,
				  bool v_ok, int vbat_mv, bool i_ok,
				  int ichg_ma, int float_mv, long long dt_s)
{
	bool good_read, in_cv, prog;

	if (!enabled || !powered) {
		win_sft_reset(s);
		return false;
	}

	if (s->tripped)
		return true;

	if (is_full) {
		/* Cycle completed cleanly; re-arm if recharge starts later */
		win_sft_reset(s);
		return false;
	}

	if (dt_s < 0)
		dt_s = 0;

	/*
	 * Do not accumulate overcharge time while charging is intentionally
	 * paused (e.g. cold/hot/recharge inhibit) or when system load exceeds
	 * a 500 mA USB source so net battery current is discharging (<= 0).
	 */
	if (!charging || (fresh && i_ok && ichg_ma <= 0)) {
		s->in_bad = false;
		s->bad_s = 0;
		s->counting = false;
		return false;
	}
	/* the time up to here was spent unplugged or paused, not charging */
	if (!s->counting) {
		s->counting = true;
		dt_s = 0;
	}

	good_read = fresh && (soc_ok || v_ok);
	in_cv = good_read && v_ok && float_mv > 0 && float_mv < INT_MAX &&
		vbat_mv >= float_mv - WIN_SFT_CV_MARGIN_MV;

	if (!s->armed) {
		if (good_read) {
			s->armed = true;
			s->has_soc = soc_ok;
			s->ref_soc = soc_ok ? soc : 0;
			s->has_vbat = v_ok;
			s->ref_vbat_mv = v_ok ? vbat_mv : 0;
			s->has_cv_ma = in_cv && i_ok && ichg_ma > 0;
			s->ref_cv_ma = s->has_cv_ma ? ichg_ma : 0;
			s->in_bad = false;
			s->bad_s = 0;
			return false;
		}
		/*
		 * Readings failed from the start of charging: still accumulate
		 * elapsed time so a permanently dead fuel gauge cannot charge
		 * indefinitely.
		 */
		s->total_s += dt_s;
		if (s->in_bad)
			s->bad_s += dt_s;
		else {
			s->in_bad = true;
			s->bad_s = 0;
		}
		s->stall_s += dt_s;
		if (s->total_s >= WIN_SFT_HARD_MAX_S ||
		    (s->stall_s >= WIN_SFT_STALL_S &&
		     s->bad_s >= WIN_SFT_BAD_READ_GRACE_S)) {
			s->tripped = true;
			return true;
		}
		return false;
	}

	s->total_s += dt_s;

	if (good_read) {
		prog = false;
		if (soc_ok) {
			if (!s->has_soc) {
				s->has_soc = true;
				s->ref_soc = soc;
			} else if (soc >= s->ref_soc + WIN_SFT_PROG_SOC) {
				s->ref_soc = soc;
				prog = true;
			}
		}
		if (v_ok) {
			if (!s->has_vbat) {
				s->has_vbat = true;
				s->ref_vbat_mv = vbat_mv;
			} else if (vbat_mv >= s->ref_vbat_mv + WIN_SFT_PROG_MV) {
				s->ref_vbat_mv = vbat_mv;
				prog = true;
			}
		}
		if (in_cv && i_ok && ichg_ma > 0) {
			if (!s->has_cv_ma) {
				s->has_cv_ma = true;
				s->ref_cv_ma = ichg_ma;
			} else if (ichg_ma <= s->ref_cv_ma - WIN_SFT_CV_TAPER_MA) {
				s->ref_cv_ma = ichg_ma;
				prog = true;
			}
		}

		s->in_bad = false;
		s->bad_s = 0;
		if (prog)
			s->stall_s = 0;
		else
			s->stall_s += dt_s;
	} else {
		/*
		 * Bad/stale reading: never reset stall_s; count consecutive
		 * bad duration only after the first bad sample so a single
		 * failed read immediately after a long suspend does not trip
		 * before a valid reading can be checked.
		 */
		if (s->in_bad)
			s->bad_s += dt_s;
		else {
			s->in_bad = true;
			s->bad_s = 0;
		}
		s->stall_s += dt_s;
	}

	if (s->total_s >= WIN_SFT_HARD_MAX_S ||
	    (s->stall_s >= WIN_SFT_STALL_S &&
	     (good_read || s->bad_s >= WIN_SFT_BAD_READ_GRACE_S))) {
		s->tripped = true;
		return true;
	}

	return false;
}

#endif
