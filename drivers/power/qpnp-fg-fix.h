/*
 * Fuel-gauge consistency helpers for Lumia 950 (PMI8994 qpnp-fg).
 * Pure logic so host tests compile the exact production functions.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2.
 */
#ifndef _QPNP_FG_FIX_H
#define _QPNP_FG_FIX_H

#ifdef __KERNEL__
#include <linux/kernel.h>
#include <linux/math64.h>
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stdint.h>
#endif

#define FG_FIX_FULL_SOC_RAW	0xFF

/*
 * charge_full_work() historically computed FULL_SOC_RAW - settings[RESUME_SOC],
 * which with qcom,resume-soc-raw = <253> yielded 255 - 253 = 2 (0.8% SOC)
 * instead of 253 (99.2% SOC). When fg_fix is off, preserve today's behaviour.
 */
static inline int fg_fix_resume_soc_raw(int resume_soc_setting, bool fix_on)
{
	if (!fix_on)
		return FG_FIX_FULL_SOC_RAW - resume_soc_setting;
	if (resume_soc_setting < 0)
		return 0;
	if (resume_soc_setting > FG_FIX_FULL_SOC_RAW)
		return FG_FIX_FULL_SOC_RAW;
	return resume_soc_setting;
}

/*
 * Consistent charge_counter (uAh) derived from the monotonic hardware SOC
 * (0..255) and learned/nominal full capacity (uAh), so charge_counter always
 * agrees with UI percentage and never exceeds charge_full.
 * NOT 1:1 with Windows (Android/Linux power_supply sysfs consistency fix).
 */
static inline int fg_fix_charge_counter_uah(int msoc_raw, bool charge_full,
					    bool soc_empty, bool batt_missing,
					    int charge_full_uah)
{
	unsigned int eff;
	unsigned long long prod;

	if (charge_full_uah <= 0)
		return 0;
	if (batt_missing || charge_full)
		return charge_full_uah;
	if (soc_empty || msoc_raw <= 0)
		return 0;
	eff = (unsigned int)msoc_raw;
	if (eff > FG_FIX_FULL_SOC_RAW)
		eff = FG_FIX_FULL_SOC_RAW;
	prod = (unsigned long long)eff * (unsigned long long)charge_full_uah;
#ifdef __KERNEL__
	return (int)div_u64(prod, FG_FIX_FULL_SOC_RAW);
#else
	return (int)(prod / FG_FIX_FULL_SOC_RAW);
#endif
}

#endif
