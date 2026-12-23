/*
 * What a Type-C driver needs from dwc3-msm beside its "usb" power supply.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2.
 */
#ifndef __LINUX_USB_DWC3_MSM_H
#define __LINUX_USB_DWC3_MSM_H

#include <linux/types.h>

struct power_supply;

#if IS_ENABLED(CONFIG_USB_DWC3_MSM)
bool dwc3_msm_host_stopped(struct power_supply *usb_psy);
#else
static inline bool dwc3_msm_host_stopped(struct power_supply *usb_psy)
{
	return true;
}
#endif

#endif
