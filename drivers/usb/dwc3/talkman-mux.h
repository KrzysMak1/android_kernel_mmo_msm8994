/* SPDX-License-Identifier: GPL-2.0 */
struct power_supply;
#if IS_ENABLED(CONFIG_USB_DWC3_MSM)
bool dwc3_msm_ss_allowed(struct power_supply *psy, bool host);
#else
static inline bool dwc3_msm_ss_allowed(struct power_supply *psy, bool host)
{
	return false;
}
#endif
