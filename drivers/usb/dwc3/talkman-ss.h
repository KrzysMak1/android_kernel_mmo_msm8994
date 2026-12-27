/* SPDX-License-Identifier: GPL-2.0 */
/* NOT 1:1 with Windows. A failed trial stays at HS until reboot. */
static inline void dwc3_ss_policy(struct dwc3 *dwc, bool allow)
{
	if (dwc->talkman_ss) {
		dwc->maximum_speed = allow && !dwc->ss_failed ?
			USB_SPEED_SUPER : USB_SPEED_HIGH;
		/* FunctionFS allocates descriptors at bind, before the next
		 * cable and its runtime speed policy are known. Clamp the
		 * advertised speed at ConnectDone, before setup requests.
		 */
		dwc->gadget.max_speed = dwc->ss_failed ?
			USB_SPEED_HIGH : USB_SPEED_SUPER;
	}
}

static inline int dwc3_ss_fallback(struct dwc3 *dwc, int err)
{
	if (!err || !dwc->talkman_ss)
		return err;
	if (!dwc->ss_failed)
		dev_warn(dwc->dev, "SuperSpeed unavailable (%d), using HS\n", err);
	dwc->ss_failed = true;
	dwc3_ss_policy(dwc, false);
	return 0;
}

static inline bool dwc3_ss_stalled(struct dwc3 *dwc)
{
	return dwc->talkman_ss && dwc->maximum_speed == USB_SPEED_SUPER &&
		dwc->pullups_connected && dwc->vbus_active &&
		(dwc->gadget.speed == USB_SPEED_UNKNOWN ||
		 (dwc->gadget.speed == USB_SPEED_SUPER &&
		  dwc->gadget.state != USB_STATE_CONFIGURED));
}
