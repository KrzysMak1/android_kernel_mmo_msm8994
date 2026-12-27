/*
 * Microsoft UC120 USB Type-C / USB PD PHY (Lattice iCE5LP2K): the state
 * machine, without any kernel interface.
 *
 * The same files are compiled into the kernel and into the host test, which
 * replaces struct uc120_ops with a mock PHY, charger and USB controller.
 *
 * Ported from drivers/misc/uc120.c by Lorenzo Giannoccaro for the Lumia 950
 * XL (cityman), which credits Bingxing Wang and Gustave Monce (WOA-Project
 * Ice5Lp2k), Googulator (WOA-Project LumiaUSBC) and the LumiaWoA authors.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2.
 */
#ifndef _UC120_CORE_H
#define _UC120_CORE_H

#ifdef __KERNEL__
#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include "uc120_host_compat.h"	/* from the host test directory */
#endif

/* registers: one SPI frame per access, command byte reg << 3 | write */
#define UC120_TX_CMD		0	/* write: length starts TX */
#define UC120_STATUS		1	/* rx length [4:0], status [7:5] */
/*
 * Events. Windows writes 0xff back after handling; whether a write clears the
 * bits written (assumed) or everything is not documented.
 */
#define UC120_INT		2
#define UC120_INT_MASK		3
#define UC120_CTRL		4
#define  CTRL_IRQ_EN		BIT(0)
#define  CTRL_UNATTACHED	BIT(1)
#define  CTRL_BASE		0x06
#define  CTRL_PD_EN		BIT(7)
#define UC120_ROLE		5
#define  ROLE_SOURCE		BIT(0)
#define  ROLE_DFP		BIT(2)
#define  ROLE_FIXED		0x08	/* reads back 01 in bits 4:3 ... */
#define  ROLE_FIXED_MASK	0x18	/* ... on a PHY that is alive */
#define  ROLE_VCONN		BIT(5)
#define  ROLE_VBUS_IN		BIT(6)
#define  ROLE_RESET		BIT(7)
#define UC120_CONN		7	/* Rp [5:4], orientation bit 6 */
#define UC120_CFG13		13
#define UC120_TX_FIFO		16
#define UC120_RX_FIFO		17

/* Type-C events, bits [5:2] of UC120_INT */
#define TC_DETACH		1
#define TC_DFP_UFP		2	/* a sink attached to us */
#define TC_DFP_CABLE_UFP	3	/* the same behind an Ra cable */
#define TC_DETACH2		4
#define TC_UFP_DFP		5	/* a source attached to us */

#define UC120_MODE_OFF		0	/* nothing, as without the driver */
#define UC120_MODE_MONITOR	1	/* PHY state in the log only */
#define UC120_MODE_CURRENT	2	/* and the input current from Rp */
#define UC120_MODE_HOST		3	/* and VBUS + USB host */
#define UC120_MODE_PD		4	/* and USB PD */

/* the input current this charger is allowed today, never exceeded */
/* Rp 3 A; above 1.5 A the charger still wants its usb_3a parameter */
#define UC120_INPUT_MA_MAX	3000
#define UC120_INPUT_MA_DEFAULT	1500
#define UC120_VSAFE0V_UV	800000
#define UC120_VBUS_MAX_UV	5500000
/* below this for so long the boost does not hold VBUS: short or overload */
#define UC120_VBUS_MIN_UV	4400000
#define UC120_VBUS_LOW_MS	300
#define UC120_HW_TRIES		30
#define UC120_SOURCE_FAULTS	3
#define UC120_INT_ROUNDS	4
/* a device may leave the bus and come back: firmware load, mode switch */
#define UC120_USB_GONE_MS	3000
#define UC120_MSG_Q		8
/*
 * PD in one step, under the lock: a partner that has not stopped talking by
 * then gets no more PD until it is detached.
 */
#define UC120_PD_STEP_MS	10000
#define UC120_PD_STEP_MSGS	32
#define UC120_DR_SWAP_MS	300
/* after a power role swap: how long VBUS may be missing */
#define UC120_GRACE_MS		1500
#define UC120_FRAME		40

struct uc120_params {
	unsigned int mode;		/* UC120_MODE_* */
	bool monitor_init;		/* mode 1: initialise the PHY too */
	bool vconn;			/* supply VCONN to a sink */
	bool vbus_switch;		/* PMI8994 GPIO 5 while source */
	bool present_fault;		/* VBUS off if the PMIC sees power */
	bool pr_swap;			/* accept a swap to power sink */
	bool ask_pr_swap;		/* ask a powered partner to charge us */
	bool dr_swap;			/* as sink, ask for the host role */
	unsigned int max_input_ma;
	unsigned int source_recheck_s;	/* 0: no periodic check */
	u8 cal[10];
	unsigned int cal_count;		/* 10: cal is that of this PHY */
};

/*
 * Everything outside the state machine. Functions return 0 or a value on
 * success and a negative errno when the answer is unknown.
 */
struct uc120_ops {
	/* full duplex SPI frame */
	int (*xfer)(void *ctx, const u8 *tx, u8 *rx, int len);
	/* xtal clock and interrupt of the PHY */
	int (*power)(void *ctx, bool on);
	/* "usb" power supply: external VBUS as the PMIC sees it, 0 or 1 */
	int (*usb_present)(void *ctx);
	/* voltage on USBIN in uV */
	int (*vbus_uv)(void *ctx);
	/* Type-C input current override of the USB controller, 0 = none */
	int (*get_cc_limit)(void *ctx);
	int (*set_cc_limit)(void *ctx, int ma);
	/* what the charger takes from the port right now, mA */
	int (*draw_ma)(void *ctx);
	/* OTG boost */
	int (*vbus_set)(void *ctx, bool on);
	/* PMI8994 GPIO 5, as tyc drives it in the DFP role */
	int (*vbus_switch)(void *ctx, bool on);
	/* 5 V supply behind VCONN */
	int (*vconn_supply)(void *ctx, bool on);
	/* USB host role; VBUS is never driven by the controller */
	int (*set_host)(void *ctx, bool on);
	/* charge current while host on the partner's VBUS, -1: as before */
	int (*host_charge)(void *ctx, int ma);
	/* devices plugged straight into our USB port (hub or device) */
	int (*usb_devices)(void *ctx);
	/* VBUS goes off unless this is called again within a few seconds */
	void (*watchdog)(void *ctx, bool on);
	void (*mux_off)(void *ctx);
	void (*sleep_ms)(void *ctx, int ms);
	void (*delay_us)(void *ctx, int us);
	/*
	 * Monotonic milliseconds, wrapping. Only ever compare by the time
	 * passed: (u32)(now - then).
	 */
	u32 (*now_ms)(void *ctx);
	void (*log)(void *ctx, const char *fmt, ...)
		__attribute__((format(printf, 2, 3)));
};

enum uc120_state {
	ST_DETACHED,
	ST_SINK,		/* we are powered by the partner */
	ST_SOURCE,		/* we power the partner */
};

struct uc120_msg {
	int len;
	u8 b[32];
};

struct uc120_pd {
	struct uc120_msg q[UC120_MSG_Q];
	unsigned int qh, qt;
	int tx_status, tx_id;
	bool on;		/* PD messaging enabled */
	bool contract;		/* a contract is up */
	int sink_ma;		/* of the sink contract, may be 0 */
	bool dfp;		/* data role */
	bool swapping;		/* power role swap: Type-C events are noise */
	bool hard_reset_rx;
	int hard_resets;
	bool swap_failed;	/* a PR_Swap went wrong ... */
	u32 swap_failed_at;	/* ... then */
	bool vbus_grace;	/* partner VBUS rising ... */
	u32 vbus_grace_at;	/* ... since then */
	bool dr_asked;		/* as sink: DR_Swap wanted once ... */
	bool dr_ask;		/* ... still to be sent ... */
	u32 dr_at;		/* ... UC120_DR_SWAP_MS after this */
};

struct uc120_core {
	const struct uc120_ops *ops;
	void *ctx;
	const struct uc120_params *p;

	bool active;		/* mode > 0: clock and interrupt on */
	bool suspended;
	bool abort;		/* set without the lock: stop waiting */
	u32 step_start;		/* ms ... */
	int step_msgs;		/* ... and PD messages of this step */
	bool hw_ok;		/* PHY initialised and answering */
	bool dumped;
	bool io_err;		/* SPI failed or PHY stopped making sense */
	int hw_tries;
	u8 ctrl, role;
	u8 seen_conn;			/* read only monitor */
	bool refresh;			/* resumed: read Rp again */
	bool calibrated;	/* the PHY was set up with its own values */
	bool cal_warned;
	u8 int_acked;		/* INT bits that writing themselves cleared */
	enum uc120_state state;
	int rp;			/* 0 unknown, 1 default, 2 1.5 A, 3 3 A */
	int orient;		/* 1 = CC1, 2 = CC2 */

	/* events not handled yet */
	bool ev_detach;
	int ev_attach;		/* TC_DFP_UFP, _CABLE_ or TC_UFP_DFP */
	bool ev_rp;

	int limit_ma;		/* our input current override, 0 none */
	int limit_prev;
	int draw_prev;		/* drawn without a limit of ours, mA */

	/* source and host */
	bool vbus_on, vconn_on, switch_on;
	bool host_on;
	int host_ma;		/* charge current set while host, -1 none */
	int attach_rp;
	bool blocked;		/* no VBUS until the next detach */
	bool off_failed;	/* the boost would not switch off */
	bool vbus_low;		/* USBIN under UC120_VBUS_MIN_UV ... */
	u32 low_since;		/* ... since then, ms */
	int source_faults;
	bool usb_seen;		/* a USB device has shown up ... */
	bool usb_gone;		/* ... and none has been there ... */
	u32 usb_gone_at;	/* ... since then, ms */
	u32 verified;		/* ms, the sink was last known to be there */

	struct uc120_pd pd;

	u8 tx[UC120_FRAME], rx[UC120_FRAME];
};

/* uc120_core.c */
void uc120_core_init(struct uc120_core *c, const struct uc120_ops *ops,
		     void *ctx, const struct uc120_params *p);
int uc120_core_step(struct uc120_core *c);	/* returns ms to sleep */
void uc120_core_stop(struct uc120_core *c, const char *why);
void uc120_core_suspend(struct uc120_core *c);
void uc120_core_resume(struct uc120_core *c);
int uc120_core_status(struct uc120_core *c, char *buf, int len);

int uc120_rd(struct uc120_core *c, int reg);
int uc120_wr(struct uc120_core *c, int reg, u8 val);
int uc120_xfer(struct uc120_core *c, int len);
int uc120_rd_role(struct uc120_core *c);	/* fails on a dead PHY */
int uc120_set_role(struct uc120_core *c, u8 set, u8 clr);
int uc120_set_ctrl(struct uc120_core *c, u8 set, u8 clr);
void uc120_poll(struct uc120_core *c);
int uc120_max_ma(const struct uc120_core *c);
int uc120_rp_ma(int rp);
void uc120_apply_limit(struct uc120_core *c);
unsigned int uc120_mode(const struct uc120_core *c);

/* uc120_source.c: VBUS, VCONN and the host role */
void uc120_source_attach(struct uc120_core *c, bool cable);
void uc120_source_off(struct uc120_core *c);
void uc120_source_release(struct uc120_core *c);	/* no Rp either */
void uc120_source_check(struct uc120_core *c);
void uc120_host_update(struct uc120_core *c);
void uc120_host_stop(struct uc120_core *c);
void uc120_vbus_drop(struct uc120_core *c);	/* boost off, nothing else */

/* uc120_pd.c */
void uc120_pd_reset(struct uc120_core *c);
bool uc120_pd_spent(struct uc120_core *c);	/* this step's budget */
void uc120_pd_off(struct uc120_core *c);
void uc120_pd_rx(struct uc120_core *c, int len);
void uc120_pd_source(struct uc120_core *c);
void uc120_pd_sink_attach(struct uc120_core *c);
void uc120_pd_run(struct uc120_core *c);

#endif
