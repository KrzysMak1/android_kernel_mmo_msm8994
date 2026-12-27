/*
 * High Brightness Mode (HBM) support for Lumia 950 ("talkman" / Duke panel).
 *
 * Off by default behind module parameter mdss_fb.hbm_allow=0.
 * Register sequence (0x55/0x53/0x51) matches Windows oempanel.sys for Duke
 * (panel id 0xdd); battery temperature, battery capacity, maximum continuous
 * duration and cool-down limits are conservative kernel guards
 * (NOT 1:1 with Windows).
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 and
 * only version 2 as published by the Free Software Foundation.
 */

#ifndef MDSS_HBM_H
#define MDSS_HBM_H

/*
 * Conservative kernel safety limits.
 * NOT 1:1 with Windows: Windows oempanel.sys uses an external thermal IOCTL
 * percentage (exact degC table outside oempanel.sys), only blocks HBM via OS
 * Battery Saver (PowerSaveState), and has no continuous-time or cool-down
 * enforcement.
 */
#define MDSS_HBM_MAX_TEMP_L1_DECIC	430	/* 43.0 C for HBM 1 (400 nit) */
#define MDSS_HBM_MAX_TEMP_L2_DECIC	400	/* 40.0 C for HBM 2 (550 nit) */
#define MDSS_HBM_MIN_BATT_CAPACITY	20	/* 20% minimum battery charge */
#define MDSS_HBM_MAX_DUR_L1_MS		300000	/* 5 min continuous HBM 1 */
#define MDSS_HBM_MAX_DUR_L2_MS		180000	/* 3 min continuous HBM 2 */
#define MDSS_HBM_COOLDOWN_MS		120000	/* 2 min cool-down after cap */
#define MDSS_HBM_POLL_INTERVAL_MS	5000	/* 5 s watchdog while active */
#define MDSS_HBM_RETRY_MS		1000	/* retry of a failed exit */

/* Duke (0xdd) MIPI DCS values proven from Windows oempanel.sys */
#define MDSS_HBM_DUKE_WRCTRLD_OFF	0x00
#define MDSS_HBM_DUKE_WRCTRLD_NORMAL	0x2c	/* BCTRL | DD | BL */
#define MDSS_HBM_DUKE_WRCTRLD_L1	0x6c	/* HBM1 (0x40) | 0x2c */
#define MDSS_HBM_DUKE_WRCTRLD_L2	0xec	/* HBM2 (0xc0) | 0x2c */
#define MDSS_HBM_DUKE_ACL_OFF		0x00
#define MDSS_HBM_DUKE_ACL_L1		0x01
#define MDSS_HBM_DUKE_ACL_L2		0x03

#ifdef MDSS_HBM_PANEL_IMPL

static bool mdss_dsi_panel_is_duke(struct mdss_panel_info *pinfo)
{
	if (!pinfo)
		return false;
	return strstr(pinfo->panel_name, "Duke") != NULL;
}

static int mdss_dsi_panel_hbm_dcs(struct mdss_dsi_ctrl_pdata *ctrl,
				  u32 hbm_level, u32 bl_level)
{
	struct dcs_cmd_req cmdreq;
	struct mdss_panel_info *pinfo;
	struct dsi_cmd_desc cmds[3];
	char payload[3][2];
	u8 ctrl_reg;
	u8 acl_reg;
	u8 bl_reg;
	int rc;

	if (!ctrl)
		return -EINVAL;

	pinfo = &ctrl->panel_data.panel_info;
	if (pinfo->dcs_cmd_by_left && ctrl->ndx != DSI_CTRL_LEFT)
		return 0;

	if (!(ctrl->ctrl_state & CTRL_STATE_PANEL_INIT) ||
	    pinfo->blank_state != MDSS_PANEL_BLANK_UNBLANK)
		return -EBUSY;

	if (hbm_level == MDSS_HBM_OFF) {
		bl_reg = (u8)min_t(u32, bl_level, 0xff);
		ctrl_reg = bl_reg ? MDSS_HBM_DUKE_WRCTRLD_NORMAL
				  : MDSS_HBM_DUKE_WRCTRLD_OFF;
		acl_reg = MDSS_HBM_DUKE_ACL_OFF;

		/*
		 * Leave HBM order: 0x53 (clear HBM) -> 0x55 (ACL off) -> 0x51.
		 */
		payload[0][0] = 0x53;
		payload[0][1] = ctrl_reg;
		payload[1][0] = 0x55;
		payload[1][1] = acl_reg;
		payload[2][0] = 0x51;
		payload[2][1] = bl_reg;
	} else if (hbm_level == MDSS_HBM_LOW || hbm_level == MDSS_HBM_HIGH) {
		if (hbm_level == MDSS_HBM_LOW) {
			acl_reg = MDSS_HBM_DUKE_ACL_L1;
			ctrl_reg = MDSS_HBM_DUKE_WRCTRLD_L1;
		} else {
			acl_reg = MDSS_HBM_DUKE_ACL_L2;
			ctrl_reg = MDSS_HBM_DUKE_WRCTRLD_L2;
		}
		bl_reg = 0xff;

		/*
		 * Enter/update HBM order: 0x55 (ACL on) -> 0x53 (HBM) -> 0x51.
		 */
		payload[0][0] = 0x55;
		payload[0][1] = acl_reg;
		payload[1][0] = 0x53;
		payload[1][1] = ctrl_reg;
		payload[2][0] = 0x51;
		payload[2][1] = bl_reg;
	} else {
		return -EINVAL;
	}

	memset(cmds, 0, sizeof(cmds));
	cmds[0].dchdr.dtype = DTYPE_DCS_WRITE1;
	cmds[0].dchdr.last = 1;
	cmds[0].dchdr.dlen = sizeof(payload[0]);
	cmds[0].payload = payload[0];

	cmds[1].dchdr.dtype = DTYPE_DCS_WRITE1;
	cmds[1].dchdr.last = 1;
	cmds[1].dchdr.dlen = sizeof(payload[1]);
	cmds[1].payload = payload[1];

	cmds[2].dchdr.dtype = DTYPE_DCS_WRITE1;
	cmds[2].dchdr.last = 1;
	cmds[2].dchdr.wait = 1;
	cmds[2].dchdr.dlen = sizeof(payload[2]);
	cmds[2].payload = payload[2];

	memset(&cmdreq, 0, sizeof(cmdreq));
	cmdreq.cmds = cmds;
	cmdreq.cmds_cnt = ARRAY_SIZE(cmds);
	cmdreq.flags = CMD_REQ_COMMIT | CMD_CLK_CTRL;
	cmdreq.rlen = 0;
	cmdreq.cb = NULL;

	rc = mdss_dsi_cmdlist_put(ctrl, &cmdreq);
	/*
	 * A failed transfer returns 0. The link that only waits for the
	 * broadcast of the other one also returns 0, but that is not an error.
	 */
	if (rc == 0 && !(mdss_dsi_sync_wait_enable(ctrl) &&
			 !mdss_dsi_sync_wait_trigger(ctrl)))
		return -EIO;
	return rc;
}

static int mdss_dsi_panel_hbm_ctrl(struct mdss_panel_data *pdata,
				   u32 hbm_level, u32 bl_level)
{
	struct mdss_dsi_ctrl_pdata *ctrl_pdata;
	struct mdss_dsi_ctrl_pdata *sctrl;
	int rc;

	if (!pdata)
		return -EINVAL;

	ctrl_pdata = container_of(pdata, struct mdss_dsi_ctrl_pdata,
				  panel_data);

	if (ctrl_pdata->bklt_ctrl != BL_DCS_CMD ||
	    !mdss_dsi_panel_is_duke(&pdata->panel_info))
		return -EOPNOTSUPP;

	if (bl_level && bl_level < pdata->panel_info.bl_min)
		bl_level = pdata->panel_info.bl_min;

	if (!mdss_dsi_sync_wait_enable(ctrl_pdata)) {
		rc = mdss_dsi_panel_hbm_dcs(ctrl_pdata, hbm_level, bl_level);
		return rc < 0 ? rc : 0;
	}

	sctrl = mdss_dsi_get_other_ctrl(ctrl_pdata);
	if (mdss_dsi_sync_wait_trigger(ctrl_pdata)) {
		if (sctrl) {
			rc = mdss_dsi_panel_hbm_dcs(sctrl, hbm_level, bl_level);
			if (rc < 0)
				return rc;
		}
		rc = mdss_dsi_panel_hbm_dcs(ctrl_pdata, hbm_level, bl_level);
	} else {
		rc = mdss_dsi_panel_hbm_dcs(ctrl_pdata, hbm_level, bl_level);
		if (rc < 0)
			return rc;
		if (sctrl)
			rc = mdss_dsi_panel_hbm_dcs(sctrl, hbm_level, bl_level);
	}

	return rc < 0 ? rc : 0;
}

#endif /* MDSS_HBM_PANEL_IMPL */

#ifdef MDSS_HBM_FB_IMPL

static bool hbm_allow;
module_param(hbm_allow, bool, 0644);
MODULE_PARM_DESC(hbm_allow,
	"Allow Duke panel High Brightness Mode (0=refuse, 1=allow)");

static s64 mdss_fb_hbm_now_ms(void)
{
	return ktime_to_ms(ktime_get());
}

static s64 mdss_fb_hbm_max_dur_ms(u32 level)
{
	if (level == MDSS_HBM_HIGH)
		return MDSS_HBM_MAX_DUR_L2_MS;
	return MDSS_HBM_MAX_DUR_L1_MS;
}

/*
 * Check battery temperature and capacity via power_supply API (fail closed).
 * NOT 1:1 with Windows: conservative degC and % limits chosen in kernel.
 */
static int mdss_fb_hbm_check_battery(u32 level)
{
	struct power_supply *psy;
	union power_supply_propval val;
	int max_temp;
	int rc;

	psy = power_supply_get_by_name("battery");
	if (!psy || !psy->get_property)
		return -ENODEV;

	rc = psy->get_property(psy, POWER_SUPPLY_PROP_TEMP, &val);
	if (rc)
		return -EAGAIN;

	max_temp = (level == MDSS_HBM_HIGH) ? MDSS_HBM_MAX_TEMP_L2_DECIC
					    : MDSS_HBM_MAX_TEMP_L1_DECIC;
	if (val.intval > max_temp)
		return -EBUSY;

	rc = psy->get_property(psy, POWER_SUPPLY_PROP_CAPACITY, &val);
	if (rc)
		return -EAGAIN;

	if (val.intval < MDSS_HBM_MIN_BATT_CAPACITY)
		return -EBUSY;

	return 0;
}

static s64 mdss_fb_hbm_effective_elapsed_ms(struct msm_fb_data_type *mfd,
					    s64 now_ms)
{
	s64 elapsed = mfd->hbm_session_ms;

	if (mfd->hbm_level && now_ms > mfd->hbm_start_ms)
		elapsed += now_ms - mfd->hbm_start_ms;
	return elapsed;
}

static void mdss_fb_hbm_schedule_work_locked(struct msm_fb_data_type *mfd,
					     s64 now_ms)
{
	s64 max_dur = mdss_fb_hbm_max_dur_ms(mfd->hbm_level);
	s64 elapsed = mdss_fb_hbm_effective_elapsed_ms(mfd, now_ms);
	s64 rem = max_dur - elapsed;
	unsigned long delay_ms;

	if (rem <= 0)
		delay_ms = 0;
	else if (rem < MDSS_HBM_POLL_INTERVAL_MS)
		delay_ms = (unsigned long)rem;
	else
		delay_ms = MDSS_HBM_POLL_INTERVAL_MS;

	schedule_delayed_work(&mfd->hbm_work, msecs_to_jiffies(delay_ms));
}

/*
 * Write normal mode to the panel. If the transfer fails the panel may still be
 * in HBM, so keep trying until it works or the panel is turned off.
 * -EBUSY means the panel is not initialized, so HBM is not active either.
 * Must be called with mfd->bl_lock held.
 */
static int mdss_fb_hbm_restore_locked(struct msm_fb_data_type *mfd,
				      u32 restore_bl)
{
	struct mdss_panel_data *pdata = dev_get_platdata(&mfd->pdev->dev);
	int rc = 0;

	cancel_delayed_work(&mfd->hbm_work);
	mfd->hbm_restore = false;
	if (pdata && pdata->set_hbm)
		rc = pdata->set_hbm(pdata, MDSS_HBM_OFF, restore_bl);
	if (rc == -EBUSY)
		return 0;
	if (rc) {
		pr_err("HBM exit failed (%d), retrying\n", rc);
		mfd->hbm_restore = true;
		schedule_delayed_work(&mfd->hbm_work,
				      msecs_to_jiffies(MDSS_HBM_RETRY_MS));
	}
	return rc;
}

/* Must be called with mfd->bl_lock held. */
static int mdss_fb_hbm_exit_locked(struct msm_fb_data_type *mfd,
				   u32 restore_bl, bool send_cmds,
				   bool start_cooldown)
{
	s64 now_ms = mdss_fb_hbm_now_ms();

	if (!mfd->hbm_level)
		return 0;

	if (now_ms > mfd->hbm_start_ms)
		mfd->hbm_session_ms += now_ms - mfd->hbm_start_ms;
	mfd->hbm_last_exit_ms = now_ms;
	mfd->hbm_start_ms = 0;

	if (start_cooldown) {
		mfd->hbm_cooldown_until_ms = now_ms + MDSS_HBM_COOLDOWN_MS;
		mfd->hbm_session_ms = 0;
	}

	mfd->hbm_level = MDSS_HBM_OFF;
	if (send_cmds)
		return mdss_fb_hbm_restore_locked(mfd, restore_bl);

	cancel_delayed_work(&mfd->hbm_work);
	return 0;
}

/*
 * Called from mdss_fb_set_backlight() with mfd->bl_lock held, ONLY when
 * mfd->hbm_level != 0. Returns true if the backlight update was already
 * written as part of leaving HBM (caller must not emit a duplicate 0x51).
 */
static bool mdss_fb_hbm_on_backlight_locked(struct msm_fb_data_type *mfd,
					    u32 temp_bl)
{
	if (!mfd->hbm_level)
		return false;

	if (temp_bl < mfd->panel_info->bl_max) {
		mdss_fb_hbm_exit_locked(mfd, temp_bl, true, false);
		if (mfd->fbi && mfd->fbi->dev)
			sysfs_notify(&mfd->fbi->dev->kobj, NULL, "talkman_hbm");
		return true;
	}

	return false;
}

/* Must NOT be called with mfd->bl_lock held. */
static void mdss_fb_hbm_force_off(struct msm_fb_data_type *mfd,
				  bool send_cmds, u32 restore_bl)
{
	bool exited = false;

	if (!mfd)
		return;

	/* Fast path when feature is off and inactive: zero lock/DSI impact. */
	if (likely(!ACCESS_ONCE(mfd->hbm_level) &&
		   !ACCESS_ONCE(mfd->hbm_restore) && !ACCESS_ONCE(hbm_allow)))
		return;

	mutex_lock(&mfd->bl_lock);
	if (mfd->hbm_level) {
		mdss_fb_hbm_exit_locked(mfd, restore_bl, send_cmds, false);
		exited = true;
	}
	/* The callers turn the panel off or send their own HBM off next. */
	mfd->hbm_restore = false;
	mutex_unlock(&mfd->bl_lock);

	cancel_delayed_work_sync(&mfd->hbm_work);

	if (exited && mfd->fbi && mfd->fbi->dev)
		sysfs_notify(&mfd->fbi->dev->kobj, NULL, "talkman_hbm");
}

static void mdss_fb_hbm_watchdog_work(struct work_struct *work)
{
	struct delayed_work *dw = to_delayed_work(work);
	struct msm_fb_data_type *mfd = container_of(dw, struct msm_fb_data_type,
						    hbm_work);
	s64 now_ms;
	s64 elapsed;
	s64 max_dur;
	bool timed_out = false;
	bool must_exit = false;
	bool can_send;

	mutex_lock(&mfd->bl_lock);
	if (!mfd->hbm_level) {
		if (mfd->hbm_restore) {
			if (mfd->shutdown_pending ||
			    !mdss_fb_is_power_on_interactive(mfd) ||
			    mfd->panel_info->panel_dead)
				mfd->hbm_restore = false;
			else
				mdss_fb_hbm_restore_locked(mfd,
						mfd->bl_level_scaled);
		}
		mutex_unlock(&mfd->bl_lock);
		return;
	}

	now_ms = mdss_fb_hbm_now_ms();
	elapsed = mdss_fb_hbm_effective_elapsed_ms(mfd, now_ms);
	max_dur = mdss_fb_hbm_max_dur_ms(mfd->hbm_level);

	if (elapsed >= max_dur) {
		timed_out = true;
		must_exit = true;
		pr_info("HBM level %u max duration reached (%lld ms), entering cool-down\n",
			mfd->hbm_level, (long long)elapsed);
	} else if (!hbm_allow) {
		must_exit = true;
		pr_info("HBM disabled via hbm_allow=0, returning to normal\n");
	} else if (mfd->shutdown_pending || !mfd->op_enable ||
		   !mdss_fb_is_power_on_interactive(mfd) ||
		   mfd->panel_info->panel_dead) {
		must_exit = true;
	} else if (mdss_fb_hbm_check_battery(mfd->hbm_level) != 0) {
		must_exit = true;
		pr_info("HBM level %u limit tripped (temp/battery), returning to normal\n",
			mfd->hbm_level);
	}

	if (must_exit) {
		can_send = !mfd->shutdown_pending &&
			   mdss_fb_is_power_on_interactive(mfd) &&
			   !mfd->panel_info->panel_dead;
		mdss_fb_hbm_exit_locked(mfd, mfd->bl_level_scaled,
					can_send, timed_out);
		mutex_unlock(&mfd->bl_lock);
		if (mfd->fbi && mfd->fbi->dev)
			sysfs_notify(&mfd->fbi->dev->kobj, NULL, "talkman_hbm");
		return;
	}

	mdss_fb_hbm_schedule_work_locked(mfd, now_ms);
	mutex_unlock(&mfd->bl_lock);
}

static int mdss_fb_set_hbm_level(struct msm_fb_data_type *mfd, u32 req)
{
	struct mdss_panel_data *pdata;
	s64 now_ms;
	s64 elapsed;
	int rc = 0;

	if (!mfd || !mfd->pdev || !mfd->panel_info)
		return -EINVAL;

	if (req > MDSS_HBM_HIGH)
		return -EINVAL;

	/* Refuse enabling HBM unless module parameter hbm_allow=1. */
	if (req != MDSS_HBM_OFF && !hbm_allow)
		return -EPERM;

	pdata = dev_get_platdata(&mfd->pdev->dev);
	if (!pdata || !pdata->set_hbm)
		return -EOPNOTSUPP;

	mutex_lock(&mfd->bl_lock);

	if (req == MDSS_HBM_OFF) {
		if (mfd->hbm_level) {
			bool can_send = mdss_fb_is_power_on_interactive(mfd) &&
					!mfd->panel_info->panel_dead;
			rc = mdss_fb_hbm_exit_locked(mfd, mfd->bl_level_scaled,
						     can_send, false);
		} else if (mfd->hbm_restore) {
			rc = mdss_fb_hbm_restore_locked(mfd,
							mfd->bl_level_scaled);
		}
		mutex_unlock(&mfd->bl_lock);
		return rc;
	}

	/* Re-check hbm_allow under lock. */
	if (!hbm_allow) {
		rc = -EPERM;
		goto unlock;
	}

	if (mfd->shutdown_pending || !mfd->op_enable ||
	    !mdss_fb_is_power_on_interactive(mfd) ||
	    !mfd->bl_updated || mfd->panel_info->panel_dead ||
	    mfd->panel_info->cont_splash_enabled ||
	    mfd->bl_level_scaled == 0) {
		rc = -EBUSY;
		goto unlock;
	}

	now_ms = mdss_fb_hbm_now_ms();

	/* Reset accumulated session budget after a full cool-down rest. */
	if (!mfd->hbm_level && mfd->hbm_last_exit_ms > 0 &&
	    (now_ms - mfd->hbm_last_exit_ms) >= MDSS_HBM_COOLDOWN_MS)
		mfd->hbm_session_ms = 0;

	if (now_ms < mfd->hbm_cooldown_until_ms) {
		rc = -EBUSY;
		goto unlock;
	}

	elapsed = mdss_fb_hbm_effective_elapsed_ms(mfd, now_ms);
	if (elapsed >= mdss_fb_hbm_max_dur_ms(req)) {
		if (mfd->hbm_level &&
		    elapsed >= mdss_fb_hbm_max_dur_ms(mfd->hbm_level)) {
			mdss_fb_hbm_exit_locked(mfd, mfd->bl_level_scaled,
						true, true);
			if (mfd->fbi && mfd->fbi->dev)
				sysfs_notify(&mfd->fbi->dev->kobj, NULL, "talkman_hbm");
		}
		rc = -EBUSY;
		goto unlock;
	}

	rc = mdss_fb_hbm_check_battery(req);
	if (rc)
		goto unlock;

	if (mfd->hbm_level == req) {
		rc = 0;
		goto unlock;
	}

	rc = pdata->set_hbm(pdata, req, 0xff);
	if (rc) {
		/* Part of the sequence may have reached the panel. */
		if (mfd->hbm_level)
			mdss_fb_hbm_exit_locked(mfd, mfd->bl_level_scaled,
						true, false);
		else if (rc != -EBUSY)
			mdss_fb_hbm_restore_locked(mfd, mfd->bl_level_scaled);
		goto unlock;
	}
	mfd->hbm_restore = false;

	if (!mfd->hbm_level)
		mfd->hbm_start_ms = now_ms;
	mfd->hbm_level = req;
	mdss_fb_hbm_schedule_work_locked(mfd, now_ms);

unlock:
	mutex_unlock(&mfd->bl_lock);
	return rc;
}

static ssize_t mdss_fb_get_hbm(struct device *dev,
			       struct device_attribute *attr, char *buf)
{
	struct fb_info *fbi = dev_get_drvdata(dev);
	struct msm_fb_data_type *mfd = (struct msm_fb_data_type *)fbi->par;

	return scnprintf(buf, PAGE_SIZE, "%u\n", mfd->hbm_level);
}

static ssize_t mdss_fb_set_hbm(struct device *dev,
			       struct device_attribute *attr,
			       const char *buf, size_t len)
{
	struct fb_info *fbi = dev_get_drvdata(dev);
	struct msm_fb_data_type *mfd = (struct msm_fb_data_type *)fbi->par;
	u32 val;
	int rc;

	rc = kstrtouint(buf, 10, &val);
	if (rc)
		return rc;

	rc = mdss_fb_set_hbm_level(mfd, val);
	if (rc)
		return rc;

	return len;
}

#endif /* MDSS_HBM_FB_IMPL */

#endif /* MDSS_HBM_H */
