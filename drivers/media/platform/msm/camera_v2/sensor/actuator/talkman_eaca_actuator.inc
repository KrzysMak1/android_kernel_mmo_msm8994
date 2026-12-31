/* EACA/05/0A companion protocol, recovered from the matching Windows DCC.
 * Included by msm_actuator.c after the generic focus helpers.
 *
 * The focus range is calibration data of each individual module: it is
 * decoded at runtime from that unit's own factory NVM (talkman_eaca_nvm.h)
 * after the NVM passes its structural checks (checksum, bounds, ordered
 * endpoints inside the actuator code range).  Only a blank/non-EACA NVM
 * (-ENODEV) falls back to the reference values of the development unit, with
 * a warning.  A corrupt NVM (bad checksum or implausible AF data) fails the
 * initialization, so another unit's VCM is never driven to those limits.
 */
#include "talkman_eaca_nvm.h"

/* Descriptor ABI of the shipped userspace actuator library (fixed file, not
 * unit data): initial_code of the descriptor and its step count. */
#define TALKMAN_EACA_DESC_INITIAL_CODE 621
#define TALKMAN_EACA_STEPS 1000

/* Effective focus calibration; defaults until a unit's NVM was verified.
 * Written under msm_actuator_mutex at initialization. */
static struct talkman_eaca_af talkman_eaca_cal = {
	.far_limit = TALKMAN_EACA_DEFAULT_FAR,
	.infinity = TALKMAN_EACA_DEFAULT_INF,
	.macro = TALKMAN_EACA_DEFAULT_MACRO,
	.up_macro = TALKMAN_EACA_DEFAULT_UP_MACRO,
	.near_limit = TALKMAN_EACA_DEFAULT_NEAR,
};
static const char *talkman_eaca_cal_source = "default";
#define TALKMAN_EACA_MIN (talkman_eaca_cal.far_limit)
#define TALKMAN_EACA_MAX (talkman_eaca_cal.near_limit)

static int talkman_eaca_range_set(const char *val, const struct kernel_param *kp)
{
	return -EPERM;	/* read-only; also guards against a command-line value */
}

/* Read-only: "far infinity macro up_macro near source" for camera userspace,
 * which maps its AF index domain onto this unit's real lens range. */
static int talkman_eaca_range_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "%u %u %u %u %u %s\n",
		talkman_eaca_cal.far_limit, talkman_eaca_cal.infinity,
		talkman_eaca_cal.macro, talkman_eaca_cal.up_macro,
		talkman_eaca_cal.near_limit, talkman_eaca_cal_source);
}

static const struct kernel_param_ops talkman_eaca_range_ops = {
	.set = talkman_eaca_range_set,
	.get = talkman_eaca_range_get,
};
module_param_cb(talkman_eaca_range, &talkman_eaca_range_ops, NULL, 0444);
MODULE_PARM_DESC(talkman_eaca_range, "EACA verified lens range: far infinity macro up_macro near source");

/* Consumed under the actuator mutex at the next verified initialization.
 * 0 keeps stock standby; 1/2 select the matching DCC still/video modes. */
static unsigned int talkman_eaca_ois_mode;
module_param_named(talkman_eaca_ois_mode, talkman_eaca_ois_mode, uint, 0644);
MODULE_PARM_DESC(talkman_eaca_ois_mode, "EACA OIS: 0 standby, 1 still, 2 video; applied at next camera open");

/* F9 (H2): opt-in standby (0x0520=1 + poll 0x0524) before VAF L23 rail cut,
 * matching Windows cam_drv_SMIApp_off (qccamrearsensor 0x40C378..0x40C39a)
 * without the unverified 0x0550=1 shutdown block 0x0019. Off by default (0). */
static bool talkman_eaca_ois_powerdown_standby;
module_param(talkman_eaca_ois_powerdown_standby, bool, 0644);
MODULE_PARM_DESC(talkman_eaca_ois_powerdown_standby,
	"EACA OIS: 1 = write 0x0520=1 standby + poll 0x0524 before power_down (0 = off)");

/* Windows switches the OIS between the viewfinder/still block (0x0521=2) and
 * the video block (0x0521=6) while the camera runs. The camera daemon's AF
 * bridge writes the current run mode here (0 follow talkman_eaca_ois_mode,
 * 1 viewfinder/still, 2 video); it is applied immediately to an open,
 * verified actuator under msm_actuator_mutex. talkman_eaca_ois_mode=0 keeps
 * the OIS in standby regardless. Reset to 0 when the actuator powers down. */
static unsigned int talkman_eaca_ois_runtime;
static bool talkman_eaca_ois_retry;
#define TALKMAN_EACA_DCC_VF 4U
#define TALKMAN_EACA_DCC_VIDEO 5U
#define TALKMAN_EACA_DCC_STILL 6U
static struct msm_actuator_ctrl_t *talkman_eaca_active;
static int talkman_eaca_configure_ois(struct msm_actuator_ctrl_t *a);

static unsigned int talkman_eaca_effective_ois_mode(void)
{
	if (!talkman_eaca_ois_mode || talkman_eaca_ois_mode > 2)
		return talkman_eaca_ois_mode;
	return talkman_eaca_ois_runtime ? talkman_eaca_ois_runtime :
		talkman_eaca_ois_mode;
}

static int talkman_eaca_ois_runtime_set(const char *val,
					const struct kernel_param *kp)
{
	unsigned int v, before, after;
	int rc = kstrtouint(val, 0, &v);

	if (rc < 0 || v == 3 || v > TALKMAN_EACA_DCC_STILL)
		return -EINVAL;
	mutex_lock(&msm_actuator_mutex);
	before = talkman_eaca_effective_ois_mode();
	talkman_eaca_ois_runtime = v;
	after = talkman_eaca_effective_ois_mode();
	if (talkman_eaca_active && talkman_eaca_active->talkman_eaca_verified &&
	    talkman_eaca_active->actuator_state == ACT_OPS_ACTIVE &&
	    (after != before || (after >= TALKMAN_EACA_DCC_VF &&
				 talkman_eaca_ois_retry))) {
		rc = talkman_eaca_configure_ois(talkman_eaca_active);
		talkman_eaca_ois_retry = after >= TALKMAN_EACA_DCC_VF && rc < 0;
		/* EINVAL on an extended command means an unsupported ABI to
		 * camera userspace. Keep an I2C failure distinguishable. */
		if (talkman_eaca_ois_retry && rc == -EINVAL)
			rc = -EIO;
	}
	mutex_unlock(&msm_actuator_mutex);
	return rc < 0 ? rc : 0;
}

static const struct kernel_param_ops talkman_eaca_ois_runtime_ops = {
	.set = talkman_eaca_ois_runtime_set,
	.get = param_get_uint,
};
module_param_cb(talkman_eaca_ois_runtime, &talkman_eaca_ois_runtime_ops,
	&talkman_eaca_ois_runtime, 0644);
MODULE_PARM_DESC(talkman_eaca_ois_runtime, "EACA OIS runtime: 0 follow, 1 VF/still, 2 video; DCC transitions 4 VF, 5 video, 6 still");

static bool talkman_eaca_node(struct msm_actuator_ctrl_t *a)
{
	return a && a->pdev &&
		of_property_read_bool(a->pdev->dev.of_node,
			"microsoft,talkman-eaca-actuator");
}

static int talkman_eaca_poll(struct msm_camera_i2c_client *c, u16 reg,
			    u8 mask, bool set, unsigned int tries,
			    unsigned int delay_us)
{
	u16 v;
	unsigned int i;
	int rc;

	for (i = 0; i < tries; i++) {
		rc = c->i2c_func_tbl->i2c_read(c, reg, &v,
			MSM_CAMERA_I2C_BYTE_DATA);
		if (rc < 0)
			return rc;
		if (set ? !!(v & mask) : !(v & mask))
			return 0;
		usleep_range(delay_us, delay_us + 100);
	}
	return -ETIMEDOUT;
}

static int talkman_eaca_calibration(struct msm_actuator_ctrl_t *a)
{
	struct talkman_eaca_af af;
	struct msm_camera_i2c_client sensor = a->i2c_client;
	struct msm_camera_cci_client cci;
	u8 *nvm;
	u16 v = 0;
	unsigned int page;
	int rc, cleanup;

	if (!a->i2c_client.cci_client || a->cci_master != MASTER_1)
		return -ENODEV;
	cci = *a->i2c_client.cci_client;
	cci.sid = 0x10;
	sensor.cci_client = &cci;
	sensor.addr_type = MSM_CAMERA_I2C_WORD_ADDR;
	rc = sensor.i2c_func_tbl->i2c_read(&sensor, 0x0000, &v,
		MSM_CAMERA_I2C_WORD_DATA);
	if (rc < 0 || v != 0xeaca)
		return rc < 0 ? rc : -ENODEV;
	rc = sensor.i2c_func_tbl->i2c_read(&sensor, 0x0002, &v,
		MSM_CAMERA_I2C_WORD_DATA);
	if (rc < 0 || v != 0x050a)
		return rc < 0 ? rc : -ENODEV;
	rc = sensor.i2c_func_tbl->i2c_read(&sensor, 0x0016, &v,
		MSM_CAMERA_I2C_WORD_DATA);
	if (rc < 0 || v != 0x0230)
		return rc < 0 ? rc : -ENODEV;
	rc = a->i2c_client.i2c_func_tbl->i2c_read(&a->i2c_client, 0x0000,
		&v, MSM_CAMERA_I2C_WORD_DATA);
	if (rc < 0 || v != 0x6500)
		return rc < 0 ? rc : -ENODEV;
	nvm = kmalloc(TALKMAN_EACA_NVM_BYTES, GFP_KERNEL);
	if (!nvm)
		return -ENOMEM;
	for (page = 0; page < TALKMAN_EACA_NVM_PAGES; page++) {
		rc = sensor.i2c_func_tbl->i2c_write(&sensor, 0x0a02, page,
			MSM_CAMERA_I2C_BYTE_DATA);
		if (rc < 0)
			break;
		rc = sensor.i2c_func_tbl->i2c_write(&sensor, 0x0a00, 1,
			MSM_CAMERA_I2C_BYTE_DATA);
		if (rc < 0)
			break;
		rc = talkman_eaca_poll(&sensor, 0x0a01, 1, true, 50, 1000);
		if (rc < 0)
			break;
		rc = sensor.i2c_func_tbl->i2c_read_seq(&sensor, 0x0a04,
			nvm + page * 64, 64);
		if (rc < 0)
			break;
		/* Match the independently tested stock page-read transaction:
		 * leave read mode after every page, before selecting the next. */
		rc = sensor.i2c_func_tbl->i2c_write(&sensor, 0x0a00, 0,
			MSM_CAMERA_I2C_BYTE_DATA);
		if (rc < 0)
			break;
	}
	cleanup = sensor.i2c_func_tbl->i2c_write(&sensor, 0x0a00, 0,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		goto out;
	if (cleanup < 0) {
		rc = cleanup;
		goto out;
	}
	/* Validate this unit's own NVM and derive its focus endpoints. */
	rc = talkman_eaca_nvm_parse(nvm, TALKMAN_EACA_NVM_BYTES, &af);
	if (rc == -EIO || rc == -EINVAL) {
		pr_err("Talkman EACA NVM corrupt (%d): actuator not initialized\n",
			rc);
		goto out;
	}
	if (rc < 0) {
		pr_warn("Talkman EACA NVM blank/not EACA (%d): using reference focus range far=%u inf=%u macro=%u near=%u\n",
			rc, TALKMAN_EACA_DEFAULT_FAR, TALKMAN_EACA_DEFAULT_INF,
			TALKMAN_EACA_DEFAULT_MACRO, TALKMAN_EACA_DEFAULT_NEAR);
		af.far_limit = TALKMAN_EACA_DEFAULT_FAR;
		af.infinity = TALKMAN_EACA_DEFAULT_INF;
		af.macro = TALKMAN_EACA_DEFAULT_MACRO;
		af.up_macro = TALKMAN_EACA_DEFAULT_UP_MACRO;
		af.near_limit = TALKMAN_EACA_DEFAULT_NEAR;
		talkman_eaca_cal_source = "default";
	} else {
		talkman_eaca_cal_source = "nvm";
		pr_info("Talkman EACA NVM verified: far=%u inf=%u macro=%u near=%u\n",
			af.far_limit, af.infinity, af.macro, af.near_limit);
	}
	talkman_eaca_cal = af;
	rc = 0;
out:
	kfree(nvm);
	return rc;
}

static int talkman_eaca_configure_ois(struct msm_actuator_ctrl_t *a)
{
	struct msm_camera_i2c_client *c = &a->i2c_client;
	unsigned int mode = talkman_eaca_effective_ois_mode();
	bool dcc = mode >= TALKMAN_EACA_DCC_VF &&
		mode <= TALKMAN_EACA_DCC_STILL && talkman_eaca_ois_mode <= 2;
	u16 selection = mode == 2 || mode == TALKMAN_EACA_DCC_VIDEO ? 6 : 2;
	u16 status, selected, limit;
	int rc;

	if (mode > 2 && !dcc)
		return -EINVAL;
	/* From an active profile the Windows dispatcher enters standby first.
	 * It then checks ready before running the new DCC block. */
	if (dcc) {
		if (a->talkman_eaca_verified) {
			rc = c->i2c_func_tbl->i2c_write(c, 0x0520, 1,
				MSM_CAMERA_I2C_BYTE_DATA);
			if (rc < 0)
				goto standby;
			rc = talkman_eaca_poll(c, 0x0524, 0xff, true, 100, 1000);
			if (rc < 0)
				goto standby;
		}
		rc = talkman_eaca_poll(c, 0x0524, 0xff, true, 100, 1000);
		if (rc < 0)
			goto standby;
	}
	/* 0AEACA05: 0x0014 off, 0x0015 VF, 0x0016 video, 0x0017 still. */
	rc = c->i2c_func_tbl->i2c_write(c, 0x0520, 1,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		return rc;
	rc = talkman_eaca_poll(c, 0x0524, 0xff, true, 100, 1000);
	if (rc < 0 || !mode)
		return rc;
	rc = c->i2c_func_tbl->i2c_write(c, 0x0525, 0xe0,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		goto standby;
	rc = talkman_eaca_poll(c, 0x0524, 0xff, true, 100, 1000);
	if (rc < 0)
		goto standby;
	rc = c->i2c_func_tbl->i2c_write(c, 0x0521, selection,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		goto standby;
	rc = talkman_eaca_poll(c, 0x0524, 0xff, true, 100, 1000);
	if (rc < 0)
		goto standby;
	rc = c->i2c_func_tbl->i2c_write(c, 0x0520, 2,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		goto standby;
	rc = talkman_eaca_poll(c, 0x0524, 0xff, true, 100, 1000);
	if (rc < 0)
		goto standby;
	rc = c->i2c_func_tbl->i2c_read(c, 0x0520, &status,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		goto standby;
	rc = c->i2c_func_tbl->i2c_read(c, 0x0521, &selected,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		goto standby;
	rc = c->i2c_func_tbl->i2c_read(c, 0x0525, &limit,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		goto standby;
	if (status != 2 || selected != selection || limit != 0xe0) {
		rc = -EIO;
		goto standby;
	}
	pr_info("Talkman EACA OIS mode=%u verified: state=%02x selection=%02x limit=%02x\n",
		mode, status, selected, limit);
	return 0;
standby:
	c->i2c_func_tbl->i2c_write(c, 0x0520, 1,
		MSM_CAMERA_I2C_BYTE_DATA);
	return rc;
}

static int32_t talkman_eaca_init_step_table(struct msm_actuator_ctrl_t *a,
					struct msm_actuator_set_info_t *info)
{
	struct msm_camera_i2c_client *c = &a->i2c_client;
	unsigned int step;
	int rc;

	a->talkman_eaca_verified = false;
	if (!talkman_eaca_node(a) ||
	    info->actuator_params.act_type != ACTUATOR_BIVCM ||
	    info->actuator_params.i2c_addr != 0x7c ||
	    info->actuator_params.i2c_addr_type != MSM_ACTUATOR_WORD_ADDR ||
	    info->actuator_params.i2c_data_type != MSM_ACTUATOR_WORD_DATA ||
	    info->actuator_params.init_setting_size ||
	    info->actuator_params.reg_tbl_size ||
	    info->af_tuning_params.initial_code != TALKMAN_EACA_DESC_INITIAL_CODE ||
	    info->af_tuning_params.total_steps != TALKMAN_EACA_STEPS ||
	    info->af_tuning_params.region_size != 1)
		return -EINVAL;
	rc = talkman_eaca_calibration(a);
	if (rc < 0)
		return rc;
	/* Matching 0AEACA05 block 0x0018, no external firmware payload. */
	rc = c->i2c_func_tbl->i2c_write(c, 0x0520, 1,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		return rc;
	rc = talkman_eaca_poll(c, 0x0524, 0xff, true, 100, 1000);
	if (rc < 0)
		return rc;
	rc = c->i2c_func_tbl->i2c_write(c, 0x05f2, 2,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		return rc;
	rc = talkman_eaca_configure_ois(a);
	if (rc < 0)
		return rc;
	kfree(a->step_position_table);
	a->step_position_table = kmalloc(sizeof(u16) * (TALKMAN_EACA_STEPS + 1),
		GFP_KERNEL);
	if (!a->step_position_table)
		return -ENOMEM;
	for (step = 0; step <= TALKMAN_EACA_STEPS; step++)
		a->step_position_table[step] = TALKMAN_EACA_MIN +
			((TALKMAN_EACA_MAX - TALKMAN_EACA_MIN) * step) /
			TALKMAN_EACA_STEPS;
	a->max_code_size = TALKMAN_EACA_MAX;
	a->talkman_eaca_verified = true;
	talkman_eaca_active = a;
	return 0;
}

static int talkman_eaca_move_code(struct msm_actuator_ctrl_t *a, u16 code)
{
	struct msm_camera_i2c_client *c = &a->i2c_client;
	int rc;

	if (!a->talkman_eaca_verified || code < TALKMAN_EACA_MIN ||
	    code > TALKMAN_EACA_MAX)
		return -ERANGE;
	rc = talkman_eaca_poll(c, 0x05f3, 1, false, 30, 5000);
	if (rc < 0)
		goto fail;
	/* Exact stock generic lens sequence: four separate byte writes. */
	rc = c->i2c_func_tbl->i2c_write(c, 0x05f0, code >> 8,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		goto fail;
	rc = c->i2c_func_tbl->i2c_write(c, 0x05f1, code & 0xff,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		goto fail;
	rc = c->i2c_func_tbl->i2c_write(c, 0x05f2, 2,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		goto fail;
	rc = c->i2c_func_tbl->i2c_write(c, 0x05f3, 1,
		MSM_CAMERA_I2C_BYTE_DATA);
	if (rc < 0)
		goto fail;
	/* C23 already stops at first clear. NOT 1:1 with Windows:
	 * retain the Android busy timeout and bus error handling. */
	rc = talkman_eaca_poll(c, 0x05f3, 1, false, 30, 5000);
	if (rc < 0)
		goto fail;
	pr_debug("Talkman EACA focus code=%u complete\n", code);
	return 0;
fail:
	a->talkman_eaca_verified = false;
	return rc;
}

static int32_t talkman_eaca_move_focus(struct msm_actuator_ctrl_t *a,
				     struct msm_actuator_move_params_t *move)
{
	u16 code;
	int rc;

	if (!a->step_position_table || move->dest_step_pos < 0 ||
	    move->dest_step_pos > TALKMAN_EACA_STEPS)
		return -EINVAL;
	code = a->step_position_table[move->dest_step_pos];
	rc = talkman_eaca_move_code(a, code);
	if (rc < 0)
		return rc;
	a->curr_step_pos = move->dest_step_pos;
	a->curr_region_index = 0;
	move->curr_lens_pos = code;
	return 0;
}

static int32_t talkman_eaca_set_position(struct msm_actuator_ctrl_t *a,
				       struct msm_actuator_set_position_t *p)
{
	unsigned int i;
	int rc;

	if (!p->number_of_steps || p->number_of_steps > MAX_NUMBER_OF_STEPS)
		return -EINVAL;
	/* Validate the whole batch before the first position is changed. */
	for (i = 0; i < p->number_of_steps; i++) {
		if (p->pos[i] < TALKMAN_EACA_MIN || p->pos[i] > TALKMAN_EACA_MAX ||
		    p->delay[i] > 50000) {
			pr_warn("Talkman EACA rejected position=%u delay_us=%u\n",
				p->pos[i], p->delay[i]);
			return -ERANGE;
		}
	}
	for (i = 0; i < p->number_of_steps; i++) {
		rc = talkman_eaca_move_code(a, p->pos[i]);
		if (rc < 0)
			return rc;
		pr_info("Talkman EACA direct position=%u delay_us=%u complete\n",
			p->pos[i], p->delay[i]);
		a->curr_step_pos = ((p->pos[i] - TALKMAN_EACA_MIN) *
			TALKMAN_EACA_STEPS) / (TALKMAN_EACA_MAX - TALKMAN_EACA_MIN);
		/* CFG_SET_POSITION uses the same microsecond delay as the CAF
		 * i2c_write_table_w_microdelay path, not milliseconds. */
		if (p->delay[i])
			usleep_range(p->delay[i], p->delay[i] + 100);
	}
	return 0;
}

static int32_t talkman_eaca_power_down(struct msm_actuator_ctrl_t *a)
{
	if (READ_ONCE(talkman_eaca_ois_powerdown_standby) &&
	    a->talkman_eaca_verified && talkman_eaca_effective_ois_mode()) {
		struct msm_camera_i2c_client *c = &a->i2c_client;
		int rc = c->i2c_func_tbl->i2c_write(c, 0x0520, 1,
			MSM_CAMERA_I2C_BYTE_DATA);
		if (rc >= 0)
			rc = talkman_eaca_poll(c, 0x0524, 0xff, true, 100, 1000);
		pr_info("Talkman EACA OIS power_down standby rc=%d\n", rc);
	}
	/* No unverified park command or mixed Windows deinit register block (0x0550=1). */
	a->talkman_eaca_verified = false;
	if (talkman_eaca_active == a)
		talkman_eaca_active = NULL;
	talkman_eaca_ois_runtime = 0;
	talkman_eaca_ois_retry = false;
	return 0;
}

static struct msm_actuator_func_tbl talkman_eaca_func_tbl = {
	.actuator_init_step_table = talkman_eaca_init_step_table,
	.actuator_move_focus = talkman_eaca_move_focus,
	.actuator_set_default_focus = talkman_eaca_move_focus,
	.actuator_set_position = talkman_eaca_set_position,
	.actuator_park_lens = talkman_eaca_power_down,
};
