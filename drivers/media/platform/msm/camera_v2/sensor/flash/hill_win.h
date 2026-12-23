/* Copyright (c) 2026 the Talkman port authors.  GPL-2.0 only.
 * Talkman E7: Hill "Windows flash" profile, interface to msm_flash_hill.c / hill_nvm.c. */
#ifndef HILL_WIN_H
#define HILL_WIN_H

#include <linux/types.h>
#include "msm_flash_hill.h"

/* returns 1 when the profile handled `cfg_type` (result in *rc), 0 = caller continues
 * with the E6 sequence.  Called with f->flash_mutex held, CCI up, ID verified, stage gate passed. */
bool hill_win_main_enabled(void);
bool hill_sensor_enabled(void);
int hill_win_sensor_fire(struct msm_flash_ctrl_t *f, unsigned int id);
int hill_win_cfg(struct msm_flash_ctrl_t *f, uint32_t cfg_type, int *rc);
/* cancel the preflash pulse train (flash_mutex held, no _sync) */
void hill_win_cancel(void);
/* hill_nvm.c: result of a hill_nvm_dump (64 bytes, mask of pages read, nibble 1/0/-1) */
void hill_win_nvm_update(const u8 *nvm, unsigned int mask, int nibble);
/* msm_flash_hill.c: E6 cooldown bucket (stricter than Windows) */
bool talkman_hill_e6_charge(int ms);
bool talkman_hill_e6_enabled(void);
/* L2: send the standby still owed by the sensor path (flash_mutex held) */
bool hill_win_standby(void);

#endif
