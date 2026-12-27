/* GPL-2.0 only. Talkman Hill variant, process context unless noted. */
#ifndef TALKMAN_HILL_SENSOR_H
#define TALKMAN_HILL_SENSOR_H
struct msm_camera_i2c_client;
unsigned int talkman_strobe_session(void);
struct msm_camera_i2c_client *talkman_strobe_get(unsigned int session);
void talkman_strobe_put(void);
int talkman_strobe_wait(void);
/* Upper bound for Hill staying armed after the SMIA trigger. */
#define TALKMAN_HILL_HOLD_MS 250
void talkman_strobe_hold(int min_ms);
int talkman_hill_arm(int on);
/* NOT 1:1 with Windows. Only a tagged HAL request owns a photo pulse. */
int talkman_photo_enabled(void);
int talkman_photo_blocked(void);
int talkman_photo_pending(void);
int talkman_photo_busy(void);
int talkman_photo_timeout(void);
void talkman_photo_window(int status);
/* L2: retry a standby still owed by the sensor path. Any context. */
void talkman_hill_off_kick(void);
int talkman_torch_idle(void);
void talkman_torch_unlock(void);
#endif
