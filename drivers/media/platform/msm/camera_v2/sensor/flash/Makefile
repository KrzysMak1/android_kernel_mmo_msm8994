ccflags-y += -Idrivers/media/platform/msm/camera_v2/sensor/cci
ccflags-y += -Idrivers/media/platform/msm/camera_v2
ccflags-y += -Idrivers/media/platform/msm/camera_v2/sensor/io
obj-$(CONFIG_MSMB_CAMERA) += msm_led_flash.o
obj-$(CONFIG_MSMB_CAMERA) += msm_led_trigger.o
obj-$(CONFIG_MSMB_CAMERA) += msm_led_i2c_trigger.o
obj-$(CONFIG_MSMB_CAMERA) += adp1660.o
obj-$(CONFIG_MSMB_CAMERA) += bd7710.o
obj-$(CONFIG_MSMB_CAMERA) += msm_led_torch.o
obj-$(CONFIG_MSMB_CAMERA) += msm_flash.o
obj-$(CONFIG_MSMB_CAMERA) += lm3642.o
# Talkman E6 variant: Hill LED controller over CCI (hraj9258/giannoccarol, GPL-2.0).
# Off unless the kernel is built with TALKMAN_HILL_FLASH=1; the default build
# compiles exactly the objects above and ignores msm_flash_hill.[ch] and hill.c.
ifeq ($(TALKMAN_HILL_FLASH),1)
msm_flash-y := msm_flash_hill.o hill_nvm.o hill_win.o
obj-$(CONFIG_MSMB_CAMERA) += hill.o
endif
