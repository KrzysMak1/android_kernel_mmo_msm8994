ccflags-y += -Idrivers/media/platform/msm/camera_v2
ccflags-y += -Idrivers/media/platform/msm/camera_v2/sensor/io
obj-$(CONFIG_MSMB_CAMERA) += msm_isp.o msm_buf_mgr.o msm_isp_util.o msm_isp_axi_util.o msm_isp_stats_util.o
obj-$(CONFIG_MSMB_CAMERA) += msm_isp47.o msm_isp46.o msm_isp44.o msm_isp40.o msm_isp32.o
# Talkman E7: SOF / capture-request hooks for the Hill frame-synchronised flash
# (compiled only with TALKMAN_HILL_FLASH=1; the default build is unchanged).
ifeq ($(TALKMAN_HILL_FLASH),1)
ccflags-y += -DTALKMAN_HILL_FLASH_HOOKS
endif
