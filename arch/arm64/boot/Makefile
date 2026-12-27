#
# arch/arm64/boot/Makefile
#
# This file is included by the global makefile so that you can add your own
# architecture-specific flags and dependencies.
#
# This file is subject to the terms and conditions of the GNU General Public
# License.  See the file "COPYING" in the main directory of this archive
# for more details.
#
# Copyright (C) 2012, ARM Ltd.
# Author: Will Deacon <will.deacon@arm.com>
#
# Based on the ia64 boot/Makefile.
#

include $(srctree)/arch/arm64/boot/dts/mmo/Makefile

targets := Image Image.gz

DTB_NAMES := $(subst $\",,$(CONFIG_BUILD_ARM64_APPENDED_DTB_IMAGE_NAMES))
ifneq ($(DTB_NAMES),)
DTB_LIST := $(addsuffix .dtb,$(DTB_NAMES))
else
DTB_LIST := $(dtb-y)
endif
DTB_OBJS := $(addprefix $(obj)/dts/,$(DTB_LIST))

ifeq ($(TALKMAN_COMPAT_DTBS),1)
TALKMAN_COMPAT_DIR := $(srctree)/arch/arm64/boot/dts/mmo/compat
DTB_OBJS := $(TALKMAN_COMPAT_DIR)/talkman-camera-duke.dtb $(TALKMAN_COMPAT_DIR)/cityman-preserved.dtb
# Talkman E6 variant: Hill flash DTB derived from the pinned one (off by default).
ifeq ($(TALKMAN_HILL_FLASH),1)
TALKMAN_HILL_DTB := $(obj)/talkman-camera-hill.dtb
$(TALKMAN_HILL_DTB): $(TALKMAN_COMPAT_DIR)/talkman-camera-duke.dtb $(TALKMAN_COMPAT_DIR)/make-talkman-hill-dtb.sh $(TALKMAN_COMPAT_DIR)/make-talkman-hill-dtb.py FORCE
	DTC=$(objtree)/scripts/dtc/dtc sh $(TALKMAN_COMPAT_DIR)/make-talkman-hill-dtb.sh $< $@
DTB_OBJS := $(TALKMAN_HILL_DTB) $(TALKMAN_COMPAT_DIR)/cityman-preserved.dtb
endif
# Talkman FM variant: tuner reset pin as wired on the phone (tuner stays off
# until radio_silabs.enable=1).
ifeq ($(TALKMAN_FM),1)
TALKMAN_FM_DTB := $(obj)/talkman-fm.dtb
$(TALKMAN_FM_DTB): $(firstword $(DTB_OBJS)) $(TALKMAN_COMPAT_DIR)/make-talkman-fm-dtb.py FORCE
	python3 $(TALKMAN_COMPAT_DIR)/make-talkman-fm-dtb.py $(objtree)/scripts/dtc/dtc $< $@
DTB_OBJS := $(TALKMAN_FM_DTB) $(TALKMAN_COMPAT_DIR)/cityman-preserved.dtb
endif
# Talkman USB-C variant: UC120 Type-C PHY added to the Talkman DTB (off by
# default, needs CONFIG_USB_TYPEC_UC120 to do anything).
ifeq ($(TALKMAN_USBC),1)
TALKMAN_USBC_DTB := $(obj)/talkman-usbc.dtb
$(TALKMAN_USBC_DTB): $(firstword $(DTB_OBJS)) $(TALKMAN_COMPAT_DIR)/make-talkman-usbc-dtb.py FORCE
	python3 $(TALKMAN_COMPAT_DIR)/make-talkman-usbc-dtb.py $(objtree)/scripts/dtc/dtc $< $@
DTB_OBJS := $(TALKMAN_USBC_DTB) $(TALKMAN_COMPAT_DIR)/cityman-preserved.dtb
endif
# Talkman Glance variant: opt-in Duke panel LP1/LP2 DCS command sets
# (off by default; kernel also gates execution on mdss_dsi_panel.lp_mode_enable=1).
ifeq ($(TALKMAN_GLANCE),1)
TALKMAN_GLANCE_DTB := $(obj)/talkman-glance.dtb
$(TALKMAN_GLANCE_DTB): $(firstword $(DTB_OBJS)) $(TALKMAN_COMPAT_DIR)/make-talkman-glance-dtb.py FORCE
	python3 $(TALKMAN_COMPAT_DIR)/make-talkman-glance-dtb.py $(objtree)/scripts/dtc/dtc $< $@
DTB_OBJS := $(TALKMAN_GLANCE_DTB) $(TALKMAN_COMPAT_DIR)/cityman-preserved.dtb
endif
quiet_cmd_talkman_compat = CAT     $@
      cmd_talkman_compat = (cd $(TALKMAN_COMPAT_DIR) && sha256sum -c SHA256SUMS) && cat $(obj)/Image.gz $(DTB_OBJS) > $@
endif

$(obj)/Image: vmlinux FORCE
	$(call if_changed,objcopy)

$(obj)/Image-dtb: $(obj)/Image $(DTB_OBJS) FORCE
	$(call if_changed,cat)

$(obj)/Image.gz: $(obj)/Image FORCE
	$(call if_changed,gzip)

ifeq ($(TALKMAN_COMPAT_DTBS),1)
$(obj)/Image.gz-dtb: $(obj)/Image.gz $(DTB_OBJS) $(TALKMAN_COMPAT_DIR)/SHA256SUMS FORCE
	$(call if_changed,talkman_compat)
else
$(obj)/Image.gz-dtb: $(obj)/Image.gz $(DTB_OBJS) FORCE
	$(call if_changed,cat)
endif

install: $(obj)/Image
	$(CONFIG_SHELL) $(srctree)/$(src)/install.sh $(KERNELRELEASE) \
	$(obj)/Image System.map "$(INSTALL_PATH)"

zinstall: $(obj)/Image.gz
	$(CONFIG_SHELL) $(srctree)/$(src)/install.sh $(KERNELRELEASE) \
	$(obj)/Image.gz System.map "$(INSTALL_PATH)"
