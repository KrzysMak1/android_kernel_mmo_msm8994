#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Talkman E6 variant: derive the Hill-flash DTB from the pinned Talkman DTB used
# by TALKMAN_COMPAT_DTBS=1.  Only used when the kernel is built with
# TALKMAN_HILL_FLASH=1 (arch/arm64/boot/Makefile); the default build never
# runs it and keeps talkman-camera-duke.dtb byte for byte.
#
# What it writes follows the device tree binding of Himanshu Raj (hraj9258,
# github.com/hraj9258/android_kernel_mmo_msm8994, talkman-cam-clean, commit
# bb9466cbe5d10c71171ac884356499c0c7cebf81, file
# arch/arm64/boot/dts/mmo/msm8992-talkman-camera.dtsi, GPL-2.0) and the part ID
# check of Lorenzo Giannoccaro (giannoccarol, commit b33387258375a7df02b726e9c10ff4d3f95c2463):
#   Hill = ID 0x16 in register 0 at 8-bit 0x60 on CCI master 0
#   0x02..0x04 LED1..3 current, level in bits [7:5]
#   0x05 mode (0x19 normal, 0x00 on, 0x04 off), 0x06 droop, 0x07 timer
#   0x08 enable: 3 standby, 6 torch, 7 flash
# The register values and the two node layouts are theirs.  What is OURS here:
#   * the operating points: upstream uses level 4 (LOW) / 7 (HIGH); this
#     script defaults to the lowest levels that emit (1 and 2) because the
#     per-unit current is NOT calibrated and the part has no hardware
#     auto-off.  NOT 1:1 with Windows (Windows derives the currents from the
#     module NVM and the "B algorithm"; qccamflash8992.sys 0x40859C).
#     Override only deliberately:  TALKMAN_HILL_LOW_LEVEL / TALKMAN_HILL_HIGH_LEVEL (1..7)
#   * deleting /leds/flashlight: GPIO12 must have a single owner.
#
# Needs only dtc (the kernel's own scripts/dtc/dtc, passed in DTC=) and python3:
# the Android build chroot has no fdtget/fdtput.
set -eu
here=$(dirname "$0")
exec python3 "$here/make-talkman-hill-dtb.py" "${DTC:-dtc}" "$1" "$2"
