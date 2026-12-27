# Linux 3.10 kernel for the Lumia 950 (talkman) — LineageOS 19.1 port

Kernel for the Microsoft Lumia 950 (`talkman`, RM-1104, Qualcomm MSM8992) used by the unofficial
**LineageOS 19.1 (Android 12L)** port. Branch: **`lineage-19.1`**.

> **Work in progress.** Built and tested on one RM-1104 only. There is no release yet.
> State of this page: 27 December 2026.

**Quick links:** [what was added](#what-the-191-branch-adds) · [status](#status) · [device trees](#device-trees) ·
[build](#build) · [switches](#kernel-switches) · [ROM](https://github.com/KrzysMak1/android_device_msft_talkman)

The tree is the Qualcomm CAF msm-3.10 kernel (`msm8994` family, version 3.10.108) as adapted for the
Lumia 950 / 950 XL by the Android4Lumia950 community (the `mmo` device trees) and continued by
archienz for LineageOS 18.1. The `lineage-19.1` branch keeps that whole history and adds the 19.1
work on top (commits after `0e1474a94d7`).

## What the 19.1 branch adds

| Area | Changes |
|---|---|
| Flash | optional Hill three-LED driver, which reads the calibration from the phone itself and has its own current, time and battery limits |
| Camera (`drivers/media/platform/msm/camera_v2`) | BU24210 OIS/AF actuator; the lens range is read from **each phone's own** camera NVM and its structure is checked (no unit-specific constants); ISP, CSID, CPP, flash and sensor changes for the native IMX230 sensor modes taken from Windows 10 Mobile |
| Core | three `fs/pnode.c` fixes from newer kernels: mounts without a peer group were treated as one group, which could end in a kernel panic when a volume was mounted |
| Storage | the microSD supplies are really switched off, so the card gets its fast mode back after sleep; exFAT driver (Samsung sdFAT, 2.2.0-3arter97) next to FAT, ext4 and NTFS through FUSE |
| USB Type-C | UC120 PHY driver (CC, VBUS, PD), **off by default** (`uc120.mode=0`) and not tested on a phone |
| FM radio | description of the Si47xx tuner, **off by default**; it is not known whether the chip is fitted |
| Charging | follows the Windows driver of this phone: at most 1.5 A input (3 A from USB-C is off by default), 2.5 A up to 4.22 V and then 1.6 A up to 4.4 V, 500 mA at 16 °C and below, nothing at 0 °C and below, 5 V only |
| Power and modem | off-mode charger trigger, MBA (modem boot authenticator) loader fixes |
| Display | PCC colour calibration interface (used by the Lumia colour profile in Settings), full frame after a PCC change; the DSPP blocks (input LUT, PCC polynomial, output LUT) can be used together with partial update (`fb0/talkman_pp`) |
| Android 12L | binder and freezer support, security backports needed by the 12L userspace |
| Other drivers | boot black box (last kernel log), qcacld SoftAP start |
| Device tree | hall sensors, microSD, compatibility DTB snapshots (`arch/arm64/boot/dts/mmo/compat/`) |
| Config | `arch/arm64/configs/mmo_defconfig` for the 19.1 userspace |

## Status

| Part | State on the tested RM-1104 |
|---|---|
| Boot, display, touch, Wi-Fi, Bluetooth, modem, audio, USB, microSD | works |
| Rear camera (IMX230) with lens movement and optical stabilisation, front camera | works |
| microSD | FAT32, exFAT (up to 2 TB), NTFS and ext4 tested with image files on the phone; a 256 GB card stays in DDR50 / 1.8 V after its power was cut (5 of 5 cycles) and reads 38-44 MB/s. Emoji in exFAT names work (checked on the phone with a 256 GB image); the long-name fix is tested on a computer only |
| Charging | the limits were read back from the charger registers on the phone. **Not tested yet:** a full cycle, a wall charger, the cold and hot zones |
| zram | LZO by default; LZ4 is built in and can be chosen with `comp_algorithm`. Both passed a 96 MB write and read test on the phone; LZ4 was not clearly faster and compressed the same |
| CPU sleep | power collapse is used; the two shallow states are off on purpose, as on the Nexus 5X |
| Default flash driver | simple on / off |
| Hill three-LED flash driver (optional build) | torch works; the photo flash with the Windows profile completes without I2C errors but gives **no light** yet. The newest fault handling is tested offline only |
| USB OTG, Display Dock | not working |
| Security | the worst generic holes known to us are patched; the old Qualcomm drivers (GPU, ION, Wi-Fi, camera) still have many known CVEs |
| Android 13 and later | not possible, there is no eBPF in 3.10 |

The status of the whole ROM is in the
[device repository](https://github.com/KrzysMak1/android_device_msft_talkman#status-at-a-glance).

## Device trees

| File | Phone |
|---|---|
| `arch/arm64/boot/dts/mmo/msm8992-mmo-talkman.dts` | Lumia 950 |
| `arch/arm64/boot/dts/mmo/msm8994-mmo-cityman.dts` | Lumia 950 XL, not tested with this branch |
| `arch/arm64/boot/dts/mmo/compat/` | ready-made device trees that the ROM really boots with |

**The ROM needs `TALKMAN_COMPAT_DTBS=1`.** The device trees built from the sources above do not boot
the tested phone at the moment. With the flag, `Image.gz-dtb` uses the checked copies from `compat/`,
which start from the device tree of a boot image that worked. Every change to them is explained in
[compat/README.md](arch/arm64/boot/dts/mmo/compat/README.md).

## Build

The normal way is through the LineageOS tree. The device repository
[android_device_msft_talkman](https://github.com/KrzysMak1/android_device_msft_talkman) (branch
`lineage-19.1`) selects `mmo_defconfig` and the right flags, and its `docs/local_manifest.xml` puts
this repository at `kernel/mmo/msm8994`. `m bacon` then builds the kernel together with the ROM.

Stand-alone build with the GCC 4.9 aarch64 toolchain from the LineageOS prebuilts:

```
make O=out ARCH=arm64 mmo_defconfig
make O=out ARCH=arm64 CROSS_COMPILE=aarch64-linux-android- TALKMAN_COMPAT_DTBS=1 -j"$(nproc)"
```

The result is `out/arch/arm64/boot/Image.gz-dtb`. The usual build is the ROM build; this stand-alone
command is given as a starting point.

| Build flag | Effect |
|---|---|
| `TALKMAN_COMPAT_DTBS=1` | use the device trees from `compat/`; needed for a phone that boots |
| `TALKMAN_HILL_FLASH=1` | add the three-LED flash driver; without it the driver is not compiled at all |
| `TALKMAN_GLANCE=1` | device tree with the low power commands of the panel (Glance) |
| `TALKMAN_USBC=1`, `TALKMAN_FM=1` | device tree nodes for the UC120 USB-C driver and the FM tuner |
| `TALKMAN_USB_SS=1` | USB 3.0 in the device tree. **Never run on a phone**: needs a separate test image and a way back without adb |
| `TALKMAN_DP=1` | node for the ANX7816 bridge (chip identification only, no video). Never run on a phone |

> **Flash driver safety.** The LEDs can overheat or drain the battery quickly. Do not raise the
> current limits and do not bypass the check of the phone's own flash calibration.

## Kernel switches

They are module parameters under `/sys/module/<module>/parameters/`, meant for tests. The ones below
are off by default.

| Parameter | Source | Purpose |
|---|---|---|
| `talkman_cci_ack_stamp` | `sensor/msm_sensor.c` | time stamp of the moment when new exposure values reach the sensor |
| `talkman_eaca_ois_powerdown_standby` | `sensor/actuator/talkman_eaca_actuator.inc` | puts the stabiliser to standby before power off |
| `talkman_sensor_trace`, `talkman_pdaf_trace`, `talkman_winmodes_trace` | `sensor/msm_sensor.c` | extra camera logs |

Paths are relative to `drivers/media/platform/msm/camera_v2/`.

Added on 27 December 2026. The kernel boots and runs on the tested phone with all of them off; **the
functions behind them were not tried on a phone yet**.

| Parameter | Source | Purpose |
|---|---|---|
| `hbm_allow` | `mdss_hbm.h` | allow the 400 and 550 nit panel modes through `/sys/class/graphics/fb0/talkman_hbm` |
| `lp_mode_enable` | `mdss_dsi_panel.c` | Glance: keep the panel on in low power mode |
| `safety_timer`, `win_charge_profile` | `qpnp-smbcharger.c` | charge safety timer; float and recharge voltages of Windows. Try them one at a time |
| `fg_fix` | `qpnp-fg.c` | keep the charge counter in step with the battery percent |
| `talkman_l22_off`, `talkman_l14_off`, `talkman_l17_off` | `drivers/regulator/core.c` | cut the touch, display and front camera rails when idle |
| `preserve_failed_suspend` | `cnss_pci.c` | softer recovery after a failed Wi-Fi suspend |
| `ss_allow` | `dwc3-msm.c` | allow USB 3.0 on the next session (needs `TALKMAN_USB_SS=1`) |

One change is active by default: wireless charging is limited to 700 mA, as in Windows (it was 900 mA).

## Reporting problems

Open an issue in the device repository and attach `adb shell dmesg`. Remove your IMEI, serial number
and other personal data from the log first.

## Related repositories

| Repository | Role |
|---|---|
| [android_device_msft_talkman](https://github.com/KrzysMak1/android_device_msft_talkman) | Device tree, build and install guides, [CREDITS.md](https://github.com/KrzysMak1/android_device_msft_talkman/blob/lineage-19.1/CREDITS.md) |
| [talkman_camera_app](https://github.com/KrzysMak1/talkman_camera_app) | "Aparat Lumia" camera app |
| [talkman-port-notes](https://github.com/KrzysMak1/talkman-port-notes) | Research notes, round patches, tools |

## Credits

Linux kernel developers; Qualcomm / Code Aurora Forum (msm-3.10); the Android4Lumia950 community
(https://github.com/Android4Lumia950/android_kernel_mmo_msm8994), including sonic011gamer (the `mmo`
device trees for talkman and cityman); archienz (18.1 kernel fork); giannoccarol and hraj9258 (camera
flash and IMX230 work in their kernel forks). Details of the flash work:
[talkman-credits.txt](Documentation/arm64/talkman-credits.txt). Full list: CREDITS.md of the device repository.

## Licence

GPL-2.0, see [COPYING](COPYING). The original Linux kernel README is kept as [README](README).
