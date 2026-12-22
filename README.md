# Linux 3.10 kernel for the Lumia 950 (talkman) — LineageOS 19.1 port

Kernel for the Microsoft Lumia 950 (`talkman`, RM-1104, Qualcomm MSM8992) used by the unofficial
**LineageOS 19.1 (Android 12L)** port. Branch: **`lineage-19.1`**.

> **Work in progress.** Built and tested on one RM-1104 only. There is no release yet.

The tree is the Qualcomm CAF msm-3.10 kernel (`msm8994` family, version 3.10.108) as adapted for the
Lumia 950 / 950 XL by the Android4Lumia950 community (the `mmo` device trees) and continued by
archienz for LineageOS 18.1. The `lineage-19.1` branch keeps that whole history and adds the 19.1
work on top (commits after `0e1474a94d7`).

## What the 19.1 branch adds

| Area | Changes |
|---|---|
| Camera (`drivers/media/platform/msm/camera_v2`) | BU24210 OIS/AF actuator; the lens range is read from **each phone's own** camera NVM and its structure is checked (no unit-specific constants); ISP, CSID, CPP, flash and sensor changes for the native IMX230 sensor modes taken from Windows 10 Mobile |
| Power and modem | off-mode charger trigger, MBA (modem boot authenticator) loader fixes |
| Display | PCC colour calibration interface (used by the Lumia colour profile in Settings), full frame after a PCC change |
| Android 12L | binder and freezer support, security backports needed by the 12L userspace |
| Other drivers | boot black box (last kernel log), qcacld SoftAP start |
| Device tree | hall sensors, microSD, compatibility DTB snapshots (`arch/arm64/boot/dts/mmo/compat/`) |
| Config | `arch/arm64/configs/mmo_defconfig` for the 19.1 userspace |

Device tree sources: `arch/arm64/boot/dts/mmo/msm8992-mmo-talkman.dts` (Lumia 950) and
`msm8994-mmo-cityman.dts` (Lumia 950 XL, not tested with this branch).

## Build

The normal way is through the LineageOS tree: the device repository
[android_device_msft_talkman](https://github.com/KrzysMak1/android_device_msft_talkman) (branch
`lineage-19.1`) sets `TARGET_KERNEL_SOURCE := kernel/mmo/msm8994` and
`TARGET_KERNEL_CONFIG := mmo_defconfig`, and its `docs/local_manifest.xml` puts this repository at
that path. `m bacon` then builds the kernel together with the ROM.

Stand-alone build (GCC 4.9 aarch64 toolchain from the LineageOS prebuilts):

```
make O=out ARCH=arm64 mmo_defconfig
make O=out ARCH=arm64 CROSS_COMPILE=aarch64-linux-android- -j"$(nproc)"
```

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
flash and IMX230 work in their kernel forks). Full list: CREDITS.md of the device repository.

## Licence

GPL-2.0, see [COPYING](COPYING). The original Linux kernel README is kept as [README](README).
