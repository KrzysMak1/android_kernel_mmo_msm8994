# Local compatibility DTB snapshots

Talkman snapshot: extracted from the user's preserved original boot, then transformed by `work/camera-bringup/make-camera-dtb.py`: author camera/regulator/CCI/CSI nodes translated onto the bootable hardware baseline, unused sensors disabled, malformed Duke panel-off command truncated to its valid 9-byte command; GPIO12 torch label corrected to `led:flash_torch` to match the HAL and ueventd. Semantic verification and byte-preservation outside the allowlist: `candidate-manifest.json`. Rear IMX230 ID0x0230 and real preview/JPEG were tested on the user's Lumia950.

Cityman snapshot: unchanged secondary DTB from that preserved boot. This does not claim validated Lumia950XL support. These binaries are compatibility artifacts, not recovered original DTS source. Checksums are enforced when packaging.

`TALKMAN_COMPAT_DTBS=1` selects these snapshots for Image.gz-dtb while compiling current kernel C code normally. Without the flag, original source-built DTBs remain selected. Original hardware-branch DTBs currently fail to boot this phone; do not silently restore them in a release.

2026-10-29 microSD: `work/microsd-restore-20261029/make-sd-dtb.py` changes only the external SDHC2 node. The card-detect GPIO remained absent despite a real SDXC response, so the slot uses protocol probing at power-on with `qcom,nonhotplug` (physical card access requires battery removal). The low IO voltage is 1.85 V to satisfy the existing L13 regulator constraint; the previous 1.8 V request failed with EINVAL. All other properties, phandles and memory reservations remain unchanged, with a validated DTC roundtrip. See the hardware test report for read/write validation and limitations.

2026-10-27 feature restoration adds the measured Ducati front node (MCLK2 9.6MHz, reset104, CSI2), disables the separate scanner to release GPIO104, and restores author QUAT_MI2S/TAS2553 audio dependencies at the conservative PGA18 setting. Reproduction: make-camera-dtb.py -> front-candidate/make-front-dtb.py -> make-audio-dtb.py, with complete semantic manifests in work/camera-feature-restore. The resulting DTB SHA is enforced above. Front CSI2 actual preview and JPEG were observed, and audio card registration plus MP4 AAC encoding passed; provisional front OV5693 ISP tuning still needs replacement.

2026-10-27 AF restoration: make-eaca-dtb.py adds only the rear actuator link and explicit microsoft,talkman-eaca-actuator guard; it removes unrelated MTP actuator rail votes. The guarded kernel recognizes this phone's EACA/050A/IMX230 module and factory NVM checksum before any focus command. The new BU24210 descriptor is separate from the incompatible LC898212XD driver. Hardware busy polling and byte-position readback passed for 901/1190/901; Android contrast AF now completes and saves full-resolution JPEG. Optical accuracy and continuous AF are still being evaluated.

2026-11-01 sensor buses: the AP I2C controllers had been omitted from this
compatibility snapshot, leaving the installed sensors HAL unable to open
`/dev/i2c-4` and `/dev/i2c-7`. The narrow import adds those two controllers,
I2C4 pinctrl and aliases, and the existing LVS2 always-on vote. All unrelated
properties, camera/SD nodes, memory reservations and existing phandles are
preserved; new phandles are translated by provider path and uniqueness checked.
Reproduction: `work/accelerometer-fix-20261101/make-sensor-dtb.py`, pinned input
snapshots and `candidate/dtb-manifest.json` in the main workspace. The source
snapshot SHA now matches the sensor-bus DTB tested on the phone. Device-specific
accelerometer bias is handled separately by the HAL and a handset data file;
it is not embedded into this hardware description or generic ROM.

2026-11-01 Hall: an added gpio-keys node exposes measured active-low GPIO42
as SW_LID (wake capable) and GPIO75 as SW_MACHINE_COVER. Both pins were
physically exercised with a magnet and returned to idle. All existing DTB
properties, phandles and reservations are unchanged. Android uses its real
input policy; no fabricated events. Reproduction and physical test logs:
`work/hall-temperature-fix-20261101`. The matching source node is in
`common/talkman-hall.dtsi`; the compatibility DTB remains the boot-tested path.

2026-11-04 audio jack: the boot-tested snapshot now also carries the existing
`qcom,mbhc-insert-detect-inverted` Boolean on `/soc/sound`, matching
`common/audio.dtsi` and the kernel's already supported mechanical polarity.
Previously an empty physical jack was reported as LINEOUT and Android sent
media to that phantom device. With this one-property change, the empty-jack
status is zero, media routes to Speaker and communication to Earpiece; the
owner confirmed actual sound from both. Kernel code, other DT properties,
phandles, reservations and the secondary DTB are unchanged. Reproduction and
boot readback evidence: `work/audio-fix-20261104/repack-jack-polarity.py` and
`boot-manifest.json` in the parent workspace. This snapshot is now the input
for subsequent `TALKMAN_COMPAT_DTBS=1` builds, so the jack fix is retained.

2026-12-12 actuator VAF: `qcom,actuator@0` again carries `cam_vaf-supply`
(pm8994_l23, 2.85 V, op-mode 100000, as on the disabled `qcom,actuator@1`).
The 2026-10-27 assumption that the rear sensor owns the L23 vote was wrong:
the userspace sensor power sequence enables only L25/L29, so the VCM had no
drive power. I2C, busy polling and position readback still passed while the
lens never moved. With the supply, PDAF phase/DAC slope went from ~0 to
0.84–0.91 and the lens moves visibly. The fdtput-only change and phone tests are in
`work/camera-re16-20261211/boot-vaf` and `phone/RAPORT-TESTOW.md`.

2026-12-22 USB-C (opt-in): `TALKMAN_USBC=1` derives `talkman-usbc.dtb` from
the Talkman snapshot (or its Hill variant) with `make-talkman-usbc-dtb.py`.
The pinned files and their checksums are unchanged. The script rewrites only
the SPI10 controller with its pins 53-56 (the unused MTP ice40 child becomes
the UC120) and adds `qcom,otg-without-usbid` to the charger; it stops if the
input does not match. Without the flag nothing changes. Not yet booted on a
phone.

2026-12-23 microSD power: the Hill variant drops `regulator-always-on` from
L21 and L13 so that switching the slot off really removes card power (the
Windows PEP does the same). The pinned files are unchanged, so a build without
`TALKMAN_HILL_FLASH=1` keeps the old behaviour. Not yet booted on a phone.
