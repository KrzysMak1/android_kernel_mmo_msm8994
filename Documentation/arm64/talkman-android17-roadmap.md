# Lumia 950 (Talkman): Android 17 port, stage 0

Status: feasibility and acceptance criteria only. This document proposes no
kernel, device configuration or bootloader changes. Do not treat any compiled
artifact as a flashable release.

## Baselines

- Existing kernel: lineage-19.1, Linux 3.10.108, commit
  [10c1c277](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/commit/10c1c277cdefc86d7f2490f1519be0ad19398a86).
- Existing device tree:
  [baccc18e](https://github.com/KrzysMak1/android_device_msft_talkman/tree/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec).
  The public v27 hardware results apply to one RM-1104, not all Talkman units.
- Android baseline: [AOSP android-17.0.0_r2, manifest 8946a827](https://android.googlesource.com/platform/manifest/+/8946a827cad2f74782fc4aa96ce9196e56a40d15).
- New kernel candidate: [ACK android17-6.18, 2f3e3820](https://android.googlesource.com/kernel/common/+/2f3e382098ef130bec6414b2defdd53252d32848).
  This exact tree has the
  [Talkman/MSM8992 DTS](https://android.googlesource.com/kernel/common/+/2f3e382098ef130bec6414b2defdd53252d32848/arch/arm64/boot/dts/qcom/msm8992-msft-lumia-octagon-talkman.dts).
  Compare device-side choices with
  [Mainline4Lumia 5.15.164](https://github.com/Mainline4Lumia/android_kernel_msft_talkman/blob/c300e9b51bb76002c18a69453456bb00a8bff412/Makefile#L2-L5)
  and its [device tree](https://github.com/Mainline4Lumia/android_device_msft_talkman/tree/007e905bffa4c178bac27e42ba710005377309b9).
  Neither comparison establishes a boot or feature support for Android 17.

## Why these are two separate tracks

[PR #1](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/1) is an
opt-in socket-filter eBPF experiment for 3.10. It built both ways, but has not
booted or completed an on-device smoke test. A working smoke test would not
supply bpffs pin/get, cgroup/TC programs, or Android's required loader ABI.

In pinned AOSP r2, [NetBpfLoad.cpp](https://android.googlesource.com/platform/packages/modules/Connectivity/+/refs/tags/android-17.0.0_r2/bpf/loader/NetBpfLoad.cpp#757)
rejects kernels below 4.9 before loading any programs and applies later
platform-specific minima. Adding more 3.10 BPF interfaces does not remove that
gate. Do not falsify kernel versions, skip VINTF checks or disable security
policy to make tests pass. Use a newer kernel for the Android 17 path.

The [ACK matrix](https://source.android.com/docs/core/architecture/kernel/android-common#compatibility-matrix)
lists several supported kernel families besides 6.18, with specific release
and QPR restrictions. This is not a blanket 6.18 rule for upgrades. A bootable
community port is also not a claim of
[CDD](https://source.android.com/docs/compatibility/17/android-17-cdd),
VTS or CTS conformance.

## Checks completed

1. Compared the generated 3.10 opt-out mmo config with the
   [Android 16/6.12 reference fragment retained in the Android 17 r2 configs tree](https://android.googlesource.com/kernel/configs/+/0fa04baabcdbb9583a8441936679932a81b325de/b/android-6.12/android-base.config).
   Of 260 assignments (treating an explicit not-set as n), 180 match
   explicitly, four request n and are absent, 32 have a different value and
   44 positive requirements are absent. Examples: binderfs, PSI, cgroup BPF,
   BPF JIT, and inline filesystem encryption. These are cross-version config
   observations, not the number of patches needed or a compatibility test.
   Setting BPF_SYSCALL in PR #1 does not make the ABIs equivalent.
2. Preprocessed and compiled the pinned ACK Talkman DTS using DTC 1.7.2.
   Decompilation preserved model Microsoft Lumia 950 and compatible
   microsoft,talkman / qcom,msm8992. DTB: 30,757 bytes, SHA-256
   7f12e232952001f3c7b64d3e15776d179202cffa1fc695e71d24049f11327950.
   DTC reported an unnecessary PMIC address/size declaration and duplicate
   I2C/SPI unit address. This was an isolated DTB build, not a full kernel,
   dt-schema validation, boot, or peripheral test.

## Next reviewable PRs and acceptance gates

1. **Reproduce the legacy product boot artifact.** Pin the compiler and
   reproduce both 3.10 builds using the actual
   [BoardConfig switches](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/BoardConfig.mk#L87-L110),
   including the compatibility DTBs, Hill flash setting and image format.
   Compare effective configs, boot image layout and size, and compiled DTBs.
   PR #1's separate runtime gate is an actual RM-1104 boot, classic BPF
   regression test, and the privileged/unprivileged socket/map smoke tests
   under the existing policy. Do not flash automatically.
2. **Bring up pinned ACK on an isolated branch.** Reproduce the arm64 Image
   and Talkman DTB build with the prescribed toolchain. Verify the boot
   chain's format and placement requirements, DT schema and storage
   controller mapping before scheduling any device test. A controlled device
   boot must reach logs, storage and interactive shell before choosing this
   kernel as the production port base. If the boot or essential drivers
   fail, maintain a concrete blocker list and compare the same-model 5.15
   reference. No compatibility claim from a compiled DTB alone.
3. **Integrate Android in separately testable changes.** Obtain a report
   from actual images using checkvintf, list vendor/HAL ABI needs, and verify
   partition budgets, storage, binder, APEX layout and SELinux enforcing.
   Today's device tree declares FCM 3 and sets a permissive boot parameter;
   a new release must reconcile the actual HALs and policy, not edit labels
   or copy the permissive setting to get green checks. Keep proprietary
   vendor inputs local. Test stock NetBpfLoad/networking, display/touch,
   audio, modem, charging, suspend and camera before treating the port as
   usable. Camera regression coverage must separately compare the 32-bit
   legacy HAL, ION path and actual image output with the known Talkman
   baseline. Do not assume a camera driver or ABI is portable from 3.10.

Maintain 3.10 as the existing baseline while evaluating ACK. Keep draft PRs
separate and do not merge or publish flashable images based only on host
compilation.
