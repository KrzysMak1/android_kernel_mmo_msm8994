# Lumia 950 (Talkman): Android 17 port, stage 0

Status: feasibility and acceptance criteria only. This document proposes no
kernel, device configuration or bootloader changes. Do not treat any compiled
artifact as a flashable release.

## Decision (2026-12-21)

The target stays on the actual Talkman Linux 3.10.108 kernel. The ACK 6.18
work below is a completed comparative probe, not the implementation path.
Keep each backport isolated, tested, and proposed as a draft PR. Android 17
runtime compatibility remains an open and unsupported goal on this kernel.

## Baselines

- Existing kernel: lineage-19.1, Linux 3.10.108, commit
  [10c1c277](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/commit/10c1c277cdefc86d7f2490f1519be0ad19398a86).
- Existing device tree:
  [baccc18e](https://github.com/KrzysMak1/android_device_msft_talkman/tree/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec).
  The public v27 hardware results apply to one RM-1104, not all Talkman units.
- Android baseline: [AOSP android-17.0.0_r2, manifest 8946a827](https://android.googlesource.com/platform/manifest/+/8946a827cad2f74782fc4aa96ce9196e56a40d15).
- Historical comparison kernel: [ACK android17-6.18, 2f3e3820](https://android.googlesource.com/kernel/common/+/2f3e382098ef130bec6414b2defdd53252d32848).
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
gate. The stock loader cannot run on this 3.10 kernel; any supported
compatibility claim is out of scope until the actual constraints are met.
Do not falsify kernel versions, skip VINTF checks or disable security policy
to make tests pass.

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

## Active 3.10 stages and acceptance gates

1. **Verify the eBPF base.** PR #1 supplies opt-in privileged socket filters.
   Reproduce the actual product boot image using the
   [legacy BoardConfig](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/BoardConfig.mk#L87-L110),
   then boot a controlled Talkman test image and run the classic and
   privileged/unprivileged checks before claiming device support. The PR's
   successful host builds are not a device result.
2. **Backport one missing BPF capability at a time.** Start with optional
   bpffs object pin/get on top of PR #1. Validate build on/off, mount and
   inode permissions, access checks, object lifetime across fd close and
   unlink, and classic BPF/seccomp regression. Keep the existing default
   configuration and policy unchanged. Separate map/program semantics,
   cgroup/traffic-control integration and networking tests into later work;
   do not assume loading one object is equivalent to Android networking.
3. **Map the rest of the real userspace dependencies.** Pin the userspace
   consumers for binder/IPC, storage/encryption, cgroups and pressure
   accounting, namespaces, security policy and ordinary syscalls. Inventory
   what the shipping tree already implements and confirm behavior with
   minimal tests. Land each coherent dependency as a separate patch series
   and test opt-in, opt-out and relevant regressions. Integrate VINTF, APEX,
   vendor ABI and partition checks only against actual assembled images.
4. **Report the stock Android 17 blocker separately.** With the actual
   kernel version, the pinned AOSP loader fails its unconditional version
   gate regardless of feature parity. Keep that failure visible. Do not
   bypass version, verifier or SELinux checks, and do not call the result an
   Android 17 port based on a config diff or a successful kernel build.


## Backport progress and newer confirmed gaps

- [PR #3](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/3):
  optional bpffs pin/get. QEMU ARM64 passed both opt-in and opt-out tests;
  the old product configuration remains unchanged.
- [PR #4](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/4):
  atomic no-replace rename of staged pins, including AArch32 compat QEMU.
- [PR #5](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/5):
  access modes for reopening pinned BPF objects, with native and compat QEMU
  access checks. No wider BPF permission has been added.
- [PR #6](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/6):
  memory-pressure accounting and read-only PSI. Counter tests passed under
  bounded reclaim in one- and two-CPU QEMU guests. This does not yet supply
  threshold write/poll or working lmkd.

- [PR #7](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/7):
  optional real memory PSI thresholds and poll events. Product build and
  bounded UP/SMP QEMU tests passed; not complete lmkd integration.
- [PR #8](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/8):
  bounded BPF metadata and lifetime-scoped IDs. ARM64 and AArch32 guest
  tests passed; the modern loader gates remain unchanged.

- [PR #9](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/9):
  optional real pidfds and process-exit events. Product build and native/
  compat QEMU tests passed, including PID reuse checks.
- [PR #10](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/10):
  per-CPU BPF array maps. Native and compat passed with two possible CPU slots,
  including a run with only one online CPU.
- [PR #11](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/11):
  v1 cpuset_v2_mode. Actual CPU offline/online tests passed for both opt-in
  and legacy behavior; this is not unified cgroup2.

- [PR #12](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/12):
  bounded longest-prefix BPF maps with type-specific creation flags; native
  and compat QEMU tests passed. No network enforcement inferred from the map.
- [PR #13](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/13):
  standalone opt-in kernfs with diagnostic lifetime tests. It does not
  convert sysfs or register cgroup2; per-CPU reference lifecycles and the
  actual unified hierarchy are separate prerequisites.

Pinned Android 17 R2 also exposes independent gaps:

- [lmkd monitor initialization](https://android.googlesource.com/platform/system/memory/lmkd/+/refs/tags/android-17.0.0_r2/lmkd.cpp#3554)
  requires the PSI threshold ABI. A read-only /proc/pressure/memory is not
  that ABI.
- [lmkd process registration](https://android.googlesource.com/platform/system/memory/lmkd/+/refs/tags/android-17.0.0_r2/lmkd.cpp#1125)
  requires pidfd_open. The Talkman tree does not define the syscall, and a
  raw integer PID is not an equivalent replacement. This needs a separate
  process-lifetime and signal-permission implementation/test.
- When cgroups are available, [init service startup](https://android.googlesource.com/platform/system/core/+/refs/tags/android-17.0.0_r2/init/service.cpp#734)
  invokes createProcessGroup, whose [Android 17 implementation](https://android.googlesource.com/platform/system/core/+/refs/tags/android-17.0.0_r2/libprocessgroup/processgroup.cpp#888)
  targets the unified hierarchy. The 3.10 baseline has cgroup v1 and its
  shipping config has MEMCG disabled. Treat real cgroup-v2 behavior as a
  separate port, not something a directory alias or version label can provide.
  Test hierarchy, membership, delegation and process cleanup semantics before
  enabling it on the phone.
- Existing Qualcomm vendor integration and the stock AOSP BPF version gate
  remain separate issues. Do not treat any individual backport or emulator
  result as Android 17 readiness.


## Combined kernel check (not an Android image)

A disposable worktree combined [PR #8](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/8)
head ea3dd97b8d1fb13adbf304c978e8697e2c344cde with the independent
[PSI/pidfd stack through PR #9](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/9)
head c6d0306bb5b41b832b265798a2943926e5158277. The source delta applied
without conflicts; integration tree b15a9a90dc5639e0985d3eddda98b6175304431a.
The ARM64 mmo product config with the experimental options compiled the
touched VFS, BPF, scheduler, PSI, pidfd and native/compat syscall targets.
No combined full product Image.gz-dtb was built in that initial check.

A second local combination included #10 (per-CPU BPF arrays) on the BPF side
and #9 on the PSI/pidfd side. Tree a048addc9a0ab2c501b8bf248b78ea9c4e8dda8a
built the full opt-in mmo kernel, modules and Image.gz-dtb with
TALKMAN_COMPAT_DTBS=1 and TALKMAN_HILL_FLASH=1: 8,997,057 bytes, SHA-256
1efd76b7b1a40c18ef1d5b0ca5d7fb3c39464f66be74b0af912f55d491ec8f62.
BPF per-CPU operations, PSI monitor, pidfd and Hill symbols linked. That
image was not booted; it does not demonstrate camera or hardware function.
Default configuration and all public branches were left unchanged by the
integration exercise. Separate #11 cpuset testing is not part of this tree.

One combined ARM64 QEMU Image booted separately into three isolated
test initramfs files, with no external NIC. That same image passed BPF
object metadata (native and AArch32), pidfd (native and AArch32), and
PSI pressure/poll (two vCPUs and a synthetic read-only disk). The two
PID1 fixtures that require a specific emulator-only UTS tag were built
against the exact combined tag without changing the product version or
the guest kernel source. Successful guest markers were followed by
System halted. This verifies coexistence of these backports in the VM,
not hardware parity, a bootable Android ROM or a production stack.

### Combined #12/#13 and existing Binder ABI

A local test tree `261427dc4a9aeff741d708f79475099ada4af7b7`
combined the exact #12 and #13 source changes atop their shared
history, without updating either PR branch. A single ARM64 Linux
3.10.108 QEMU Image (SHA-256
`9e37ee4aafc5c9d8e1d6e7f42f9f3febafbd57babc4e06d233a76b45109e1484`)
passed the independent cpuset-v1 (including hotplug), kernfs and LPM
tests on two virtual CPUs. The same image booted separately into a
Binder probe: the native ARM64 and AArch32 programs both received
protocol 8 from binder, hwbinder and vndbinder, and an ARM32 process
sent an exact ordinary request to the ARM64 vndbinder endpoint and
received the verified reply. This was the existing kernel Binder
driver, without Android services or Android SELinux policy; no
device-camera access or full Android Binder compatibility is proved.

[#14](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/14)
separately validates the default-off per-CPU reference foundation for
future cgroup state lifetime. Two QEMU SMP runs proved a sched-RCU
handoff across CPUs and exactly one release after racing references.
This library is not wired into cgroup v1 or v2 and was not in the
combined image described above.

### Combined #14/#15

[PR #15](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/15)
adds the bounded global LRU_HASH map as required by two netd caches;
it does not attach or run netd's Android policy programs. A further
local combined tree `16519206f0d95dd8f1788888ff3f88c2ea94c18d` overlays
both tested #14/#15 changes onto the combined history above.
The resulting QEMU image (SHA-256
`39bb498754c1dd967c23a1e1833a73f8410491e065c6808a408a25d75ade100e`)
passed all five separate two-vCPU boots: LRU_HASH (native and compat),
Binder v8 mixed ABI, v1 cpuset, kernfs, and LPM (native and compat).
The per-CPU reference selftest passed during each boot. This is
integrated VM evidence, not a boot report for the handset.

The [exact combined source commit](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/commit/507b7a350ef4f3f04bf2f31ec7d71ea02259b3e9)
also built the full opt-in mmo kernel and 17 modules with
`TALKMAN_COMPAT_DTBS=1 TALKMAN_HILL_FLASH=1`. The two diagnostics stayed
off. `Image.gz-dtb` was 9,010,946 bytes, SHA-256
`a121709211cebb6068d75fc12eb621266e8c02868bb259d81bd575bb3469b9eb`.
Both appended DTB blobs were individually parsed and matched the
prior Hill/Cityman variant byte for byte. The product image was not
booted or released. Matching DTBs does not validate drivers on the
physical handset. Comparison with the pinned stock source found no direct edits
in the hardware driver, sound, arm64 DTS or arm64 defconfig trees;
the module path list also matches the previous full product build.
These are static checks, not a substitute for same-device testing.

[PR #16](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/16)
preserves synchronous cgroup v1 teardown while separating its
existing CSS lifecycle phases. Both the exact parent and the proposed
change passed twelve identical cpuset/freezer lifecycle rounds in
QEMU. The patch does not change how CSS counts refs or add cgroup2.

### Combined #16/#17

[PR #17](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/17)
adds genuine CLOCK_BOOTTIME to the existing socket interpreter. With
no JIT or netd attachment implied, native and AArch32 socket tests
compared it against actual userspace CLOCK_BOOTTIME.

A local combined #16/#17 QEMU tree
`2999cfad497fbc9ad6d66c23bf9c19ecf8ff416e` with kernel image SHA-256
`6076380266a99c700a057e4ed6449e8d6b3c6b7e3f9e3457f143955efb82db52`
passed six isolated guests: CLOCK_BOOTTIME, cgroup v1 teardown,
LRU_HASH, cpuset, kernfs, and basic mixed-ABI Binder. The stronger
separate Binder compatibility gate remains unresolved; basic IPC
does not establish Android's full Binder/cgroup service behavior.
The later #16/#17 tree was not included in the full product build
reported above.

### Early userspace fd primitives

The existing 3.10 kernel provides the control fds used by
[AOSP init's property wakeup](https://android.googlesource.com/platform/system/core/+/refs/tags/android-17.0.0_r2/init/init.cpp#150),
[init child monitoring](https://android.googlesource.com/platform/system/core/+/refs/tags/android-17.0.0_r2/init/service.cpp#849)
and core services. On the exact combined #16/#17 QEMU image above,
ordinary static native and AArch32 programs both passed epoll of
eventfd, signalfd SIGCHLD for their own child, CLOCK_MONOTONIC
timerfd expiration, and a local UNIX seqpacket including the ordinary
sender credentials. The gate did not execute init, lmkd, framework,
or Android sepolicy. No backport was needed for these specific fd
primitives; they do not close lmkd's separate vmstat and cgroup gaps.
The standard Talkman product still links its legacy in-kernel
low-memory killer; the [vendor implementation registers a shrinker](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/blob/10c1c277cdefc86d7f2490f1519be0ad19398a86/drivers/staging/android/lowmemorykiller.c#L553-L572).
Integrated memory validation must identify which policy makes
decisions instead of assuming userspace lmkd owns them after a
build. This track has not changed the existing driver or its
configuration.
A subsequent native and AArch32 ordinary own-child pidfd check passed
on both the #14/#15 and #19/#20 QEMU images: quiet until its own child
exited, then EPOLLIN and the exact wait status. No signal was sent.
[PR #18](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/18)
includes the two ordinary source fixtures and their disposable setup.
The exact earlier QEMU tree through #16/#17 is
[publicly pinned](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/commit/d067e80b01df12d897e044df6b661a7daecd085f).

### Initial vmstat progress and bounded packet access

[PR #19](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/19)
adds absolute packet byte reads for the existing socket interpreter,
over an already verifier-initialized stack slice. Native and AArch32
QEMU backed normal, scatter/gather and short packet behavior.
Relative headers, initialized output modeling and the Android netd
packet path are not established.

[PR #20](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/20)
exposes `pgscan_direct` and `pgscan_kswapd` as real global totals from
the same snapshots as the existing zone counters required by
[AOSP lmkd](https://android.googlesource.com/platform/system/memory/lmkd/+/refs/tags/android-17.0.0_r2/lmkd.cpp#2774).
Two actual read-only A/B QEMU snapshots kept all old field order
through short reads and rewind, and the two new fields matched their
zone totals. The quiet guest did not exercise nonzero reclaim;
synthetic formatter tests covered nonzero and wrap. Global
[PR #21](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/21)
adds a distinct opt-in global `pgrefill` event (not old-zone summation,
not targeted memcg). Both configurations booted with matching schemas
apart from the one real field. A quiet guest produced zero, while
synthetic tests of the kernel branch covered nonzero global and
targeted cases. Workingset refault and full lmkd remain unverified.

[PR #22](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/22)
adds a real socket-owner UID helper for the existing interpreter,
only where ownership is established by the skb. Native and AArch32
fixtures checked independent sender/socket owners and absent-socket
overflow. No Android routing or remapped namespace result.
[PR #23](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/23)
adds exact-entry deletion for future page-cache work; old callers
are unchanged and no working-set metric is emitted.
[PR #24](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/24)
adopts exact-entry deletion only in the existing shmem swap-removal
path. Synthetic matching, mismatch and release-order tests passed;
native targeted object and normal tmpfs QEMU checks passed without
active swap. No real swap or workingset-refault claim.
[PR #27](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/27)
adds a v3.15-style built-in bounded queue for future bookkeeping.
Both default-off and opt-in QEMU states passed; the enabled test
checked private items, exact walk budgets and legal lock-drop
restarts. No production callers, shadow data, shrinker, or runtime
working-set counters were added.
[PR #29](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/29)
moves only the identical ordered shmem entry walker and four
existing call sites into a built-in helper. Ordinary tmpfs
and reviewed private sparse-page fixtures passed, and the
`CONFIG_SHMEM=n` image linked. No active swap or typed shadow
entries were generated; real refault remains unimplemented.
[PR #31](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/31)
adds only internal occupied slot observation under the existing
writer serialization, with no callers or address output.
A private validated tree and no-swap QEMU checks passed.
It adds no ownership, node-retirement machinery, shadow data,
or refault counters. Local #31 integration tree
`002b578b1bbf4c0b2606ad598e401324d8dbfe96` (clean QEMU Image SHA-256
`610f1c22d9fd53c76690f0ae44b775772039ddbe4bf51bd6765746d6683756b5`)
passed regular no-swap tmpfs, process/memory fds and readonly-map
boots separately. That clean image did not include the private
leaf/slot fixture used on the exact #31 commit.
[PR #32](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/32)
moves the exact existing shmem page-vector compaction into an
internal helper with only its original callers. No opaque entries
are newly created and ordinary no-swap checks passed. The clean #32
integration tree `e553fd80871ed6369ff5efca8d883bff43ed8d23` (QEMU
Image SHA-256 `cac9a470f082e1373c208977b9c9630a032911c9def0b55564891b3ca256e385`)
passed tmpfs, program readonly and process/memory fd regressions.
Neither real swap nor working-set refault is established.

### Combined product through #32

The [exact clean source](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/commit/469afb32f37772028afb6c8e7b84ab73819f6c97)
(tree `e553fd80871ed6369ff5efca8d883bff43ed8d23`) passed full opt-in
mmo with all 17 modules. `Image.gz-dtb` was 9,013,535 bytes,
SHA-256 `d11a9748032943bc01ecaf3c612a34d9f330506e14bf998fcb193b1e82bdcb2b`.
Both respective stock/opt-in configs, module paths and both DTBs
matched the previous product. Neither image was booted on a phone.

Read-only ext4/VFAT baseline on exact standalone #32 source:
two synthetic scratch volumes were attached host-enforced read-only.
The guest checked read-only block state, mounted each filesystem,
listed and read its known test file, closed and unmounted. Host
image digests were unchanged. This tested ordinary bare-kernel
read behavior only; on-device partitions, writes and journal
recovery, FUSE/sdcardfs, and the future working-set exit/ownership
logic were not tested. No product, device or policy change.

Ordered ext4 baseline on the same exact clean QEMU Image used a
new synthetic volume. A normal create/write, file fsync, rename,
directory fsync and clean unmount completed in data=ordered mode.
A second boot mounted the disk with host-enforced read-only
access, read back the exact renamed file and unmounted cleanly.
No crash replay, device write, encrypted storage, pressure, or
future mapping-exit/reclaim behavior was tested.

### Event wait and VFAT through #34

[Draft #33](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/33)
adds genuine optional `epoll_pwait2` at canonical syscall 441 on ARM64 and
AArch32. Android 17 r2 Bionic calls the entry point directly. Disabled
or unpatched guests return `ENOSYS`; earlier syscall slots are unchanged.
Isolated enabled guests passed the ordinary eventfd readiness, timeout
and temporary signal-mask cases on both ABIs. The separate cumulative QEMU
tree passed an ordinary own-child exit through `pidfd_open` and
`epoll_pwait2` on both ABIs. No SELinux policy, boot gate, defconfig,
vendor driver, device-tree, or Android settings are changed.

[Draft #34](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/34)
backports the upstream VFAT `time_offset` parser range ±1440 minutes.
Android 17 r2 vold can generate +840 minutes for UTC+14, previously
rejected by this kernel's ±720 bound. Exact standalone and cumulative
ARM64 QEMU guests with a host-enforced read-only synthetic VFAT disk
accepted +840 and ±1440 with the correct timestamp deltas, rejected
±1441 and left ordinary old offsets and all disk bytes unchanged. This
does not exercise Android vold, encryption, or phone storage.

The full combined [#34 experiment](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/tree/experiment/talkman-310-integration-34)
is commit `7aebf7f086b494d268b4b6468c3ea50892eb7296` and tree
`44a16558c6d84a3202a15c7f360859a8133f8b59`. The real mmo product
target linked 17 modules and preserved both DTB payloads byte for byte.
Cumulative bare QEMU passed the VFAT and both-ABI fd tests. These are
build and isolated normal-path test gates, not an Android image,
device-parity result, or authorization to flash.

### Storage userspace boundary

The public Talkman [runtime fstab](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/rootdir/etc/fstab.talkman#L13-L27)
contains an old encrypted-data option on the non-voldmanaged data
row. The pinned [AOSP 17 r2 libfstab runtime parser](https://android.googlesource.com/platform/system/fs/fs_mgr/+/refs/tags/android-17.0.0_r2/libfstab/fstab.cpp#374)
rejects that legacy option outside the recovery context. The bare
filesystem passes above do not establish that the current fstab
can be used unchanged by Android 17, nor that the encryption
backend is supported. Preserve user data and require an
authenticated supported encrypted-storage path; no fstab,
encryption flag, policy, keys or device data were changed.
[PR #25](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/25)
adds the genuine network-order socket protocol field, as a single
read-only 32-bit UAPI access backed by a zero-extended kernel scalar.
Both guest ABIs preserved legacy length and classic host-order
semantics. No IPv6 runtime, complete parser or routing claim.
[PR #26](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/26)
adds the actual read-only packet mark for an optional R2 trace
prerequisite. Native and AArch32 retained the full value, old
field behavior, and existing SO_MARK restrictions. No traces,
writes, or interface identity was added.
[PR #28](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/28)
implements real syscall-side map freeze. Both guest ABIs passed
writable FD checks, dup/pin/reopen persistence and no new mutations
after successful freeze against a concurrent writer. Ordinary BPF
program writes are a separate policy and unchanged. Read-only
BPF-program access flags and relocated global data are distinct
requirements of the AOSP loader.
[PR #30](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/30)
adds program-readonly array semantics: verified lookup remains
available, while direct/atomic writes and mutating helpers are
rejected for the flagged map. Existing ordinary arrays and the
separate syscall permission/freeze path are retained. The normal
AOSP global-data relocation is still held: it requires checked
map ownership plus section offset across aliases; it must not be
treated as a map FD, raw immediate or substitute pointer mode.

### Combined #21/#22

With opt-in global pgrefill, a local combined QEMU tree
`8e0625c3968c00ed331f962010ec69d6dcfe8bfe` (Image SHA-256
`f88c5adfee72586f7ddb72fa4b357d20c83e56b07d23210008691fd8df84ddbc`)
passed five independent boots: socket UID, actual quiet vmstat
schema, owned early-init/pidfd/classic-memfd operations, absolute
skb reads and cgroup v1 teardown. This combined QEMU result does
not include PR #23, Android services or hardware.

### Combined product through #23

The exact [integration checkpoint](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/commit/51c570c67d15471f36c60c2710133fdf8da0e11f)
uses verified source tree `a0f0541a156b7bea65567b224ee0a0d3b69d01ec`.
Full opt-in mmo kernel and 17 modules linked. The Hill/Cityman
`Image.gz-dtb` was 9,011,038 bytes, SHA-256
`e7946986ad910eed79681c80cbb8697c7a9fecfb13e76eb9fd9a3124eefc64fe`.
Both appended DTB hashes and module paths matched the prior product;
the only corresponding config delta was the default-off pgrefill
option enabled in the experimental product. The phone did not run
this image. The distinct #23 clean primitive passed its own QEMU
functional test; the combined VM tests immediately above are #21/#22.

### Combined #24/#25

Local tree `3639b4babbb88fdbaa5d5275a00ba965868993ea`, QEMU Image
SHA-256 `a34f4f3b77d42eb0d767c7f36fce91252de775dbe52158f8cd5e56b48770ba63`,
passed four separate boots: network-order socket protocol on both
ABIs, ordinary tmpfs without swap, socket UID and own-process fd
operations. This does not test the actual swapped-entry path,
complete Android networking or physical hardware.

### Combined product through #27

The [exact clean source](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/commit/0b0307418a5a4d2d75b4f44066a9d6b5193d6aa8)
(tree `081d9a3cd661d6380d665f1280ea8358160ef97d`) passed full opt-in
mmo with 17 modules. `Image.gz-dtb` was 9,011,554 bytes, SHA-256
`eaee9372f3fd0576d2e706eded6d0899d42b5409c255384d225d3defffbff34d`.
The two appended DTB hashes and module paths were unchanged; the
config delta is only the optional `list_lru` switch. The clean
QEMU Image (SHA-256
`0c6cbe077f6d1bd256f7044010dfe188ccc5336da8ea5af825cf760e98f015e9`)
linked the optional queue and passed four boots for socket mark,
quiet vmstat, no-swap tmpfs and owned process/memory fds.
Private queue semantics were tested separately using the exact #27
commit with an isolated fixture. Neither kernel was run on the phone.

### Combined map freeze check

Local #28 integration tree `e50f11d29a84c8ed5f51e7ce459d2c63efdb87a6`
(QEMU Image SHA-256
`842ea43febb4d32dad574489f681e15cfd76be2d6148e0fbcfb927cce7a22d5c`)
passed four independent boots: map freeze, existing socket mark
and global LRU on both ABIs, plus ordinary process/memory fds.
This is isolated regression evidence only, not Android or a
complete product build with this additional step.

### Combined product through #30

The [exact clean source](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/commit/00a2750210283ea3952f790c50bad1933c1b0787)
(tree `b6b04bf7a20c25b27cafd62765578e4490242b63`) passed full opt-in
mmo with all 17 modules. `Image.gz-dtb` was 9,012,228 bytes, SHA-256
`5f59db0e65fce96693c592db8fa71a3b6d416951e26d4734d5777e91d6418e60`.
Both respective stock/opt-in configs, the module paths and each
appended DTB matched the prior checkpoint. The clean distinct
QEMU Image (SHA-256
`14e3058752402360f70897ba6fca2a1eb2957fd2a3e4d64b290d2876a3b810a6`)
passed five independent boots: program-readonly owned arrays,
syscall map freeze, no-swap tmpfs, native/compat process/memory fds
and LRU. No Android system boot, swap, or physical hardware run.

### Default regression through #25

The same #25 source tree was also built in a separate default-off QEMU
profile (Image SHA-256
`6507f43d7fe8b104d9f723acd0d504e8cb96975d7a2f2163e940e900f1468785`).
Four independent boots passed: classic BPF with eBPF absent, ordinary
early-init fds on both ABIs, tmpfs with no swap, and cgroup v1 teardown.
This was not a hardening audit or a test of the physical device.

Full default mmo regression used the exact
[public integration source](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/commit/6b4edbd9fafec0124c886dc8c164c2ffca231e6b).
`Image.gz-dtb` and 17 modules linked with the experimental options
off; size 8,977,538 bytes, SHA-256
`174a64149bc3a50573222dd1c2feebf558e6039bca132371bf1d3586fb0f685f`.
The original mmo config and both appended DTBs matched the prior
checkpoint. Product symbol map retained the weak BPF/pidfd syscall
fallbacks and did not link optional eBPF, PSI, kernfs or per-CPU
reference code. This is a compilation result, not a phone test.

### Combined product through #20

The exact [integration checkpoint](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/commit/6e538a0f20e6d8b78f9178cdaca239173ee02bf9)
uses tested source tree `ca5d98fddc0c46284f3654b9a0050acb0269e0db`.
The full opt-in mmo build linked its kernel and 17 modules;
`Image.gz-dtb` was 9,010,874 bytes, SHA-256
`c2d42c94cded880aa67f3ffea45b3ab714e3cb58a75933c801bc572a600108d6`.
Both mmo config variants, the module path list and each appended
DTB hash were byte-identical to the earlier checkpoint. The same
source in a distinct ARM64 QEMU configuration (Image SHA-256
`fbd242db70cdbc8ce62a10efa1dea8bb114debf1c5db1d3a46593ad32ad14703`)
passed per-CPU bootstrap plus five isolated functional boots:
bounded skb reads, vmstat, basic early-init fds, cgroup v1 teardown,
and LRU_HASH. The phone did not run either image. No device feature
or Android boot was validated.

Kernel payload budget only: the pinned Talkman board declares
[a 4,096-byte page](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/BoardConfig.mk#L56-L60)
and [a 33,554,432-byte boot partition](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/BoardConfig.mk#L187).
This compressed kernel-plus-DTB payload alone is 9,011,200 bytes
after page rounding (about 27% of the declared partition). The
Android ramdisk, real boot header/footer, actual on-device layout
and packaging are unverified; this does not measure a boot.img
or establish space for an Android 17 ROM.

### Pinned Xtables attachments

Pinned Android R2 [netd uses four object-pinned socket filters](https://android.googlesource.com/platform/system/netd/+/refs/tags/android-17.0.0_r2/server/BandwidthController.cpp#216).
This vendor kernel's xt_bpf is classic-bytecode revision 0 and
disabled in mmo. A modern revision requires separately audited
native/compat rule serialization, proper pinned object lifetime and
execution context, and genuine packet interface/socket metadata.
Requiring these four filters is not equivalent to loading a BPF
program or exposing an object in bpffs. No rule hooks, product
configuration, permissions or policy were changed.

### Shared-memory path

The pinned vendor 3.10 has native and AArch32 `memfd_create` and
the old seal set. It does not expose `F_SEAL_FUTURE_WRITE`.
[AOSP 17 r2 libcutils](https://android.googlesource.com/platform/system/core/+/refs/tags/android-17.0.0_r2/libcutils/ashmem-dev.cpp#58)
normally selects the modern memfd region path only with the
memfd_class policy capability, vendor API level 202604 or newer,
and target SDK 37 or newer, absent a force property. The memfd
protection path [expects the real future-write seal](https://android.googlesource.com/platform/system/core/+/refs/tags/android-17.0.0_r2/libcutils/ashmem-dev.cpp#278).
The legacy ashmem path is distinct. The mere presence of the old
memfd syscall does not prove modern compatibility, and no policy
capability or vendor level was modified to select it.

### Camera userspace boundary

The public QCamera2 native code reports real device HAL 3.2 both
for [the static query](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/camera/QCamera2/HAL3/QCamera3HWI.cpp#L6352-L6395)
and [the opened object](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/camera/QCamera2/HAL3/QCamera3HWI.cpp#L378-L391).
The internal HAL3 selector named 3.0 and camera module ABI 2.4 are
different. R2's ARM32 HIDL provider can recognize 3.2; actual exported
variant, loader binding, image quality and available vendor libraries
remain independent validations. One concrete build-graph gate is
`libcamera_client`: the pinned AOSP definition does not advertise an
explicit vendor variant, whereas the old 32-bit vendor module links
it. This is a source warning, not a confirmed build failure.
The older Qualcomm handle layout and ION import also need real
matching gralloc/mapper and vendor evidence; a successful link alone
would not verify that ABI.

A small host metadata baseline compiled the exact public
[Android 17 r2 C implementation](https://android.googlesource.com/platform/system/media/+/refs/tags/android-17.0.0_r2/camera/src/camera_metadata.c)
on GNU/Linux x86-64. Typed synthetic tag/count lookup, clone
independence and result-buffer lifetime passed under ASan/UBSan.
Portability, leak checking under ptrace, ARM32 vendor graph,
actual HAL3.2 binding, gralloc, ISP firmware and camera on the
physical Talkman are not established. No vendor binaries were used.

The current [Talkman patch set](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/patches/README.md#L25-L37)
carries a legacy 32-bit camera path and
[packages both camera modules](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/device.mk#L207-L216).
AOSP 17 r2 still contains a
[32-bit HIDL provider](https://android.googlesource.com/platform/hardware/interfaces/+/refs/tags/android-17.0.0_r2/camera/provider/2.4/default/Android.bp#181),
but [CameraService rejects a device reporting HAL 1.0](https://android.googlesource.com/platform/frameworks/av/+/refs/tags/android-17.0.0_r2/services/camera/libcameraservice/CameraService.cpp#1723).
HIDL transport, native HAL version and framework/vendor match are
separate. Determine the real active backend for each camera from
the current handset, audit the vendor ELF dependencies, then check
the resulting kernel/framework/vendor stack. Do not infer this from
the manifest alone or replace the existing processing path without
comparing the same camera modes and image quality.

### Audio, display, input and power preflight

[Draft #35](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/35)
adds only an ALSA regression test. A clean generic QEMU build from the exact
#34 production source passed ordinary control enumeration, 48 kHz stereo
playback and synthetic capture on the Dummy card, for ARM64 and AArch32.
The test refuses PCM on a non-Dummy card. It establishes no physical
codec, microphone, amplifier, modem-call route, DSP, HAL or media-policy
behavior. No audio driver, kernel config, device tree, or policy changed.

The [Talkman manifest](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/manifest.xml)
declares framework compatibility level 3.
[Stock R2 system matrices](https://android.googlesource.com/platform/hardware/interfaces/+/ad6c3f901a7d9bcd7129c59c6b2bd59348c8e356/compatibility_matrices/Android.bp#45)
have no level 3, while
[R2 libvintf's deprecation check](https://android.googlesource.com/platform/system/libvintf/+/4bb656a28cd971ec7577415d5b473624f9443075/VintfObject.cpp#1018)
requires an exact target-level matrix. This is a confirmed stock-source
contract mismatch, not a check of the actual merged artifacts of a custom
ROM. It is not removal of audio HIDL 6: R2 still has the adapter and the
published level-7 matrix includes both audio HIDL 6 interfaces. The
normal `checkvintf` host target and genuine assembled vendor/system
artifacts are needed, without relabelling or a policy exception.

R2 still has discovery paths for the declared composer 2.1 and Sensors
HIDL 1.0; this is not physical validation or a guarantee of VINTF match.
[R2's mapper](https://android.googlesource.com/platform/frameworks/native/+/refs/tags/android-17.0.0_r2/libs/ui/GraphicBufferMapper.cpp#56)
can reject fallback to the declared Mapper 2.0 when the current build
device SDK is >=36 and `require_gralloc4_or_newer` is active. The actual
assembled product flag and vendor mapper remain unverified. The
ordinary touch path requests a monotonic clock that this public evdev
supports; that alone does not establish rotation, touch accuracy or
wake behavior. The
[R2 health wrapper](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-17.0.0_r2/services/core/java/com/android/server/health/HealthServiceWrapper.java#98)
can use HIDL for ordinary readings, but its richer `BatteryHealthData`
has no HIDL implementation. Physical readings or a legitimate migration
are required; do not fake fields, change charging controls, or override
mapper/FCM checks for this experiment.

The exact #34 source also passed the full regenerated default product
build with the opt-in syscall features disabled (same 17 module paths
and unchanged DTBs). Independent QEMU with PIDFD enabled but epoll2
disabled retained older waits and PIDFD; new epoll entries were
unavailable as intended. A separate disposable opt-in #34 VM passed
the normal ext4 ordered fsync/rename/clean-reopen round trip. None of
these replaces the same-phone baseline and hardware matrix below.

### Existing ashmem and 32-bit camera-metadata path

The public Talkman mmo product already compiles `CONFIG_ASHMEM=y` and
the device product selects the documented legacy memory path.
[R2 ueventd](https://android.googlesource.com/platform/system/core/+/refs/tags/android-17.0.0_r2/init/devices.cpp#689)
already presents the existing ashmem device under the per-boot name
and through normal labeling. No kernel alias or policy change is
needed for that source path; it has not been run on an R2 handset.

[Draft #36](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/36)
adds only an ashmem regression test. Exact cumulative #34 source in a
temporary QEMU configuration, with genuine devtmpfs/ashmem, accepted
owned name/size, shared writer, and reduction to a shared read-only
consumer for ARM64 and AArch32. The original mapping retained its
normal behavior, and the newly mapped reader got the expected bytes.
The checker exited QEMU after PASS; this is not Android init, ueventd,
labeling, framework, or a hardware test. An alternative memfd path
is not substituted or inferred from this result.

The unmodified public R2
[camera metadata implementation](https://android.googlesource.com/platform/system/media/+/db3f396719824a3a68b3722767f1d6682b5355d5/camera/src/camera_metadata.c)
passed typed lookup, clone and lifetime checks under both native ARM64
and AArch32 in separate userspace programs on the exact cumulative
#34 QEMU guest. Each ABI also read and validated a synthetic 120-byte
packet created by the other. The fixture used static test libc and
did not load any Android HAL or proprietary component. This does not
resolve vendor linkage, CameraProvider registration, calibration,
autofocus or an image comparison on the same handset.

### Modem contract remains independent of kernel compilation

The [public Talkman modem declaration](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/manifest.xml#L141-L155)
uses `android.hardware.radio@1.1::IRadio/slot1` and the selected
[public Lineage ril implementation](https://github.com/LineageOS/android_hardware_ril/blob/decca067c5bc0e2eb0c824837506168151d98c10/libril/ril_service.cpp#L110)
implements that interface. The standard [R2 telephony client](https://android.googlesource.com/platform/frameworks/opt/telephony/+/refs/tags/android-17.0.0_r2/src/java/com/android/internal/telephony/RIL.java#696)
tries HIDL 1.6, 1.5 and 1.4, not 1.1, and its normal
[SIM status call](https://android.googlesource.com/platform/frameworks/opt/telephony/+/refs/tags/android-17.0.0_r2/src/java/com/android/internal/telephony/RIL.java#1387)
requires at least 1.4. The generic
[R2 ril server](https://android.googlesource.com/platform/hardware/ril/+/712e0f3c87f1d42236ae629e86081433d8d1d8a4/libril/ril_service.cpp#110)
also implements only 1.1; rebuilding it does not address the mismatch.
The stock
[R2 AIDL compatibility service](https://android.googlesource.com/platform/hardware/interfaces/+/refs/tags/android-17.0.0_r2/radio/aidl/compat/service/service.cpp#53)
requires a real HIDL Radio 1.5 service (plus RadioConfig 1.1); it is not
a 1.1 translator. The public source pairing therefore cannot restore
SIM/cellular service as-is. The exact assembled vendor image is still
unverified. Do not renumber the manifest, substitute a service stub,
or infer calls, data, SMS, or emergency-call behavior. A real supported
provider and same-handset validation are required.

### Graphics buffers, fences and USB data

[Draft #37](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/37)
is a test only. The unchanged R2 public
[libsync](https://android.googlesource.com/platform/system/core/+/f27a8b52f9bf2b6c185c244ea0d7373df6ecfd8a/libsync/sync.c)
used the legacy fence path on the exact #34 ARM64 QEMU kernel.
Both ARM64 and AArch32, starting with merge and starting with info,
observed two pending points, one pending point, then the merged fence
becoming ready with both legacy timestamps reported. The appliance
used temporary synthetic timelines only. The production config still
disables `SW_SYNC_USER`. This is not a GPU, display, or HAL test.

The ordinary stock R2 release selector
[aosp_current → cp4a](https://android.googlesource.com/platform/build/release/+/refs/tags/android-17.0.0_r2/release_config_map.textproto#1)
inherits cp3a and cp2a, whose
[require_gralloc4_or_newer](https://android.googlesource.com/platform/build/release/+/refs/tags/android-17.0.0_r2/aconfig/cp2a/com.android.graphics.libui.flags/require_gralloc4_or_newer_flag_values.textproto)
is enabled and is not overridden by those R2 layers. The current build
SDK, not the board's old shipping API, activates the gate on stock R2.
The public Talkman Mapper 2.0 cannot by itself satisfy this stock
requirement. Adding a DMA-BUF ioctl is not a replacement for a real
Mapper4/5 and its allocator. The current camera and MSM8992 graphics
users share a Qualcomm two-FD buffer handle with metadata. Preserve
its geometry, CPU cache ownership, fences and real semantics during
any legitimate provider migration. No SDK, aconfig, or policy
workaround is part of this project. The exact custom image was not built.

R2's generic [libdmabufheap](https://android.googlesource.com/platform/system/memory/libdmabufheap/+/refs/tags/android-17.0.0_r2/BufferAllocator.cpp#80)
no longer falls back to ION, but R2's
[Codec2 selector](https://android.googlesource.com/platform/frameworks/av/+/refs/tags/android-17.0.0_r2/media/codec2/vndk/C2Store.cpp#116)
normally selects the real separate ION backend when it exists. An
optional MediaTek/minigbm caller is not evidence that the Talkman
Qualcomm path universally needs DMA heaps. The old ION begin/end
callbacks in this kernel do not establish the needed CPU cache
coherency on their own; attaching a cosmetic sync ioctl would be a
false result. Production DMA-BUF/mapper changes remain held.

R2 [USB device management](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-17.0.0_r2/services/usb/java/com/android/server/usb/UsbDeviceManager.java#550)
still has a legacy gadget branch when neither Gadget HAL is declared.
A port IUsb service is not the Gadget HAL. R2's normal
[USB adbd transport](https://android.googlesource.com/platform/packages/modules/adb/+/refs/tags/android-17.0.0_r2/daemon/usb.cpp)
submits endpoint AIO, but the vendor `f_fs.c` included by G_ANDROID
offers only synchronous read/write endpoints. A generic CONFIG_AIO
enable therefore does not fill the gap. The historical Talkman
blocking adbd patch is not a compatible R2 drop-in: current
transport typing, lifecycle/control events and actual cancellation
need proof. Preserve normal packet auth, pairing and ownership; do
not disable gates, change charging behavior, or infer actual USB
data from charging or a manifest. No live ADB or hardware test is
documented here.

### Full-socket identity and stock policy enforcement

[Draft #38](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/38)
adds genuine optional ARM64/AArch32 `SO_COOKIE` and the same opaque
identity in existing diagnostic paths for full sockets. The normal
per-socket ID is atomically assigned, reset on a new socket
or clone, and excludes zero and the diagnostic wildcard. Request/TIME_WAIT
diagnostics and permissions are unchanged. ARM64 and AArch32 paired
QEMU passed ordinary own UDP/TCP, repeated/duplicate/concurrent get,
reopen, fork/inherit/accept, and exact owned TCP diagnostic matches.
The exact amended kernel with the option disabled returned the original
unavailable result on both ABIs. The enabled guest also retained the
ordinary PIDFD/epoll2 and readonly VFAT checks.

The exact public #38 source tree `6caf178ec8a2c89325f6ed56ca973a3083ca8058`
at `d64881588082650c52c76206b80f88a619863ca9` built full opt-in and
stock-off mmo products with the same 17 modules and exactly unchanged
Talkman/Cityman DTBs. The default-disabled configuration exposes no
new cookie symbols. No image release, Android boot, or physical result.

R2's [ordinary netd tagging path](https://android.googlesource.com/platform/packages/modules/Connectivity/+/refs/tags/android-17.0.0_r2/bpf/netd/BpfHandler.cpp#583)
needs the cookie to key per-socket accounting. The BPF helper and
production attach/loader path are separate; #38 does not add helper 46
or claim that attached filters see an owned socket or that R2 Netd runs.

R2's SELinux toolchain and the vendor kernel have the same maximum
numerical policy format (30), but the formats and enforcement are not
therefore equivalent. The R2 platform policy uses netlink extended
permissions; this old kernel's ioctl-only extended permission
implementation does not establish those semantics. A genuine
[modern kernel implementation](https://android.googlesource.com/kernel/common/+/2f3e382098ef130bec6414b2defdd53252d32848/security/selinux/)
has coordinated capability, parser, class and enforcement handling.
A parser-only acceptance or fake capability bit would not preserve
the stock rules. Keep this on hold until faithful full semantics can
be proved. Positively observed enforcing mode in a bare QEMU guest
without the Android policy is not a successful load/enforcement of
the R2 policy. No permissive mode, policy override, skipped verification
or weakened protection is an acceptance path.

### File-descriptor range handling for an R2 production caller

The ordinary R2
[CLAT launcher](https://android.googlesource.com/platform/packages/modules/Connectivity/+/refs/tags/android-17.0.0_r2/service/jni/com_android_server_connectivity_ClatCoordinator.cpp#421)
uses `POSIX_SPAWN_CLOEXEC_DEFAULT` when an IPv6-only network requires
CLAT. The tagged
[Bionic spawn implementation](https://android.googlesource.com/platform/bionic/+/refs/tags/android-17.0.0_r2/libc/bionic/spawn.cpp#155)
has a direct `close_range(..., CLOSE_RANGE_CLOEXEC)` call before the
normal descriptor actions and no alternate syscall when unavailable.
This is a demonstrated normal consumer, not a universal boot check.

[Draft #39](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/39)
implements real opt-in syscall 436 on ARM64 and AArch32, keeping the
other 441 slots unchanged. The ordinary close, close-on-exec,
UNSHARE and combined flags were each tested with owned files and
processes in QEMU. The retained #39 baseline uses the existing full
fdtable copy during unshare and does not claim modern bounded-tail
resource behavior. The full #39 enabled product also compiled.

[Draft #40](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/40)
is a separate checked improvement: when immediate UNSHARE close
covers the entire source tail, the old table's lock-protected snapshot
copies only the aligned retained prefix. The allocation-summary bitmap
is extended with clean padding. Existing dup_fd callers, a finite
range not covering the tail, and CLOEXEC keep the full operation.
An actual ordinary owned descriptor reuse test at the bitmap boundary
passed on both ABIs, along with the general on/off fixture.

The exact public #40 source tree `6115a9aee31eb007b158cd013a8c8b64905af524`
at `7ad3cef8f528251081ef42214ba77105c7917dc5` built full opt-in
and stock-off mmo products with the same 17 modules and identical two DTBs.
Off retains the unavailable syscall alias. The final cumulative QEMU
image also retained the earlier SO_COOKIE, ordinary pidfd and epoll2,
and VFAT checks. No real CLAT, Android boot, phone, current modem
function, or other hardware acceptance is inferred from this.

### Defensive seccomp baseline (not Android's policy)

The mmo product already enables `CONFIG_SECCOMP_FILTER`, with real native
and AArch32 compat entries and classic BPF. Stock R2's normal
[Zygote/Bionic seccomp installation](https://android.googlesource.com/platform/bionic/+/refs/tags/android-17.0.0_r2/libc/seccomp/seccomp_policy.cpp)
uses the filter setting interface. No production change was needed
for a basic, independent conformance smoke check.

Using the exact #40 production source in a disposable ARM64 QEMU guest,
fresh unprivileged ARM64 and AArch32 processes separately installed
an additive own-process filter via prctl and via the seccomp TSYNC interface.
The fixture verified the no-new-privileges and filter-mode transitions,
the expected denial of one harmless synthetic syscall, and successful
execution of an allowed control syscall. In the TSYNC case two existing
owned sibling threads also observed the filter and joined normally.
Both stages passed for each ABI in independent runs. No stock Android
filter was loaded, no Zygote/Bionic application runtime or CTS was
run, and the separate SELinux policy-semantic and hardware gates above
remain open.

### Legacy boot data and the real USB donor boundary

For ordinary hardware naming and eMMC discovery, R2 still accepts the
published Talkman kernel command line. Standard
[early fstab boot-key reading](https://android.googlesource.com/platform/system/core/+/refs/tags/android-17.0.0_r2/fs_mgr/libfstab/boot_config.cpp#170)
and [fstab path selection](https://android.googlesource.com/platform/system/core/+/refs/tags/android-17.0.0_r2/fs_mgr/libfstab/fstab.cpp#473)
have a legacy command-line/ordinary path route; no bootconfig kernel
backport is justified by these hardware keys. The regular
[R2 mkbootimg](https://android.googlesource.com/platform/system/tools/mkbootimg/+/refs/tags/android-17.0.0_r2/mkbootimg.py)
still supports the published legacy-format parameters. No actual
assembled image, eMMC discovery, load, or physical bootloader was tested.

A concrete build-assembly question remains: public Talkman
[rootdir/Android.mk](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/rootdir/Android.mk#149)
stages its named ueventd configuration at the vendor root. The normal
[R2 system ueventd configuration](https://android.googlesource.com/platform/system/core/+/refs/tags/android-17.0.0_r2/rootdir/ueventd.rc#1)
imports vendor/ODM files inside `etc`, not that legacy root filename.
The alternate placement was not found in the checked public build graph.
This is a product assembly/provenance check, not a Linux kernel patch.
Do not infer rule pickup from a matching filename, move unverified old
rules into use, or weaken any access rules. Verify the normally consumed
path and module provenance from the actual product metadata.

The official Qualcomm Bullhead/Angler Oreo 3.10 sources use synchronous
FunctionFS endpoints, as Talkman does. The adjacent official
[Marlin 3.18 CAF reference](https://android.googlesource.com/kernel/msm/+/99dda03231329a921625d48ef24f77aacd19ba9e/drivers/usb/gadget/function/f_fs.c)
has real asynchronous endpoint operations, even for its legacy Android
composite use. It is not a drop-in for this 3.10 tree, whose Android
gadget directly embeds FunctionFS. Request/file/address-space ownership,
deferred completion, cancellation, controller alignment and normal
disable/rebind need complete target-equivalent proof together. A dummy
standalone g_ffs test alone is not the selected board driver. This
remains held; no USB behavior, authentication or security policy changed.

### Hardware-facing services and ordinary timers

The exact R2 [AlarmManager JNI](https://android.googlesource.com/platform/frameworks/base/+/008444ab4b0b846a884dcbe6de97d8d5cd4e7451/apex/jobscheduler/service/jni/com_android_server_alarm_AlarmManagerService.cpp#L192)
uses both ordinary and wake alarm clock IDs. The #40 kernel already has the
timerfd clock paths, compat timerfd operations and the legacy alarmtimer/RTC
path. Both exact product builds link QPNP RTC and have its node in the first
appended Talkman FDT (not the Cityman FDT). In the exact #40 generic on/off
images, an isolated ARM64 and AArch32 fixture passed timerfd absolute
expiry/epoll/read on REALTIME, BOOTTIME and MONOTONIC, plus unarmed
cancel-on-set setup. This did not test a privileged wake alarm, RTC
adjustment, Android's Java/JNI service, or suspend/wake on Talkman.

R2 MediaProvider's libfuse source still negotiates with Talkman's FUSE 7.23
and has a fallback to its original mount descriptor when a clone is not
available. No newer mandatory operation was established for ordinary
storage. Actual Android mount and filesystem use remain untested. Existing
evdev ordinary touch/key discovery, multitouch slot queries, and monotonic
timestamps likewise do not require a new kernel ABI in the checked R2 path.
The separately classified input sensor path can ask for BOOTTIME; that
does not establish a Talkman touchscreen or GPIO-key dependency. The
existing public Talkman sensor HAL uses I2C and Hall switch event queries
rather than that input sensor path. First Talkman FDTs in both exact #40
product builds retain the Synaptics touchscreen, GPIO keys, PM8994 power
and volume input, and Hall switch wiring. No physical input event or device
probe was observed.

The R2 AIDL Wi-Fi provider can select the same qcwcn backend in the source
graph. The legacy and AIDL providers must not be co-installed; a selected
provider build, VINTF validation, driver probe and actual connection are
still required. Stock R2's vendor ueventd configuration location differs
from the historical public Talkman staging path. Verify the assembled
product paths and normal policy rather than copying old rules or weakening
protections. Thermal registration and correct temperature telemetry are
independent release gates; an old HAL module on a file list does not prove
working or trustworthy thermal reporting.

### Additional physical-function gates on the retained board configuration

The exact #40 Talkman FDTs still select the PMI8994 RGB and timed-output
vibration drivers. Stock R2's
[LightsService](https://android.googlesource.com/platform/frameworks/base/+/008444ab4b0b846a884dcbe6de97d8d5cd4e7451/services/core/java/com/android/server/lights/LightsService.java#L892)
and [Vibrator manager](https://android.googlesource.com/platform/frameworks/base/+/008444ab4b0b846a884dcbe6de97d8d5cd4e7451/services/core/java/com/android/server/vibrator/VintfHalVibratorManager.java#L55)
consume AIDL there, not the public Talkman HIDL Light 2.0/Vibrator 1.0.
The generic upstream Lineage legacy AIDL alternatives do not demonstrate
retention of Talkman's sharing/priority/blink and vibration effects.
Keep the existing backlight behavior, shared RGB states and existing
vibration behavior in the normal replacement provider. No new kernel
ABI was identified as necessary for those physical backends.

For battery telemetry, #40 retains the original charger/fuel-gauge
readout paths. The old public Health 2.1 implementation additionally
maps gauge-only fields that generic autodiscovery does not supply.
Android 17's source can still consume a genuine legacy Health provider;
the assembled product's provider and VINTF contract are separate.
No live readings, charging behavior or thermal control were tested.

For normal AVC, stock R2 retains
[IOmxStore discovery](https://android.googlesource.com/platform/frameworks/av/+/refs/tags/android-17.0.0_r2/media/libstagefright/OmxInfoBuilder.cpp#95)
and the normal vendor service source; both exact #40 products retain
the VIDC driver and Talkman FDT node for the original V4L2 backend.
[MediaCodecList](https://android.googlesource.com/platform/frameworks/av/+/refs/tags/android-17.0.0_r2/media/libstagefright/MediaCodecList.cpp#100)
can still select OMX decode while filtering its surface-encoder roles
if a Codec2 input surface actually exists. A decoder probe, software
fallback, or OMX manifest does not prove original camera recording.

Ordinary R2 zram startup has no newer mandatory kernel entry identified:
the existing public startup path and #40 basic device/sysfs interface
are present. Optional modern maintenance/telemetry differs. No R2 swap
run was performed. Two synthetic readonly ext4 mount/read fixtures based
on the exact stock R2 ext4 feature profile passed on the #40 generic
opt-in kernel with both whole-disk digests unchanged; neither fixture
was an actual Android product partition.

### Verified private preflights, not an installed provider

The exact old Talkman RGB behavior was replayed twice independently on a
host with in-memory probes, writes and virtual timing only. Five suites
passed and four deliberate negative controls were caught. This locks down
legacy attention/notification/battery priority, flash cancellation,
restoration and asymmetric flash timing before porting it. It is not a
service or physical LED test; the combined provider's backlight behavior
remains a separate acceptance check.

The official R2 SDK host AIDL compiler generated the NDK binder interface
from the exact six frozen Light V2 files. The generated API dump matched
the frozen interface, including its stock descriptor, version and hash;
18 headers and six C++ binding files regenerated byte-identically on
repeat. This proves code generation and API contract, not an ARM64 native
compile, Android link, packaged provider, VINTF check, service registration
or physical operation. No production provider was installed or changed.

On the exact #40 generic stock-off and opt-in Images, independent ARM64
and AArch32 fixtures passed ordinary sendfile64, file-to-private-pipe
splice, and a checked read/write fallback when copy_file_range returned
ENOSYS. These ran on guest-only tmpfs, not a physical disk or Android.
The exact R2 FileUtils/MediaProvider and Toybox source audit found no
mandatory missing byte-copy API in the specific ordinary paths checked.

### Haptic binding and compiler boundary

The original public haptic C++ source passed repeated independent host-only
in-memory regression checks for the accepted timed command flow, the 20 ms
CLICK contract and all three existing strength settings. No motor was driven.
Official SDK 37 also generated byte-identical frozen R2 Vibrator V1 NDK
bindings and passed canonical API comparison. IVibratorManager is a separate
interface (first frozen in V2); normal single-vibrator discovery does not
establish final product VINTF compatibility.

A delegated compiler run compiled all six untouched generated Light V2
NDK C++ units twice using official R2 target Clang and platform headers,
with the normal Binder stability option. Strict shared linking did not
complete: the checked official SDK Binder link snapshot lacks a required
current platform export. Obtain the actual matching Soong build output
rather than invent a substitute or omit normal requirements. A subsequent
temporary environment reset lost the objects, so the recorded hashes are
historical delegated evidence, not an available binary or independent fresh
replay. No provider, product build, registration or physical LED test was
completed.

### Recovered exact #40 after temporary workspace reset

The public #40 source and historical verification archive were recovered
from GitHub and Library after the previous workspace reset. The clean
source is still commit `7ad3cef8f528251081ef42214ba77105c7917dc5`,
tree `6115a9aee31eb007b158cd013a8c8b64905af524`.
The official AOSP GCC 4.9 toolchain was rebuilt from the pinned prebuilt
revision `961622e926a1b21382dba4dd9fe0e5fb3ee5ab7c`; both stock and
opt-in full mmo `Image.gz-dtb modules` builds completed independently
of one another. A second reviewer checked the actual build outputs:
both configs are byte-identical to their archived counterparts, each
retains the same 17 historical module paths, and its modules are ARM64.
Both ordered appended Lumia 950 and 950 XL FDTs match the historical
full digests; stock/opt-in expected syscall and socket implementation
symbol checks match as well. This does not claim old module-byte parity.

The recovered stock image is 8,975,763 bytes, SHA-256
`e3fcfded913d8a450a5afe57a87d7bcc8739548e1316af199849a81ec8848831`;
the recovered opt-in is 9,013,896 bytes, SHA-256
`ce21a6242534b2f30d6f27f8b0e46d015b94ca337f8ad6ac6c4b95571c139400`.
Both whole-image digests differ from the earlier artifacts. These are
separate verified builds, not a byte-for-byte reproduction (the original
build metadata was not fully pinned). Both independent proof archives
were verified and saved without including binary images. No device,
boot, Android product, QEMU rerun on these new images or publication
of a flashable artifact was performed by this recovery.

### Bluetooth ordinary input ABI through draft #41

[Draft #41](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/41)
is the next genuine kernel stage, commit
`b64f13abe1b866cb82252c3808d76ac1b590b0a8`, public tree
`af510e7540d67c14567692675263193e0f00f4b7`, based on #40.
It adds real canonical UHID CREATE2 and INPUT2 needed by ordinary R2
Bluetooth HID ingress, adapted from upstream
[4522643aa9630be17238edf1b4c0b690c5dd7f5d](https://github.com/torvalds/linux/commit/4522643aa9630be17238edf1b4c0b690c5dd7f5d).
It preserves old direct raw get/output callbacks, legacy event types
and outward envelope, and existing device authorization. The new
option is default-off. No newer report-control protocol or policy
workaround is implied.

Both ARM64 and AArch32 isolated generic QEMU fixtures passed prior
ordinary legacy behavior; pristine and patched OFF rejected a valid
CREATE2 as expected, ON accepted the ordinary inline create/input
lifecycle and one synthetic controller button press/release, while
legacy functionality still passed. No host input, physical devices,
network or passthrough. Compile-only canonical payload layout checks
passed both ABIs; the entire newer R2 event union is not claimed
identical. Maximum inline tail was source-reviewed rather than tested
with the ordinary small descriptor.

Both full mmo builds passed using the recovered exact official GCC
toolchain. Configurations differ from their matching #40 counterparts
only by the new toggle; all 17 prior module paths and both ordered
original Talkman/Cityman FDTs match. Tested production tree
`cb4d6bbe197f29ad6a36a09807876e7e2796e3a6` differs from public only by
two compile-only test/documentation files. Stock Image.gz-dtb
`ab02334412a05b2a14931f3b2b34b735e80acb149e42801b9761456425ea372c`,
opt-in `87930291d3d857f3410d37fdd31409c12b938f651d0316cafe03fe58d64194fb`.
Actual stock Android R2 vendor transport, physical pairing, full
SET_REPORT and normal controller/keyboard LED output remain separate
requirements. No boot, device testing, flash or image release.

### Ordinary block-loop ABI maintenance through draft #42

[Draft #42](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/42)
commit `637eac91d9d65fa6d00dced658544578cbb0e22c`, public tree
`7f6c19c8fc6dd33cafaf23cd1f7eca547b25d077` stacks on #41.
It corrects a genuine existing exported UAPI defect: the header now
uses the actual already implemented canonical LOOP_SET_BLOCK_SIZE
selector and forwards the ordinary scalar in AArch32, following
[upstream compat correction](https://github.com/torvalds/linux/commit/9fea4b395260175de4016b42982f45a3e6e03d0b).
Native handler/access/validation functions stay byte-source identical.
No new ioctl, incorrect-number alias or protected storage change.
Checked R2 ordinary Toybox attach does not require the corrected
call, so this is not presented as a mandatory Android 17 boot feature.

Before correction isolated generic guest native logical-sector
selection passed; AArch32 returned the expected ENOTTY then checked
known scratch-file bytes. After correction both ABIs selected/read
back the normal logical sector and known scratch bytes on their own
guest tmpfs-backed test file. No NIC, host devices/disks or passthrough.
Header static assertions RED/GREEN on both ABIs and independent code
and evidence review passed. Same generic candidate also repeats
ordinary #41 UHID input, #40 close_range and FileObserver regressions
on both ABIs. These do not imply physical storage or hardware tests.

Both full mmo product builds passed, exact #41 configuration bytes
unchanged, 17 module paths, both original ordered DTB digests matched.
Stock Image SHA-256
`e88e2cb0a7bbc2091e823d5599f078a288cd2a93e09a5e126c2966b4e0da6c98`;
opt-in `f10a342b457e4eb21bd6636d8f712f4c3f2f741e530b1812faf8652116f61031`.
Tested production tree `f846541fa035ef0932e218c46b98ab069c7adddb`;
public adds only compile-only layout test/README. No device, Android
product boot, image publication or merge.

### Additional ordinary compatibility gates after #42

On the exact #42 generic test kernel (not the mmo product), ordinary
POSIX record locks on an owned synthetic SQLite-range file were checked
independently of Android: same unprivileged user, parent and child,
F_GETLK/F_SETLK conflict discovery, release/reacquire and unchanged
file bytes passed on ARM64 and AArch32. A normal private-directory
FileObserver-style create/write/rename/delete/watch-removal test
also passed on both ABIs. These are existing interfaces; neither
requires a new kernel change. Actual SQLite and Android framework
execution remain untested.

Stock R2 Perfetto is a separate tracing compatibility issue.
Its exact [build configuration](https://android.googlesource.com/platform/build/+/db2af4273fbe327f4d082f92e42193fbbedc3d1b/target/product/base_system.mk)
installs traced/probes and enables tracing by default. The
[shared-memory allocation path](https://android.googlesource.com/platform/external/perfetto/+/9f9ef477f2ab289a2ac8dfb69dc9d10014c258c7/src/tracing/ipc/posix_shared_memory.cc)
requires ordinary memfd sizing and seals already present in the
kernel. Its [memfd helper](https://android.googlesource.com/platform/external/perfetto/+/9f9ef477f2ab289a2ac8dfb69dc9d10014c258c7/src/tracing/ipc/memfd.cc#50)
rejects pre-3.17 versions before probing the actual syscall. Adding
another seal would not solve this stock userspace gate. This is a
source-confirmed compatibility limitation when that normal tracing
path is reached, not a measured boot failure. No version, service,
or protection change is made.

The ordinary Bluetooth LED output direction is not yet a completed
stage. R2 handles current UHID_OUTPUT while the old generic LED path
emits UHID_OUTPUT_EV. A narrowly scoped possible upstream-inspired
worker adaptation was reviewed against the old generic driver
startup/teardown ordering, but an ordinary synthetic LED-only
generic-guest fixture showed the first state transition and legacy
output, then the second state change without its corresponding
output within the normal timeout. No input key reports, live
devices or host input were involved. The cause was not established;
no valid paired baseline, implementation or draft for this stage.
No SET_REPORT or physical Bluetooth support is inferred.

### Existing audio and display behavior after #42

The exact #42 clean public tree was built as a separate generic
ALSA Dummy guest using the previous VM config plus normal sound-test
dependencies, not a product configuration. The unchanged standalone
[draft #35 fixture](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/35)
using the exact public R2 Bionic ALSA header passed both AArch64 and
AArch32 again: 11 controls, ordinary 48 kHz stereo S16_LE playback
and synthetic capture, 240 frames in each direction per ABI, then
QMP exit 0. No audio backend or physical device was attached. Image
SHA-256 `163552580619dc09479a83c0f782c0327b09d77d6dee1a83e0a917eb8ac643a8`.
No captured audio quality/content, actual TinyALSA library,
Qualcomm codec/DSP, Android service or call-audio claim.

In pinned R2, the ordinary [audio HAL discovery code](https://android.googlesource.com/platform/frameworks/av/+/refs/tags/android-17.0.0_r2/media/libaudiohal/FactoryHal.cpp)
still considers paired HIDL 6.0 Core and Effects after AIDL and newer
HIDL versions. This makes the historical pair a genuine candidate,
not a verified R2 product selection. The reference AIDL generic ALSA
backend is distinct from the existing Qualcomm route/mixer/
calibration/DSP graph. Its public TinyALSA PCM path uses ordinary
kernel interfaces already available here. Actual linked R2 library
and provider remain independent work.

Exact stock and opt-in #42 both contain the byte-identical actual
Talkman DSI preferred Duke nodes (first appended FDT
`598bd41d7f31f1d21ca2b7a37de476e33fb2e1fc0d8b8a8b7bf3f10f9aa59812`).
Each DSI half selects 720 x 2560 at the configured 60 Hz with DCS
backlight, limits 0..255 and default logical brightness max 255.
Touch coordinates are 0..1439 by 0..2559. These are artifact
properties, not an actual screen or touch measurement. The exact
historical [Light.cpp](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/lights/Light.cpp#L110)
backlight logic was replayed on an in-memory host sink without live
I/O: all 256 gray values, weighted primary colors, alpha, RGB
notification independence and error/missing-node handling passed
ASan/UBSan; five prior RGB behavior tests also passed. The exact
existing MDSS arithmetic independently preserves 0..255 with these
selected-FDT values; no calibration, display power or panel operation
was tested. Independent review verified the exact sources, artifacts
and evidence.

Stock R2 Composer HIDL 2.1 ordinary mode/vsync compatibility remains,
but Composer brightness requires a newer interface and the fallback
to R2 LightsService expects a declared AIDL ILights/default. A
historical HIDL Light2.0 provider alone is not that service. The
stable AIDL V2 ordinary getLights/setLightState interface is a real
potential adapter boundary, provided the actual existing combined
backlight/RGB behavior, node handling and correct platform integration
are preserved. No placeholder, new provider, or policy change.
Exact R2 libsync retains a legacy fence fallback verified earlier;
normal touchscreen uses CLOCK_MONOTONIC already supported. Actual
SurfaceFlinger, HALs, on-device rendering and hardware remain untested.

### Authentic Android API37 userspace startup blocked on #42

The exact R2 TinyALSA v2 library source
[23f505e9](https://android.googlesource.com/platform/external/tinyalsa_new/+/23f505e9e9550524a21b6188850a2bdafd0a6117)
was compiled and statically linked without modifications, using the
actual pinned R2 platform Clang/LLD r596125 (22.0.2) and official
NDK r30 API37 static Bionic (the official NDK ALSA UAPI header
matches the exact platform R2 Bionic public header byte for byte).
Both ARM64 and AArch32 executables are genuine static Android API37
ELFs with no interpreter or dynamic dependencies. This is not a
complete R2 Soong product or installed audio service.

On exact #42 clean generic ALSA Dummy (see previous image digest),
the ARM64 fixture terminated in Bionic startup without entering
the audio test. An independent no-library minimal API37 program
on each ABI printed no main marker and aborted in startup with the
same mandatory MADV_WIPEONFORK error. The second PID1 harness remained
alive, recorded both child abort statuses and exited QEMU cleanly.
This proves a real startup dependency, not an audio incompatibility.
The exact R2 platform [Bionic source](https://android.googlesource.com/platform/bionic/+/1e1721d77f0129d8c097bc7a745c65cece499ae1/libc/upstream-openbsd/android/include/arc4random.h#57)
also requires successful WIPEONFORK in its ordinary initialization;
actual stock shared R2 executable remains untested.

A real, protective kernel implementation is being assessed from the
[official ChromiumOS 3.10 backport](https://chromium.googlesource.com/chromiumos/third_party/kernel/+/ca6ad94e109c66045d75d6a432fdfc64244102b0)
and its necessary [upstream lazy-anon correction](https://github.com/torvalds/linux/commit/93949bb21b52aae924fd26f9775c8655dd9e885e).
The earlier donor alone is not suitable. Ordinary owned nonsecret
memory fixtures show the existing kernel rejects the unimplemented
advice on both ABIs and retains normal fork behavior. Any new
protected fork behavior must be real and verified, not a bypass;
no runtime Bionic, randomness, policy or version changes. At that initial observation a candidate was not yet validated; see the
subsequent verified draft #43 below.

### Ordinary allocation, removable storage and sensors

The exact #42 isolated generic kernel passed mode-0 preallocation
and aligned PUNCH_HOLE|KEEP_SIZE on owned tmpfs files in both ABI
tests: all unaffected bytes and logical size preserved on reopen.
The separately created synthetic ext4 image copied into guest-only
RAM and mounted with ordered data mode passed native allocation
and writes, but returned EOPNOTSUPP for aligned hole punching.
The vendor tree explicitly disables ext4 punch-hole; leave that
disabled path unchanged. Actual R2
[NativeLibraryHelper](https://android.googlesource.com/platform/frameworks/base/+/008444ab4b0b846a884dcbe6de97d8d5cd4e7451/core/jni/com_android_internal_content_NativeLibraryHelper.cpp#262)
treats that operation as optional space saving, logging failure
while completing installation. This is neither physical storage
testing nor proof of an Android install. No AArch32 ext4 result.
Existing FAT32 removable-media support is a distinct ordinary path;
stock [vold](https://android.googlesource.com/platform/system/vold/+/acd816a6c5b84cc0db29a5d86bc4f70d1a7fa208/model/PublicVolume.cpp#114)
mounts according to detected filesystem and never silently converts
exFAT to FAT32. No maintained compatible 3.10 exFAT donor established;
no unsafe driver transplant. MediaProvider libfuse already falls back
from missing descriptor clone ioctl.

Historical Talkman Sensors HIDL 1.0 passthrough and native device
ABI1.3 remain candidates in the R2 sensor wrapper source. Actual
same #42 Talkman FDT has enabled I2C bus aliases 4/7 and Hall
gpio-keys; legacy module directly uses I2C_RDWR and its own
CLOCK_BOOTTIME, and Hall state via EVIOCGSW, not sensor-class
EventHub clocks. No mandatory missing ordinary kernel UAPI found.
The historic v27 report lists awake accelerometer/gyro/magnetic/
pressure/lux/proximity operation, not calibration or step counter
parity. The old APDS proximity backend advertises WAKE_UP but polls
in userspace; no real suspend wake interrupt was established. R2
requires a real wake variant for default proximity, so keep that
capability limitation visible rather than claiming wake behavior.
No sensor HAL replacement, device test or protection changes.

### Draft #43: real wipe-on-fork and API37 startup verified in QEMU

[Draft #43](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/43),
commit `9cc1f296c99ebdb9ec153612fc95641c8b8f60d3`, public tree
`f5ff25a2de3b7e599a2557743e014100b45ba5cf`, stacks directly on #42.
The genuine optional `CONFIG_TALKMAN_WIPEONFORK` feature adapts the
official 3.10 donor and mandatory upstream lazy correction, retaining
ordinary private anonymous fork memory semantics, including KEEP,
without changing Bionic, randomness, policy or version. Default off.
Actual tested production tree `166081e70eda9a023e3f252a80712a1b79d30092`;
public adds only two test/documentation files. Independent review
confirmed exact patch/source and actual artifacts.

Pristine and candidate OFF generic tests on both ARM64 and AArch32
retained old behavior, including the expected EINVAL for unavailable
advice. Candidate ON passed ordinary owned nonsecret mapping tests:
zero the marked region only in child/grandchild, parent and neighbors
unchanged, KEEP subsequent inheritance, existing DONTFORK independence,
ordinary shared mapping rejection. Actual exported UAPI headers
compiled for both. Small-page tests do not establish THP/KSM coverage;
both are disabled in the retained mmo product.

Crucially, the exact same minimal static API37 Bionic programs that
aborted before main on #42 actually entered main and exited zero on
the ON candidate, both ABIs. The exact same R2 TinyALSA-source
static API37 fixtures then passed on synthetic ALSA Dummy: 11 controls,
48 kHz stereo playback 2048 frames and synthetic capture 1024,
monotonic timestamps and hardware-pointer query on each ABI. This
is a real application/library runtime compatibility improvement
without altering protected userspace. It does not show real sound,
actual selected vendor HAL, stock shared R2 or Android product boot.
The same generic ON image repeats previous ordinary UHID,
loop, close_range, FileObserver and owned tmpfs allocation/punch
regressions on both ABIs. Generic ON Image SHA-256
`4d9da7882fc9624e054ca5a930d7e40448ad47756fed630c6e4fcfe4ccf2cb99`;
OFF `42fcaa6ed286e999f11b336f3b8659e86c065a701705f9b988ce54f68535b190`.
No external network, physical devices or host disk used.

Both full mmo product builds passed, and independent artifact review
confirmed each config differs from previous #42 counterpart only
the optional feature toggle; 17 module paths, exact both ordered
original Talkman and Cityman DTBs, sys_madvise/loop handlers linked.
Stock Image 8,976,888 bytes SHA-256
`7cbd8a73757ed6b48cc0a30b232dcca5ee024e80bbc939a9e1ecebcb28e1291a`;
opt-in 9,014,244 bytes
`c6a61d9fc5529d55bf8e13a9748cef91e865c9627d4105b896438bc1635fe5b0`.
No mmo or Android product boot, device testing, image publication or
merge. This resolves the actual observed static API37 startup gate
for tested applications, not the independent stock BPF loader,
platform policy, VINTF, vendor/hardware or Android release gates.

The pinned R2 dynamic startup source uses its actual runtime APEX
and linker namespace configuration. A matching official generic
system image is listed but its contents were not accessed or
licensed/downloaded. An SDK shared stub, borrowed runtime snapshot,
fallback namespace or manually simulated APEX is not proof of
stock R2 activation. Keep dynamic ordinary process runtime as a
separate test on a genuine authorized matching Android product/VM.

### Additional genuine API37 Bionic library checks after #43

The successful actual static NDK r30 API37 process startup enables
further real library checks, separate from previous Musl fixtures
and from the unbuilt Android product. All use exact #43 optional ON
generic Image `4d9da7882fc9624e054ca5a930d7e40448ad47756fed630c6e4fcfe4ccf2cb99`,
no NIC, physical device, host volume or passthrough. Both ABI
clients run as unprivileged user on their own guest RAM scratch.

- Actual Bionic ordinary file metadata and watch fixture: mkdirat,
  openat, fstatat/fstat, data readback/inode identity, utimensat
  known timestamp, readdir, inotify create/close/delete and ordinary
  Unix socketpair plus poll all PASS on both ABI. The first test
  harness omitted standard guest devtmpfs; using the real normal
  kernel-populated guest devtmpfs fixed that setup error with the
  same executables and kernel, without any random/kernel/permission
  change. This is native libc, not Java or MediaProvider execution.
- Actual Bionic normal timerfd/epoll_pwait2: ordinary CLOCK_MONOTONIC
  and CLOCK_BOOTTIME relative expiration, readiness, read and
  disarm, finite empty timeout, both ABI PASS. No privileged alarm,
  clock setting, real wakeup, RTC or Android AlarmManager test.
- Actual unchanged R2 camera_metadata source, exact authentic five
  R2 logging writer-closure source files, verified official Bionic
  and static libc++ archives: four ARM64/AArch32 API37 static ELFs
  linked real logging symbols from their source objects, not a
  wrapper or an SDK stub. Both ABI typed synthetic BYTE/INT64/FLOAT[4]
  reads, missing tag, clone independence and append ownership passed;
  compact synthetic 120-byte public packet ARM64-to-AArch32 and
  AArch32-to-ARM64 both passed. The previous synthetic Musl test is
  now complemented with genuine Bionic execution. No logd delivery,
  product HAL/CameraProvider, image, live metadata or camera quality
  claim. This is an existing functionality test, no new kernel patch.

Separately, stock R2 Java NIO metadata and directory paths source use
regular stat/fstatat, getdents64 and normal inotify/socketpair/poll,
with creation-time fallback and no demonstrated mandatory statx or
openat2. Native AlarmManager has actual required timer clocks whose
kernel paths exist, but real wake support remains unverified.

### Additional GNSS and NFC source boundaries

Historical Talkman GNSS packages its custom 1.0 implementation, HIDL
daemon and CAF `gps.msm8992`, with actual product SMD/QMI/modem
paths present in the selected FDT, config and linked kernel.
R2 still has HIDL1.0 ordinary discovery fallback after later
interfaces; newer FCM and the exact installed vendor graph remain
independent. Historical v27 engine work is not proof of GNSS fix.

The #42/#43 retained board data has PN547 on I2C6 and compiled
legacy NQ driver exposing `/dev/pn547` ordinary operations.
Pinned R2 NFC's C++ stack retains HIDL1.0 discovery, while its
alternative Rust stack discovers AIDL only. Actual selected product
runtime flag remains unverified; the old community libraries and
firmware packaging recipe alone do not prove compatibility. No
firmware, private blobs, physical tag/HCE or NFC operation tested.
No new mandatory kernel ABI established by these checks.

An additional genuine API37 static C++ test with official Bionic and
verified static libc++/libc++abi passed on both ABIs on the same #43
generic opt-in Image: ordinary std::thread creation, mutex/condition
predicate-based exchange of known nonsecret values, thread-local
storage and join. This is native C++ runtime behavior, not ART,
vendor camera scheduling, performance or Android boot.

An additional genuine R2 `libsync/sync.c` test uses the real
Android API37 static Bionic rather than the earlier static Musl.
A separate exact #43 clean generic test configuration adds only
the software synchronization test requirements (not the product
config, which keeps SW_SYNC_USER disabled). Actual generic
Image SHA-256
`cf9ec1654a18d7bb592f71fdca83aad3fbe7ae55ec9b1d67048763117dd0a4a1`.
Exact #37 fixture four distinct processes, both ABI and both
merge-first/info-first orders, verify owned synthetic point counts
0/2 pending, 1/2 pending and 2/2 signaled, ordinary polling and
legacy-to-modern info timestamps; all passed. No hardware fences,
GPU or actual display. Existing kernel path, not a feature patch.

A concrete camera provider architectural boundary remains.
Historical public Talkman packages an AArch32 vendor camera HAL 3.2
and declares legacy HIDL provider 2.4 passthrough, alongside
its actual historical 32-bit cameraserver override. Stock R2
cameraserver is built for the primary ABI, 64-bit on this ARM64
product, and cannot directly load the old 32-bit module. The exact
R2 genuine binderized legacy 32-bit provider target
`android.hardware.camera.provider@2.4-service` (distinct from
the `_64` target) exists and could own the real A32 module in its
vendor process with ordinary hwbinder framework communication.
This is a candidate source architecture, not a built or selected
service. The historical vendor module also directly links
system-only libcamera_client while R2 does not declare a vendor
variant; resolving the real supported dependency remains necessary.
No replacement camera HAL, placeholder, renumber or policy change
is proposed. Preserve exact existing camera quality/calibration
and actual hardware test gates.

### Real vendor camera-helper eligibility and classic memfd

The exact R2 already vendor-available static
[android.hardware.camera.common-helper](https://android.googlesource.com/platform/hardware/interfaces/+/ad6c3f901a7d9bcd7129c59c6b2bd59348c8e356/camera/common/default/Android.bp)
contains genuine C++ CameraMetadata and CameraParameters implementations
in a helper namespace, not a drop-in framework libcamera_client.
Private ordinary API37 Bionic static test uses those two exact source
files, real R2 String8/String16/SharedBuffer/Unicode/VectorImpl sources,
the independently verified actual R2 C metadata and log writer
closure, and genuine static NDK libc++/libc++abi. Normal section
linking retains actual helper operations; no VendorTagDescriptor
methods are exercised or retained in tested ELF symbol tables.
Both static ARM64 and AArch32 executables pass on the same #43 ON
generic kernel: ordinary typed public timestamp/request-id, append,
release and actual C validation, and real legacy CameraParameters
picture-size/JPEG quality flatten/unflatten roundtrip. Independent
evidence review confirmed actual source, ELF/link map, initramfs and
guest results. No real HAL, vendor-tag data, full helper/Soong,
provider registration, buffer import, camera/image or device claim.
This is a plausible real vendor boundary to investigate in a separate
A32 QCamera2 build, not a replacement or vendor namespace workaround.

Actual static API37 Bionic classical shared file test independently
passed both ABIs on #43 ON: genuine memfd, size and known bytes,
F_SEAL_SHRINK/GROW/SEAL, normal forbidden resize returns EPERM,
unchanged size and own shared mapping after fork. This neither
implements additional seals nor resolves the independent stock R2
Perfetto version gate.

The actual retained #43 Talkman SD controller is enabled and four-bit,
vendor fstab registers the matching coldboot MMC path, and MMC block
exports the genuine perdev_minors parameter used by pinned vold.
R2 ordinary FAT32 path needs assembled executables sgdisk, blkid,
fsck_msdos and newfs_msdos; both FAT tools are required for its normal
filesystem support check. Whole-volume probing is conditional on
successful partition scanning, not a response to failure. Historical
board evidence is cold card detection, not live hotplug or a
measured R2 physical FAT32 mount. No card/host storage operated on.

### Draft #44: actual ION UAPI export destination and Qualcomm layout

[Draft #44](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/44),
commit `27e350ee417819bc6e7f57552ae3bd6c6cf152ee`, public tree
`4bf3880a8f4cd3a8b3780b5e567830bdc519dd82`, stacks directly on #43.
This is a genuine host-side build packaging correction, not a
runtime kernel or new ION operation. Exact #43 custom
INSTALL_HDR_PATH made headers_install report success while
putting its staging ION dependencies in unintended sibling
objtree/usr instead of the selected root. The generated wrapper
then failed to compile for both ARM/ARM64. Using the existing
local Kbuild destination-y override fixes the requested export.
No actual UAPI file content, ioctl number, driver, product config,
permissions or runtime change.

Default pristine and corrected default/custom header installs
and actual GCC + official Android Clang compile PASS for both
ABIs. Per ABI all 792 installed header paths and SHA-256 contents
are identical to pristine default, and actual test objects are
byte-identical per ABI across baseline default and both corrected
styles. No misplaced nested staging files in fresh custom exports.
The included standalone host regression script itself completed
all four runs. Independent source/evidence review confirmed actual
files. Historical board uses default KERNEL_OBJ/usr/include, so
this is not evidence that the actual stock R2 HAL build is
unblocked. No mmo rebuild or Android runtime is implied.

Separately, original public Qualcomm donor private_handle_t at
[exact historical source](https://github.com/LineageOS/android_hardware_qcom_display/blob/bce1c8a57eb18150f50313093550ff32e7cf84a1/msm8994/libgralloc/gralloc_priv.h)
compiled with actual R2 libhardware, libcutils, graphics and NDK
API37 target headers. Actual compiler record dumps show both
ARM64/AArch32 native_handle 12 bytes, private_handle 112 bytes,
alignment 8, 2 ordered FDs + 23 integer slots; all field offsets
equal, including fd12, metadata fd16, size28, offset32,
base40, metadata offset48, gpuaddr56, format64, widths68/72,
producer/consumer usage84/88, backing_store96, metadata base104.
This is an important wire layout prerequisite for the candidate
32-bit camera provider, not an actual buffer transport, allocation,
cache-coherency, import/free, protected access or display test.
The stock R2 Mapper4+ selection remains a separate provider
blocker. Its device API condition uses real ro.build.version.sdk
and the inherited public CP4A flag is enabled read-only; old
Talkman shipping API metadata does not change this. No version,
policy, gralloc or provider workaround.

### Conditional newer native-service process creation

Exact R2 includes a real native-service Zygote provider which calls
clone3 without a fallback on that native path. #44 retains old
ordinary clone/fork/waitid and lacks the newer full clone3 ABI.
Public native-framework flags are enabled, but ordinary managed
apps use managed Zygote; the identified image decoder sandbox
stock consumer is conditional on a separate default-disabled HWUI
flag. This is a genuine omitted capability for that native-service
path, not a demonstrated stock baseline managed-app boot failure.
A real complete clone3 backport needs architecture thread-copy,
versioned arguments and process/PID-fd lifetime semantics, not
advertising a one-shape implementation. No patch or runtime
experiment in this area.

### Draft #45: actual `MemAvailable` reporting and R2 ordinary API

[Draft #45](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/45),
`57e67dda7b15f61e1937e657d3aa6d373ac201b6`, is an optional,
default-off read-only report, based on authentic upstream changes
[34e431b0](https://github.com/torvalds/linux/commit/34e431b0ae398fc54ea69ff85ec700722c9da773)
and [84ad5802](https://github.com/torvalds/linux/commit/84ad5802a33a4964a49b8f7d24d80a214a096b19).
The existing real allocator reserves, file LRUs, slab counts and low marks
are used; no allocator, reclaim, policy, security, or hardware code changed.
R2 framework `008444ab4b0b846a884dcbe6de97d8d5cd4e7451` uses that key
for ordinary ActivityManager.MemoryInfo.availMem; actual R2 libmeminfo source
leaves zero when it is absent. This is a reporting fix, not a boot or LMKD fix.
Same genuine API37 Bionic static ARM64/AArch32 UID65534 fixture shows absent
on pristine #44 runtime-equivalent #43 and candidate OFF, exactly one
positive, page-aligned kB field after MemFree on ON, other names/order
identical. Quiet generic result 222996/222948 kB of 238892 kB (separate
snapshots); clean isolated QEMU exits, all 14 previous normal regression
tests PASS on ON. Both full stock and opt-in mmo builds passed; only one
new optional config item, all 17 previous module paths and both ordered FDT
bytes preserved. No Android product image or phone testing. The full
`RssAnon/RssFile/RssShmem` split is separately HOLD: mixed old per-mm
file/shmem accounting requires genuine upstream lifecycle accounting, not
renamed or fabricated counters. The ordinary R2 memory consumer exists,
but a partial split is not full compatibility.

### Actual private HAL1 source-object progress, not installed camera

Verified real R2 native_handle.cpp Bionic same-ABI and two-way ARM64↔A32
private synthetic two-descriptor transfer, ordered own FD lifetimes and
92-byte explicitly serialized scalar metadata; not real HIDL/ION or
gralloc, camera or display. Separately all nine actual HAL1 QCamera2
translation units in the pinned Talkman public device tree
`baccc18e6f9352a66cc8651234cbcf8fc5bf80ec` compiled as ELF32 ARM with
real R2 Clang/API37 and vendor-available common-helper. Private source
only (no public device edit): scoped helper CameraParameters/Size and
45 equivalent String8 c_str replacements, one empty replacement; five
other source TUs identical. Real #44 selected generated CAF media/V4L2/ION
headers byte-identical with dependency manifest, real ARM32 Bionic
standard headers; raw full old UAPI export ahead of Bionic instead produced
a real sigaction conflict. This allowlisted context is not full historical
Soong generated_kernel_headers integration. Authentic 136 CameraParameters
references satisfied by vendor helper; actual partial `ld.lld -r` with
all nine objects and helper succeeded, SHA256
`78918c52992336ba59816ef399884f73cef92b8c739e35c393fc519f956d4b19`;
167 other unresolved external references remain. No full final HAL shared
link, provider registration, vendor tags, ION allocation/import, real
camera or hardware tests. In the actual R2 HAL1 HIDL wrapper, returned
native handles are duplicated before HAL close/delete, whereas local old
producer's FD is owned by ION allocation and its envelope is delete-only.
The selected legacy Clark batch metadata type vs VideoNativeHandleMetadata
is a separate layout and ownership test gate; not changed or assumed safe.
FUSE cloned worker FD is optional with real R2 libfuse fallback to original
session FD; #44 disconnects the whole session on release, so do not import
only the clone ioctl without its true full upstream 4.2 lifetime/queue
series. All mandatory same-device gates below remain.

### Expanded private actual HAL3 and common source gate (all 22 TUs)

All five common, nine HAL1 and eight HAL3 actual TUs listed in public
Talkman QCamera2/Android.mk compiled as ARM32 ELF relocatables using
actual R2 clang and API37 Bionic NDK, real vendor helper headers and
the above narrow CAF UAPI context. The exact public BoardConfig sets
TARGET_USES_AOSP and TARGET_USES_MEDIA_EXTENSIONS true (external optional
vendor override remains unverified). Six source CPPs changed only using
52 public equivalent String8 c_str and one empty replacement; sixteen
CPPs byte-identical. Two headers use scoped actual CameraParameters/Size
and CameraMetadata helpers, HWI duplicate include migrated. Independent
Astra checked 78 actual device source dependencies: 70 byte-identical,
8 intended differences, no framework CameraMetadata/Parameters headers.
All HAL3 TUs including unchanged QCamera3VendorTags and actual
QCamera3HWI log variable owner; no fake global. Actual R2 helper
CameraMetadata, CameraParameters and VendorTagDescriptor objects included
in real `ld.lld -r` partial link, SHA256
`f11fdc38d789c1e4af5ac44cc26ff564fa783a4b9aa7f55aabbc263c263ba5b2`.
Exactly 231 unrelated external references remain; no unresolved
CameraParameters/CameraMetadata/VendorTagDescriptor/old String8 or
gCamHal3LogLevel. The C metadata callbacks, real logger, Fence, ION and
gralloc, JPEG, native-handle etc remain dependencies, not fake.
Warnings retained, including later camera3 callbacks naturally omitted
from original HAL version. No shared camera HAL, loaded provider,
runtime vendor tags, full product Soong integration, actual device,
camera quality or hardware PASS. Public device checkout unchanged.
This is meaningful source eligibility, not completion of camera port.

### Draft #46: real optional evdev BOOTTIME and queue semantics

[Draft #46](https://github.com/KrzysMak1/android_kernel_mmo_msm8994/pull/46)
`c2ccc36d8bf01f1f8d6bd05af344ae0968877574`, exact #45 parent, default
off and built-in ARM64 evdev only. Authentic upstream BOOTTIME selector
aac8bcf1 and follow-ups for sequence-protected conversion, pending queue
reset, empty queue and same-clock handling. Existing MONOTONIC batch
sample and real sequence-protected sleep offset are used, with existing
REALTIME/default-MONOTONIC and legacy old↔old queue behavior preserved.
Only BOOT-involving pending queue transitions reset unread events under
existing lock, insert one SYN_DROPPED before next complete packet; no
marker for empty/same-clock requests and no changes elsewhere. Existing
vendor last-complete-packet wake accounting source-reviewed, not tested
with physical suspend. Genuine R2 EventHub requests BOOTTIME on ordinary
evdev SENSOR class. Actual Talkman direct sensor HAL already timestamps
BOOTTIME; no claimed onboard sensor failure.

Same actual API37 Bionic A32/A64 private synthetic own one-button UHID
test on pristine #45 and candidate OFF/ON: default and explicit mono
same batch, REAL correct range, invalid ID rejected, pending old↔old
retained; baseline/OFF BOOT EINVAL, ON accepts. Both BOOT-involving
pending transition directions produce exactly one marker then the new
packet, other opens unchanged, duplicate and empty switch no marker.
Exact own scan output and lifecycle/QMP pass. 14 previous normal
regressions plus actual #45 available memory dual ABI pass on ON.
Both full stock and opt-in mmo builds passed, only one option, 17 module
paths and exact both ordered FDT bytes preserved. No nonzero suspend
offset measured and no actual phone, hardware, Android product or boot.

### Real additional camera public C-loader and official support objects

All six real public mmcamera, seven mmjpeg and one qomx C TUs compiled
unchanged for genuine API37 ARM32, verified actual msm8992 board flags
(including JPEG pipeline/concurrency=1), with byte-identical selected
additional CAF kernel exports of media/sensor/V4L2 headers. Real 14-C
partial link exports camera_open/jpeg_open/jpegdec_open/OMX_Init.
Combined previous 22-TU partial and actual 14 C TUs plus three actual
vendor helpers: SHA256
`650303bb12af745296ff08432f4411d2be2cc040bb8e90cc5e54caf0780858d4`,
227 remaining references. Actual stock source qdMetaData and R2 real
Fence, libutils, C metadata, native_handle, libsync, logging, properties,
trace support also compiled/partially linked privately, no fake.
No daemon, JPEG plugin, shared HAL or native provider ran. Public codec
plugins are dynamically loaded; compile alone does not establish them.

Important ABI gate: real platform R2 clang prebuilts
`f2a51799…/clang-r596125/android_libc++/platform/arm/include/c++/v1/__config_site`
officially sets `std::__1`, while the existing API37 NDK preflight objects
use actual `std::__ndk1`. The two cannot be mixed into final vendor product;
need coherent genuine R2 platform vendor toolchain and actual Soong
variants, not symbol renaming or stub shared libraries. All physical
camera, provider, ION, gralloc, tag and feature gates remain.

### Additional real platform ABI/CRT and ordinary driver proof after #46

Actual R2 Clang common libc++ header tree
`82f55e1965a1e7efa0fb4a045f097f0b658d3d71` verified from official
archive; host config symlink not extracted, authentic platform ARM
config blob 5f6f8afa… verified and used first, official common headers
second exactly as R2 Soong. Actual official ARM libc++.so blob
525119fa… verified. All 47 real C++ objects (22 device TUs + 25 actual
public support) rebuilt with genuine platform std::__1 and no NDK
C++ headers, with true API37 NDK C headers (not full platform vendor
Soong). Combined actual 14 C stack and 2 actual C metadata/libsync
objects in 63-object private partial ELF32 ARM, SHA256
`6c08e87c4631d881b802208164576fca6eb2de0cea79dcaffb75bdc2bc1451cd`.
All expected real standard C++ symbols in official platform libc++,
Bionic owns __cxa_atexit. Independent actual ELF/source/hash check.
Real libbase strings, parsebool, posix_strerror_r and exact R2
libhardware source compiled as four additional objects; actual
67-object partial SHA256
`75274e2edabec8edeeea8fc0a3e26723a437d127cc13b52f7ae540437eaefe4f`.
Actual 206 undefined symbol names classified by real R2 libc/libm/libdl
maps, official ARM libc++ exports, compiler builtins/CRT, and actual
libvndksupport map. Zero unmapped strong, three optional weak CallStack
names. Actual generic libhardware object is not the final vendor
variant; retains stock generic system path, must not be used as vendor
loader or to change namespace policy.

Exact genuine R2 public Bionic crtbegin_so, crtend_so and crtbrand
source and real helper headers privately compiled with official clang,
actual platform SDK 37 note; combined with same 67 objects and real
compiler_rt archive in partial ELF32 ARM SHA256
`4dc2ffddfc445985e832071221dc781b7d3b861207963ea4db489fc9b2d087ad`.
Real hidden DSO-local __dso_handle and destructor callback present,
ARM helper refs resolved, 189 remaining undefined, zero unknown strong
source ownership. Actual Runtime SDK snapshot ARM CRT is API36/clang20
and SDK .so binaries are linker-only stubs, not used as implementations.
No full final shared DSO or real stock platform vendor build, actual
loader/namespace behavior, camera provider/codec or hardware. Next
actual product gate needs genuine source-built R2 platform libraries
and proper separate Talkman vendor Soong modules, not flattened partial
ELF or SDK stubs.

Exact #46 generic ON real API37 TinyALSA v2 PCM_MMAP synthetic ALSA
Dummy (both ABI): 2048 silent frames playback and 1024 synthetic capture,
real mapped-data path and monotonic hw pointer/timestamps; separately
actual tinyalsa Master Volume stereo control set left 37 and restore
0/0, other channel unchanged, both ABI. No physical audio, microphone
or actual audio HAL. Exact #46 test-only generic adds only STAGING and
ASHMEM positive config; real raw ashmem ordinary own 4096-byte buffer
through two MAP_SHARED views passes both ABI, including ordinary close
and remaining maps. Exact stock R2 HandleAshmemUevent source supplies
the genuine expected stock device naming through normal ueventd provider;
no manual alias, no actual assembled ueventd/libcutils test. Existing
product ASHMEM already enabled. No new kernel patch for these confirmed
ordinary capabilities.

### Additional physical-facing ABI and removable-storage gates

Exact #46 opt-in actual mmo vmlinux SHA256
`b72a24044abba3a68b7fda3f8bd3b65856f0b1429821d7697f95629d10d26f43`
DWARF was read for compiled ARM64 kernel compat V4L2 and sensor init
structures. Real API37 A32 Bionic compile with actual selected CAF
exported headers generated constant-object records SHA
`0c7fa22b2a5e12ff189d782289f02ad14ef7ed791340afe0af79eae63d6adb8d`.
14 actual struct sizes, 89 top-level member offsets, all 16 actual
public camera loader ioctl command encodings and relevant two CAF
payload extents match. v4l2_buffer compat68, plane60, event128,
format204, sensor init compat180, media device/entity fixed256 bytes;
CAF format overlay52 B fits actual raw field200 and pix_mp compat
copy192, actual event payload64. Independent Astra read exact compiled
stock kernel DWARF and actual A32 public C-loader call immediates also
confirm command layouts. Stock camera/media/UAPI source unchanged
between #42 and #46. Actual front/rear discovery depends on the real
sensor driver media entity flags/group and loader decoding; source
bridge exists, no camera module probe/order/hardware validation.
No actual ioctl or device, pointer/USERPTR copy/lifetime/ION/daemon
or closed ISP commands, image capture or calibration proven.

R2 vold uses BLKGETSIZE64 for ordinary removable capacity, gptfdisk
also uses logical/physical sectors. Actual API37 Bionic A64/A32
readers on one tiny read-only RAM-backed private guest loop of known
1048576 bytes verify BLKSSZGET=512, BLKPBSZGET=512 and full real
64-bit count, including A32's different ioctl encoding and cleared
nonzero preseeded high word. No actual vold, partition discovery,
physical card or host disk. Separately genuine official dosfstools/mtools
created an owned FAT32 regular 64 MiB image with known long filename
and actual read-only fsck success; same #46 generic ON in isolated
guest mounted it via its own loop with vfat utf8=1,shortname=mixed,
time_offset=0. Both Bionic ABIs read known file, created own long-name
file, wrote/fsync/renamed, set/read known even FAT mtime, unmounted
and remounted read-only, verified both file contents and timestamps.
No physical slot/SD, stock vold fsck/partition tooling, hotplug,
exFAT or hardware claim. Existing FAT32 kernel support verified.

In addition actual R2 TinyALSA API37 static both ABI synthetic Dummy
Master Volume stereo read/set one channel/read/restored exact
original verified; no actual microphone/loudspeaker/hardware.
All these are proofs of existing functionality, not new kernel
patches or completed system.

### Additional native peripheral source and actual product service boundaries

Actual unchanged public Talkman sensors_hal.c, liblight/lights.c,
vibrator/vibrator.c and thermal/thermal.c compiled as genuine
ARM64/A32 API37 relocatables using real R2 common and vendor
libhardware headers; actual HMI defined for each, no warnings. The
vendor lights/thermal headers exist under include_vendor, no fake.
The real sensors C source uses I2C_RDWR. Actual #46 product vmlinux
DWARF native i2c_msg and i2c_rdwr_ioctl_data both16; compat12/8;
actual A64/A32 userspace compiled UAPI matches both records and 6
field offsets per ABI plus actual command 0x0707. Existing global
fs/compat_ioctl.c handles real ordinary I2C compat; not absent merely
because i2c-dev has only unlocked_ioctl. No register transaction,
device bus, sensor accuracy, light/vibration or thermal test. Actual
two platform STL Power helpers HintConfig and Sysfs also compile
unchanged both ABIs; no sysfs operation, power behavior, off-mode
prototype or service build. GNSS original worker CPP byte-identical
to stock R2; legacy header omitted <memory> and genuinely fails
platform unique_ptr lookup. Exact official R2 header differs solely by
include <memory>; both private source objects pass with that real
header. No GNSS fix/daemon, HIDL wrapper or public device changes.

Existing core ION ABI statically checked real A64/A32 ordinary
ALLOC/SHARE/IMPORT/FREE, actual kernel native/compat DWARF and public CAF
headers: ALLOC32/20, fd-data8, handle4, exact ioctl words, no secure
operation, cache policy, real heap, allocation, import, ION lifetime
or camera buffer proof. Existing #46 camera/ION driver source
preserved, private header tests not device ioctls.

Exact stock R2 runtime routing matters more than compiling old HMI:
R2 Sensors uses AIDL then actual HIDL 2.1/2.0/1.0 fallback for absent
versions, and actual R2 HIDL1.0 wrapper loads native sensors module;
Talkman advertises 1.0 passthrough 32+64 and real native 1.3. Assembled
provider and actual sensor/FCM still open. In contrast exact R2
LightsService only looks up **AIDL ILights/default**, and
VibratorManagerService uses **AIDL IVibratorManager/default or the
declared individual AIDL IVibrator/default**, with no HIDL fallback.
Public Talkman currently declares HIDL light2.0 and vibrator1.0;
source C builds alone therefore cannot restore these Android service
paths. Legitimate separate native AIDL device-service adaptation,
with actual supported capabilities and normal VINTF/product build,
is needed, not kernel or manifest version spoofing. Thermal exact
R2 attempts AIDL then HIDL2.0/1.1/1.0; public Talkman merely packages
thermal.talkman native module and no explicit thermal manifest
declaration; actual inherited provider not established. R2 GNSS,
Health and Power retain legacy fallback routes under actual
conditions, but not proof of VINTF match. R2 NFC Java selects C/C++
or Rust path; legacy C++ can fall back HIDL, exact Rust route is
AIDL-only. Actual build flag and real proprietary NFC firmware/module
remain prerequisite, not created or replaced. FCM requirements and
stock supported kernel are independent of runtime fallback. The
device source documents own legal extraction of required real vendor
files; these and complete Android platform build are not available in
the current kernel-only cloud preflight.

Additional optional gaps held: IncFS absent, but R2 normal ADB
automatically falls back regular stream/push and only explicit
incremental installs lack fallback; boot service disabled path real.
AF_UNIX stream splice missing, real conditional FileUtils socket
source path no fallback, but upstream requires shared receive/buffer
lifetime refactor; no partial backport. CPU/IO pressure telemetry
is genuinely optional in R2 ANR/Perfetto and absent files skipped;
actual complete scheduler accounting needed, not fabricated. CPU
monitor cpufreq policy topology only debug/eng, old per-CPU path exists
but no standalone alias; full lifecycle needed. Ordinary stock CPU
times/load present; only optional new discard/flush disk telemetry
requires real accounting. Full exFAT remains independent HOLD, not
inferred from successful FAT32. No security bypass, fake metrics,
or property/matrix modifications.

## Mandatory hardware parity gate

"Complete" means preserving every function that works on the current Talkman
ROM before the Android 17 experiment. Compare the same physical phone, known
firmware and hardware, and the same peripherals or scene. Record the exact
old/new ROM, kernel, config, DTB, proprietary-vendor build and RM model in a
test report, not any device or carrier secrets. Do not mix the QEMU kernel
config with the product one.

Use the [public v27 table](https://github.com/KrzysMak1/android_device_msft_talkman/blob/baccc18e6f9352a66cc8651234cbcf8fc5bf80ec/README.md#L49-L79)
as a historical starting inventory on one RM-1104, not the current runtime
test. Reconfirm the baseline on the actual latest installation. Mark each
row `pass`, `regression`, `not verified`, or `already unsupported`.
A regression or unverified working baseline row blocks a hardware parity claim.

| Area | Paired checks on the same handset |
| --- | --- |
| Boot, storage and stability | Cold/warm boot, lock/unlock, reboot, read/write persistent internal storage, suspend/resume and screen-off battery behavior if confirmed in baseline. |
| Display and input | Native resolution, touch across the panel, brightness, backlight, orientation and existing color profiles. |
| Wi-Fi, Bluetooth, modem | Both Wi-Fi bands and rejoin after suspend; Bluetooth scan, pairing and A2DP if confirmed on that baseline; SIM/LTE registration, data, ordinary calls/SMS/MMS and existing call-audio paths. |
| Audio and power | Loudspeaker and any working microphone, earpiece or headset path; USB charging, current/battery reporting and safe behavior across standby. |
| Rear and front camera | Preview/capture on both cameras where supported; compare equivalent resolution, save latency, focus/OIS, existing flash behavior and the same controlled scene for AE, AWB, corners and color. Confirm the same PureView/ARC paths and calibration are used, not merely that the app opens. |
| Sensors and peripherals | Compare all sensors, NFC and location at the level actually working in the baseline; test existing USB data or other peripherals where applicable. |

Features already unsupported remain separately listed, not passed or promised
by this gate. A VM boot, kernel build, DTB match or app-launch screenshot alone
does not satisfy hardware parity. Do not flash or release on that basis.

No change to the default branch, phone, or flashable release is implied by
this roadmap. Retest boot, storage, display, networking, suspend and the
existing Talkman camera baseline before giving any compatibility claim.


### Additional independent API 37 evidence (2026-12-22, 05:55 CET)

No additional kernel production change follows from these compile-only
checks. The last verified kernel draft remains #46 on Linux 3.10.108.

* **Recovery framebuffer geometry.** R2 recovery
  [minui](https://android.googlesource.com/platform/bootable/recovery/+/refs/tags/android-17.0.0_r2/minui/graphics.cpp)
  retains DRM-to-fbdev fallback; its fbdev backend uses fixed and variable
  geometry. Actual #46 product DWARF and real API 37 AArch32/AArch64
  compile-only objects match the 17 selected sizes, used offsets and command
  constants on each ABI (fixed info 68/80 bytes, variable info 160, bitfield
  12). The legacy compat capability/reserved tail differs and is not read by
  this consumer. No framebuffer ioctl or physical panel test performed.
  Evidence archive SHA256
  `baa7763d2368af0798aa19724071cd94c2c3bb3d1d83505dbd35c4fe8af22fb1`.

* **Stock light and haptics binding source.** Exact
  [R2 AIDL compiler source](https://android.googlesource.com/platform/system/tools/aidl/+/d5c6d4c121711e94883f4823673c0b3d291653cf)
  was built as a manual native Linux host tool with official Clang 22,
  official Bison/Flex/M4, verified R2 host dependencies, and real static-link
  closure. The R2 distributed prebuilt generated a five-argument
  `defineClass` call that the exact R2 Binder NDK header rejects. The
  R2 source-built tool instead generates the correct four-argument call.
  No Binder headers, AIDL schemas or generated sources were edited.
  Real frozen Common V2, FMQ V1, Audio Common Types V5 and Vibrator V4
  preprocessed graph: 103 generated units, 309 headers, 103 dependency
  files; **103/103 real AArch32 and 103/103 AArch64 relocatable objects**
  built against genuine API 37 Bionic, R2 platform C++/Binder NDK headers
  with platform stability support. Direct include and per-file
  preprocessed generated bodies were identical except invocation comments.
  Lights V2 separately: six units, 18 headers, six dependency files and
  **6/6 real objects on each ABI** with the correct V2 metadata.
  These are manual source/compile checks, not a complete Soong module,
  dynamic link, registered service, VINTF match or actual motor/LED test.
  The legacy C backends still need honest AIDL services with only real
  supported operations. Stock R2 Lights V3 client explicitly gates
  animations on interface version >=3; V2 baseline remains real.
  Evidence archives SHA256 vibrator
  `b569eebc2ccdbab0c111ad860879e68cc932ced0682038162594c59e484f2ba0`,
  lights `1016f3ab9090b6b1ee9907f6cf2d9555d4a73d11599d44e6a8ee950c0a982428`.

* **Display userspace, a genuine unresolved stock gate.** The current public
  Talkman CAF modules provide HWC device 1.5 through the actual R2
  [HIDL Composer 2.1 HWC2-on-1 adapter](https://android.googlesource.com/platform/hardware/interfaces/+/refs/tags/android-17.0.0_r2/graphics/composer/2.1/utils/passthrough/include/composer-passthrough/2.1/HwcLoader.h)
  path. Primary service architecture is ARM64 under the normal R2 build
  selection; actual assembled ELF remains unverified. Stock R2
  [GraphicBufferMapper](https://android.googlesource.com/platform/frameworks/native/+/refs/tags/android-17.0.0_r2/libs/ui/GraphicBufferMapper.cpp)
  skips mapper 2/3 when device API >=36 and
  `require_gralloc4_or_newer` is true. Exact
  [R2 release flag](https://android.googlesource.com/platform/build/release/+/refs/tags/android-17.0.0_r2/aconfig/cp2a/com.android.graphics.libui.flags/require_gralloc4_or_newer_flag_values.textproto)
  is enabled and read-only in the inherited aosp_current configuration.
  Talkman's tracked mapper/allocator 2.0 therefore does not suffice.
  A genuine supported mapper4/5 + corresponding allocator and compatible
  actual CAF/EGL/camera buffers are required; do not relabel or bypass the
  requirement. No standalone missing normal display kernel ioctl identified.
  Separately, original CAF `msm8994/libqdutils/mdp_version.cpp` built for
  API37 AArch32 but genuinely failed ARM64 at two `PAGE_SIZE` uses.
  Private compile-only candidate (source blob
  `5949dc96c5d8a23399c82564fa3c57845f43a8a3`) adds explicit
  `<unistd.h>` and uses `static_cast<size_t>(getpagesize())` at both uses,
  as R2 Bionic recommends. Both real API37 objects pass; no actual display
  HAL built or public device tree changed. Three other CAF display units
  also expose ARM64 page-size build errors, not a missing kernel syscall.
  Evidence SHA256 `965bcc18593b222fd1284588fe28df416e9f9a619ab459a17cd69b8b5df7d0bf`.

The complete Android product, VINTF and physical handset parity remain distinct
unmet gates. These verified partial results must not be presented as a booting
Android 17 or a fully working display, motor, LEDs or camera.
