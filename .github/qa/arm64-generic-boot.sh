#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Public branch-only, ordinary diskless generic boot QA. No host install or mounts.
set -euo pipefail
export LC_ALL=C
kernel="$GITHUB_WORKSPACE/kernel"
out="$RUNNER_TEMP/talkman19-generic-arm64-boot"
test ! -e "$out"
mkdir "$out"
test "$(uname -m)" = x86_64
test "$(id -u)" -ne 0
test "$(git -C "$kernel" rev-parse HEAD)" = "$GITHUB_SHA"
test -z "$(git -C "$kernel" status --porcelain --untracked-files=all)"

# Repeat the exact compiler pin and previous independently verified wrapper-only
# Python shebang adaptation. No kernel source modification or compiler shims.
check_toolchain() {
    local dir="$1" prefix="$2" commit="$3" tree="$4" real_hash="$5" wrapper
    test "$(git -C "$dir" rev-parse HEAD)" = "$commit"
    test "$(git -C "$dir" rev-parse HEAD^{tree})" = "$tree"
    test -z "$(git -C "$dir" status --porcelain --untracked-files=all)"
    printf '%s  %s\n' "$real_hash" "$dir/bin/real-$prefix-gcc" | sha256sum -c
    for wrapper in "$dir/bin/$prefix-gcc" "$dir/bin/$prefix-g++"; do
        printf '%s  %s\n' d6feb5d499457af0e4ed41d45e008e61dc69a6b644940686703f2e8386461049 "$wrapper" | sha256sum -c
        sed -i '1s|^#!/usr/bin/python$|#!/usr/bin/python3|' "$wrapper"
        printf '%s  %s\n' 78a50fd89b4927046a0aa8e90f695f3cf7fc24367d5dc5de74c8e4a49823f008 "$wrapper" | sha256sum -c
    done
    diff -u <(printf '%s\n' "bin/$prefix-g++" "bin/$prefix-gcc" | sort) <(git -C "$dir" diff --name-only | sort)
    "$dir/bin/$prefix-gcc" --version
}
check_toolchain "$GITHUB_WORKSPACE/tc-aarch64" aarch64-linux-android 5e030eafe024784a73cdf47e6936ac0dbfc763dc e7490667e01ac0301c96915927902e3e654437d0 d0778e4c07ba17c6d56859d74317c810a32497c31a72de630766f2bff727c867
check_toolchain "$GITHUB_WORKSPACE/tc-arm" arm-linux-androideabi 111258a10e017f067b27e6cfcea7619d753f3309 e21ca99fc9d742dd0e44b1713360c60bee35d434 f723c62a4ea233c25914b0216ca9ae917fe99d3a7b67a780910a65e66143ff9b
export ARCH=arm64
export CROSS_COMPILE="$GITHUB_WORKSPACE/tc-aarch64/bin/aarch64-linux-android-"
export CROSS_COMPILE_ARM32="$GITHUB_WORKSPACE/tc-arm/bin/arm-linux-androideabi-"
export PATH="$GITHUB_WORKSPACE/tc-aarch64/bin:$GITHUB_WORKSPACE/tc-arm/bin:$PATH"

# Unprivileged distro package acquisition. All APT state, configuration and
# downloads are isolated under this job's output directory; the trusted runner
# archive keyring and installed package status are read-only inputs. APT verifies
# signed official archive metadata and package digests. Never install packages,
# run maintainer scripts, alter host config, or accept unsigned sources.
aptroot="$out/apt"
qroot="$out/qemu"
mkdir -p "$aptroot"/{empty,lists/partial,archives/partial,downloads} "$qroot"
test -r /usr/share/keyrings/ubuntu-archive-keyring.gpg
: > "$aptroot/empty.conf"
cat > "$aptroot/sources.list" <<'SOURCES'
deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://archive.ubuntu.com/ubuntu noble main universe
deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://archive.ubuntu.com/ubuntu noble-updates main universe
deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://security.ubuntu.com/ubuntu noble-security main universe
SOURCES
cat > "$aptroot/apt.conf" <<APT
Dir::Etc::main "$aptroot/empty.conf";
Dir::Etc::parts "$aptroot/empty";
Dir::Etc::sourcelist "$aptroot/sources.list";
Dir::Etc::sourceparts "$aptroot/empty";
Dir::State::lists "$aptroot/lists";
Dir::State::status "/var/lib/dpkg/status";
Dir::Cache::archives "$aptroot/archives";
Dir::Cache::pkgcache "$aptroot/pkgcache.bin";
Dir::Cache::srcpkgcache "$aptroot/srcpkgcache.bin";
APT
export APT_CONFIG="$aptroot/apt.conf"
apt-get update
# Resolve the current signed Ubuntu candidate, not an expired package pin.
# All three must agree on the same supported 8.2.2 Ubuntu package family and
# cannot be older than the last reviewed minimum or an installed package.
qemu_min='1:8.2.2+ds-0ubuntu1.20'
qver=
qpackages=()
for package in qemu-system-arm qemu-system-common qemu-system-data; do
    policy=$(apt-cache policy "$package")
    printf '%s\n' "$policy"
    candidate=$(awk '$1=="Candidate:" {print $2}' <<<"$policy")
    installed=$(awk '$1=="Installed:" {print $2}' <<<"$policy")
    test -n "$installed"
    [[ "$installed" != *$'\n'* ]]
    if ! [[ "$candidate" =~ ^1:8\.2\.2\+ds-0ubuntu1(\.[0-9]+)?$ ]]; then
        echo "HOLD: no supported signed Ubuntu 8.2.2 candidate for $package"
        exit 1
    fi
    if ! dpkg --compare-versions "$candidate" ge "$qemu_min"; then
        echo "HOLD: candidate is older than the reviewed minimum for $package"
        exit 1
    fi
    if [[ "$installed" != '(none)' ]] &&
       ! dpkg --compare-versions "$candidate" ge "$installed"; then
        echo "HOLD: candidate would downgrade installed $package"
        exit 1
    fi
    if [[ -z "$qver" ]]; then
        qver="$candidate"
    elif [[ "$candidate" != "$qver" ]]; then
        echo "HOLD: signed QEMU package candidate versions disagree"
        exit 1
    fi
    qpackages+=("$package=$candidate")
done
printf 'Selected signed QEMU candidate: %s\n' "${qpackages[@]}"
# Resolve only ordinary missing runtime dependencies and bc if needed. No
# proposed removal/upgrade of installed host packages is acceptable here.
extra_packages=()
if ! command -v bc >/dev/null; then
    extra_packages+=(bc)
fi
apt-get --simulate --no-install-recommends install "${qpackages[@]}" "${extra_packages[@]}" > "$aptroot/plan"
cat "$aptroot/plan"
python3 - "$aptroot/plan" "${qpackages[@]}" > "$aptroot/selected" <<'PY'
import re
import sys
selected = dict(x.split("=", 1) for x in sys.argv[2:])
for line in open(sys.argv[1], encoding="utf-8"):
    if line.startswith("Remv "):
        raise SystemExit("HOLD: dependency plan would remove an installed package")
    if line.startswith("Inst "):
        parsed = re.match(r"^Inst (\S+)(?: \[([^]]+)\])? \((\S+)", line)
        if not parsed:
            raise SystemExit("HOLD: unrecognized dependency plan entry")
        name, installed, version = parsed.groups()
        name = name.removesuffix(":amd64")
        if installed:
            raise SystemExit("HOLD: dependency plan requires changing an installed package")
        if name in selected and selected[name] != version:
            raise SystemExit("HOLD: package pin mismatch")
        if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name):
            raise SystemExit("HOLD: unsupported package identity")
        selected[name] = version
for name, version in sorted(selected.items()):
    print(f"{name}={version}")
PY
mapfile -t selected < "$aptroot/selected"
(
    cd "$aptroot/downloads"
    apt-get download "${selected[@]}"
    for deb in ./*.deb; do
        test -f "$deb"
        name=$(dpkg-deb -f "$deb" Package)
        version=$(dpkg-deb -f "$deb" Version)
        architecture=$(dpkg-deb -f "$deb" Architecture)
        test "$architecture" = amd64 || test "$architecture" = all
        grep -Fx "$name=$version" "$aptroot/selected"
        digest=$(apt-cache show "$name=$version" | awk '/^SHA256:/ {print $2}' | sort -u)
        test "${#digest}" -eq 64
        printf '%s  %s\n' "$digest" "$deb" | sha256sum -c
        printf '%s=%s\n' "$name" "$version"
        dpkg-deb -x "$deb" "$qroot"
    done
    # Ensure no selected package was omitted; verify package metadata directly.
    for deb in ./*.deb; do
        printf '%s=%s\n' "$(dpkg-deb -f "$deb" Package)" "$(dpkg-deb -f "$deb" Version)"
    done | sort > "$aptroot/downloaded"
    cmp "$aptroot/selected" "$aptroot/downloaded"
)
unset APT_CONFIG
qlibs="$qroot/usr/lib/x86_64-linux-gnu:$qroot/lib/x86_64-linux-gnu"
qemu="$qroot/usr/bin/qemu-system-aarch64"
test -x "$qemu"
env LD_LIBRARY_PATH="$qlibs" ldd "$qemu" > "$out/qemu-libs"
cat "$out/qemu-libs"
if grep -F 'not found' "$out/qemu-libs"; then
    echo "HOLD: incomplete unprivileged QEMU runtime"
    exit 1
fi
env LD_LIBRARY_PATH="$qlibs" "$qemu" --version | tee "$out/qemu-version"
grep -E '^QEMU emulator version 8\.2\.2([[:space:]]|$)' "$out/qemu-version"
sha256sum "$qemu"
if ! command -v bc >/dev/null; then
    test -x "$qroot/usr/bin/bc"
    mkdir "$out/bin"
    cat > "$out/bin/bc" <<BC
#!/bin/bash
exec env LD_LIBRARY_PATH="$qlibs" "$qroot/usr/bin/bc" "\$@"
BC
    chmod 755 "$out/bin/bc"
    export PATH="$out/bin:$PATH"
fi
for tool in gcc make bc bison flex python3 perl gzip readelf; do
    command -v "$tool"
done
test "$(df -B1 --output=avail "$RUNNER_TEMP" | tail -n 1)" -ge 2147483648

# Start from exact stock generic ARM64 defconfig, not phone mmo_defconfig.
# This diskless TCG guest uses PL011/virtio-mmio only, no nested VMs, NFS,
# ATA/SCSI/USB-storage or 8250 peripherals. Prune these optional guest drivers
# from stock and check their bounded actual config closure. Preserve all core,
# locking, security, local filesystem, network/USB core and console facilities.
build="$out/build"
mkdir "$build"
make -C "$kernel" O="$build" defconfig
required=(ARM64 ARCH_VEXPRESS ARM_GIC ARM_ARCH_TIMER BLK_DEV_INITRD RD_GZIP
          DEVTMPFS VIRTIO VIRTIO_MMIO VIRTIO_BLK SERIAL_AMBA_PL011
          SERIAL_AMBA_PL011_CONSOLE IKCONFIG IKCONFIG_PROC PROC_FS SYSFS
          BINFMT_ELF TTY PRINTK EXT4_FS SECURITY)
for option in "${required[@]}"; do
    grep -Fx "CONFIG_$option=y" "$build/.config"
done
if grep -Eq '^CONFIG_(ARCH_MSM|EROFS_FS|F2FS_FS)=(y|m)$' "$build/.config"; then
    echo "HOLD: generic boot config is not the expected stock non-MSM profile"
    exit 1
fi
cp "$build/.config" "$out/stock.config"
prune=(KVM NFS_FS ATA SCSI SERIAL_8250)
for option in "${prune[@]}"; do
    grep -Fx "CONFIG_$option=y" "$out/stock.config"
    "$kernel/scripts/config" --file "$build/.config" --disable "$option"
done
make -C "$kernel" O="$build" olddefconfig
python3 - "$out/stock.config" "$build/.config" <<'PYCONFIG'
import re
import sys

def config(path):
    result = {}
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        active = re.fullmatch(r"CONFIG_([A-Za-z0-9_]+)=(.*)", line)
        disabled = re.fullmatch(r"# CONFIG_([A-Za-z0-9_]+) is not set", line)
        if active:
            key, value = active.groups()
        elif disabled:
            key, value = disabled[1], "n"
        else:
            if line.startswith(("CONFIG_", "# CONFIG_")):
                raise SystemExit("HOLD: unrecognized generated config line " + line)
            continue
        if key in result:
            raise SystemExit("HOLD: duplicate generated config symbol " + key)
        result[key] = value
    return result

stock, guest = (config(path) for path in sys.argv[1:])
# Current arch/arm64/kvm/Kconfig selects these host-specific helpers;
# KVM_ARM_VGIC selects HAVE_KVM_IRQCHIP. MMU_NOTIFIER and PREEMPT_NOTIFIERS
# are direct selects; ANON_INODES must remain unchanged for ordinary EPOLL.
host_bools = {"KVM", "KVM_ARM_HOST", "KVM_ARM_VGIC", "KVM_ARM_TIMER",
              "HAVE_KVM_IRQCHIP", "HAVE_KVM_CPU_RELAX_INTERCEPT",
              "KVM_MMIO", "MMU_NOTIFIER", "PREEMPT_NOTIFIERS"}
# Exact ordinary dependents in fs/{,nfs/}Kconfig, net/sunrpc/Kconfig,
# drivers/{ata,scsi,usb/storage,tty/serial/8250,tty/serial}/Kconfig.
# No wildcard feature families and no generic security/ACL/crypto changes.
peripheral_bools = {
    "NFS_FS", "NFS_V2", "NFS_V3", "ROOT_NFS", "LOCKD", "LOCKD_V4",
    "NFS_COMMON", "SUNRPC", "NFS_DEBUG", "SUNRPC_DEBUG",
    "ATA", "ATA_VERBOSE_ERROR", "ATA_ACPI", "SATA_PMP", "ATA_SFF",
    "ATA_BMDMA", "PATA_PLATFORM", "PATA_OF_PLATFORM", "SCSI", "SCSI_DMA",
    "BLK_DEV_SD", "USB_STORAGE", "SERIAL_8250", "SERIAL_8250_CONSOLE",
    "SERIAL_8250_DEPRECATED_OPTIONS", "SERIAL_8250_PNP", "SERIAL_8250_DMA",
    "SERIAL_8250_PCI", "SERIAL_OF_PLATFORM",
}
changes = {k: (stock.get(k, "n"), guest.get(k, "n"))
           for k in stock.keys() | guest.keys()
           if stock.get(k, "n") != guest.get(k, "n")}
print("Actual generated generic guest config delta:")
for k in sorted(changes):
    print(f"CONFIG_{k}: {stock.get(k, '<absent>')} -> {guest.get(k, '<absent>')}")
for k in ("KVM", "NFS_FS", "ATA", "SCSI", "SERIAL_8250"):
    if changes.get(k) != ("y", "n"):
        raise SystemExit("HOLD: expected explicit optional guest disable " + k)
for k, delta in changes.items():
    if k in host_bools | peripheral_bools and delta == ("y", "n"):
        continue
    if (k in {"KVM_ARM_MAX_VCPUS", "SERIAL_8250_NR_UARTS",
              "SERIAL_8250_RUNTIME_UARTS"} and stock.get(k) == "4" and
            guest.get(k, "n") == "n"):
        continue
    raise SystemExit("HOLD: unexpected semantic guest config change " + k)
for k in ("VIRTUALIZATION", "ANON_INODES", "EXT4_FS", "SECURITY",
          "FILE_LOCKING", "BLOCK", "NET", "INET", "USB", "PM", "SCSI_MOD",
          "SERIAL_CORE", "SERIAL_CORE_CONSOLE"):
    if stock.get(k) != "y" or guest.get(k) != "y":
        raise SystemExit("HOLD: expected ordinary config symbol unchanged " + k)
for k in ("LOCKD", "SUNRPC", "BLK_DEV_SD", "USB_STORAGE",
          "SERIAL_8250_CONSOLE", "SERIAL_OF_PLATFORM"):
    if guest.get(k, "n") != "n":
        raise SystemExit("HOLD: unused guest dependency remains enabled " + k)
print("Guest config differs only by the explicit optional host/peripheral closure.")
PYCONFIG
for option in "${required[@]}"; do
    grep -Fx "CONFIG_$option=y" "$build/.config"
done
grep -Fx '# CONFIG_KVM is not set' "$build/.config"
if grep -Eq '^CONFIG_(ARCH_MSM|EROFS_FS|F2FS_FS)=(y|m)$' "$build/.config"; then
    echo "HOLD: unexpected generic filesystem/platform profile"
    exit 1
fi
cp "$build/.config" "$out/config"
sha256sum "$out/stock.config" "$out/config"
make -C "$kernel" O="$build" -j4 Image
cmp "$out/config" "$build/.config"
test -z "$(git -C "$kernel" status --porcelain --untracked-files=all)"
image="$build/arch/arm64/boot/Image"
test -s "$image"
test -s "$build/vmlinux"
"${CROSS_COMPILE}readelf" -h "$build/vmlinux" > "$out/kernel-elf"
grep -E 'Machine:.*AArch64' "$out/kernel-elf"
"${CROSS_COMPILE}nm" --defined-only "$build/vmlinux" > "$out/kernel-symbols"
for symbol in init_task psci_init kernel_power_off; do
    grep -E "[[:space:]][a-zA-Z] $symbol$" "$out/kernel-symbols"
done

# Static freestanding Linux AArch64 PID1, using actual current UAPI headers.
# No libc, host root action, production filesystem or external firmware.
config_sha=$(sha256sum "$build/.config" | cut -d' ' -f1)
tree=$(git -C "$kernel" rev-parse HEAD^{tree})
marker="QA_ARM64_GENERIC_PID1_OK:$tree:$config_sha"
"${CROSS_COMPILE}gcc" -Os -Wall -Wextra -Werror -ffreestanding -fno-stack-protector \
    -fno-pic -fno-pie -nostdlib -static -Wl,-e,_start -Wl,--build-id=none -Wl,-z,noexecstack \
    -I"$kernel/arch/arm64/include/uapi" -I"$build/arch/arm64/include/generated/uapi" \
    -I"$kernel/include/uapi" -I"$build/include/generated/uapi" \
    "-DQA_BOOT_MARKER=\"$marker\"" "$kernel/.github/qa/arm64-generic-init.c" -o "$out/init"
"${CROSS_COMPILE}readelf" -h "$out/init" > "$out/init-elf"
grep -E 'Machine:.*AArch64' "$out/init-elf"
grep -E 'Type:.*EXEC' "$out/init-elf"
"${CROSS_COMPILE}readelf" -l "$out/init" > "$out/init-program-headers"
if grep -E 'INTERP|DYNAMIC' "$out/init-program-headers"; then
    echo "HOLD: unexpected dynamic init"
    exit 1
fi
test -z "$("${CROSS_COMPILE}nm" -u "$out/init")"
test -x "$build/usr/gen_init_cpio"
cat > "$out/initramfs.list" <<CPIO
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
file /init $out/init 0755 0 0
CPIO
# Archive metadata only: no host mknod or mount.
"$build/usr/gen_init_cpio" "$out/initramfs.list" | gzip -n > "$out/initramfs.cpio.gz"
sha256sum "$build/.config" "$build/vmlinux" "$image" "$out/init" "$out/initramfs.cpio.gz"

# Software emulation only. QEMU virt v8.2/GICv2/CPU Cortex-A53 match the exact
# kernel's generic DT/PL011/timer/PSCI support. Legacy virtio-mmio transport is
# ordinary version-1 compatibility; no block or network devices are attached.
set +e
timeout --kill-after=10s 240s env LD_LIBRARY_PATH="$qlibs" \
    "$qemu" -L "$qroot/usr/share/qemu" -accel tcg \
    -machine virt-8.2,gic-version=2 -cpu cortex-a53 -smp 1 -m 512M \
    -global virtio-mmio.force-legacy=on -nodefaults -display none \
    -serial stdio -monitor none -nic none -no-reboot \
    -kernel "$image" -initrd "$out/initramfs.cpio.gz" \
    -append "console=ttyAMA0 rdinit=/init" > "$out/serial.log" 2>&1
rc=$?
set -e
tr -d '\r' < "$out/serial.log" > "$out/serial.txt"
cat "$out/serial.txt"
echo "QEMU_EXIT=$rc"
test "$rc" -eq 0
test "$(grep -Fxc "$marker" "$out/serial.txt")" -eq 1
grep -F 'Power down.' "$out/serial.txt"
if grep -E 'Kernel panic|Unable to handle kernel|Oops:|BUG:|WARNING:' "$out/serial.txt"; then
    echo "HOLD: unexpected kernel diagnostics"
    exit 1
fi
test -z "$(git -C "$kernel" status --porcelain --untracked-files=all)"
echo "PASS_GENERIC_ARM64_BOOT_ONLY: minimal generic guest-only host/peripheral profile; ordinary neutral initramfs; no EROFS/F2FS data mounts, ROM, handset, or performance claim."
