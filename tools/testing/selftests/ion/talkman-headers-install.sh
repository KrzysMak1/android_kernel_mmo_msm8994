#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Offline host-only header export test. No kernel boot, ION ioctls or devices.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source_tree=${1:-$(cd "$here/../../../.." && pwd)}
: "${CC_A64:?set a real AArch64 GCC-compatible compiler}" "${CC_A32:?set a real ARM GCC-compatible compiler}"
work=$(mktemp -d)
cleanup(){ rm -rf -- "$work"; }
trap cleanup EXIT
for arch in arm64 arm; do
  if [[ $arch == arm64 ]];then cc=$CC_A64;read -r -a flags <<< "${CFLAGS_A64:-}";else cc=$CC_A32;read -r -a flags <<< "${CFLAGS_A32:-}";fi
  for style in default custom;do
    out="$work/$arch-$style";mkdir -p "$out"
    if [[ $style == default ]];then path="$out/usr";make -C "$source_tree" O="$out" ARCH="$arch" headers_install;else path="$out/custom";make -C "$source_tree" O="$out" ARCH="$arch" INSTALL_HDR_PATH="$path" headers_install;fi
    test -f "$path/include/linux/ion.h" && test -f "$path/include/linux/msm_ion.h"
    test -f "$path/include/linux/staging/android/uapi/ion.h" && test -f "$path/include/linux/staging/android/uapi/msm_ion.h"
    if [[ $style == custom ]];then test ! -f "$out/usr/include/linux/staging/android/uapi/ion.h";test ! -f "$out/usr/include/linux/staging/android/uapi/msm_ion.h";fi
    "$cc" "${flags[@]}" -std=gnu11 -nostdinc -I"$path/include" -isystem "$($cc -print-file-name=include)" -c "$here/talkman-ion-export.c" -o "$work/$arch-$style.o"
    printf 'PASS %s %s ION single-root compile\n' "$arch" "$style"
  done
  python3 - "$work/$arch-default/usr/include" "$work/$arch-custom/custom/include" <<'PY'
import hashlib,pathlib,sys
base,custom=map(pathlib.Path,sys.argv[1:]); sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def manifest(root):return {str(p.relative_to(root)):sha(p) for p in root.rglob('*.h') if p.is_file()}
a,b=manifest(base),manifest(custom)
assert a==b, (set(a)^set(b),[k for k in a.keys()&b.keys() if a[k]!=b[k]])
print('PASS all installed header file paths and hashes match:',len(a))
PY
done
