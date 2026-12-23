#!/usr/bin/env python3
"""Bounded ordinary-text formatting/source test; no actual sysfs or kernel I/O."""
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[4]


def function(source, signature):
    start = source.find(signature)
    if start < 0:
        return ''  # compile fails for the absent API on the old tree
    return source[start:source.index('\n}', start) + 2]


def main():
    hdr = (ROOT / 'include/linux/sysfs.h').read_text()
    fs = (ROOT / 'fs/sysfs/file.c').read_text()
    fmt = (ROOT / 'lib/vsprintf.c').read_text()
    mm = (ROOT / 'include/linux/mm.h').read_text()
    make = (ROOT / 'fs/Makefile').read_text()
    assert re.search(r'^obj-\$\(CONFIG_SYSFS\)\s*\+=\s*sysfs/\s*$', make, re.M)
    enabled, disabled = hdr.split('#else /* CONFIG_SYSFS */', 1)
    disabled = disabled.split('#endif /* CONFIG_SYSFS */', 1)[0]
    # Keep both the production formatting wrapper and the existing actual
    # vscnprintf clamp. Only its lower-level vsnprintf uses the host libc;
    # ordinary C99 formats below avoid kernel-only format extensions.
    offset = re.search(r'^#define offset_in_page\(p\)[^\n]+', mm, re.M)
    assert offset
    active_decl = re.search(r'__printf\(2, 3\)\s*\nint sysfs_emit\(char \*buf, const char \*fmt, \.\.\.\);', enabled)
    active = function(fs, 'int sysfs_emit(')
    stub = function(disabled, 'static inline int sysfs_emit(')
    if active:
        assert active_decl, 'missing active printf-checked declaration'
        assert 'EXPORT_SYMBOL_GPL(sysfs_emit);' in fs
        # Legacy 3.10 plain %p is not hashed. The diagnostic must not
        # include the buffer address (the guard/return remain upstream).
        assert '"invalid sysfs_emit buffer\\n"' in active, 'invalid-buffer warning must not print an address'
        assert '%p' not in active, 'pointer format in invalid-buffer warning'
    clamp = function(fmt, 'int vscnprintf(')
    assert clamp
    source = r'''
#include <assert.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#define PAGE_SIZE (1UL << PAGE_SHIFT)
#define PAGE_MASK (~(PAGE_SIZE - 1UL))
#define likely(x) (x)
static unsigned warning_count;
#define WARN(condition, ...) ((condition) ? (++warning_count, 1) : 0)
'''
    source += offset[0] + '\n#ifdef CONFIG_SYSFS\n' + clamp + '\n' + active
    source += '\n#else\n' + stub + '\n#endif\n'
    source += r'''
/* An ordinary aligned host character array, never a kernel page or sysfs
 * buffer. Guard regions test for writes outside the middle text area. */
static _Alignas(PAGE_SIZE) char area[3 * PAGE_SIZE];
static char text[PAGE_SIZE + 12];
static char *const buf = area + PAGE_SIZE;
static void reset(void) {
    memset(area, 'G', sizeof(area));
    memset(text, 'x', sizeof(text));
    warning_count = 0;
}
static void guard_check(void) {
    size_t i;
    for (i = 0; i < PAGE_SIZE; i++) {
        assert(area[i] == 'G');
        assert(area[2 * PAGE_SIZE + i] == 'G');
    }
}
static void unchanged(void) {
    size_t i;
    for (i = 0; i < sizeof(area); i++) assert(area[i] == 'G');
}
int main(void) {
    unsigned cases = 0;
    assert(offset_in_page(buf) == 0);
#ifdef CONFIG_SYSFS
    reset();
    assert(sysfs_emit(buf, "%llu\n", 18446744073709551615ULL) == 21);
    assert(strcmp(buf, "18446744073709551615\n") == 0);
    assert(buf[22] == 'G'); guard_check(); cases++;
    reset();
    assert(sysfs_emit(buf, "%d:%s", -7, "label") == 8);
    assert(strcmp(buf, "-7:label") == 0);
    assert(buf[9] == 'G'); guard_check(); cases++;
    reset();
    assert(sysfs_emit(buf, "%s", "") == 0);
    assert(buf[0] == '\0' && buf[1] == 'G'); guard_check(); cases++;
    reset(); text[PAGE_SIZE - 2] = '\0';
    assert(sysfs_emit(buf, "%s", text) == (int)PAGE_SIZE - 2);
    assert(memcmp(buf, text, PAGE_SIZE - 2) == 0);
    assert(buf[PAGE_SIZE - 2] == '\0' && buf[PAGE_SIZE - 1] == 'G'); guard_check(); cases++;
    reset(); text[PAGE_SIZE - 1] = '\0';
    assert(sysfs_emit(buf, "%s", text) == (int)PAGE_SIZE - 1);
    assert(memcmp(buf, text, PAGE_SIZE - 1) == 0);
    assert(buf[PAGE_SIZE - 1] == '\0'); guard_check(); cases++;
    reset(); text[PAGE_SIZE] = '\0';
    assert(sysfs_emit(buf, "%s", text) == (int)PAGE_SIZE - 1);
    assert(memcmp(buf, text, PAGE_SIZE - 1) == 0);
    assert(buf[PAGE_SIZE - 1] == '\0'); guard_check(); cases++;
    reset(); text[sizeof(text) - 1] = '\0';
    assert(sysfs_emit(buf, "%s", text) == (int)PAGE_SIZE - 1);
    assert(memcmp(buf, text, PAGE_SIZE - 1) == 0);
    assert(buf[PAGE_SIZE - 1] == '\0'); guard_check(); cases++;
    reset();
    assert(sysfs_emit(NULL, "%s", "unused") == 0);
    assert(warning_count == 1); unchanged(); cases++;
    reset();
    assert(sysfs_emit(buf + 1, "%s", "unused") == 0);
    assert(warning_count == 1); unchanged(); cases++;
    reset();
    assert(sysfs_emit(buf - 1, "%s", "unused") == 0);
    assert(warning_count == 1); unchanged(); cases++;
#else
    reset();
    assert(sysfs_emit(buf, "%d", 12) == 0);
    assert(warning_count == 0); unchanged(); guard_check(); cases++;
    reset();
    assert(sysfs_emit(NULL, "%s", "unused") == 0);
    assert(warning_count == 0); unchanged(); guard_check(); cases++;
#endif
    printf("%u cases\n", cases);
    return 0;
}
'''
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / 'emit.c'; exe = Path(d) / 'emit'
        src.write_text(source)
        for shift in (12, 16):
            for on in (True, False):
                flags = ['-DCONFIG_SYSFS=1'] if on else []
                # Existing vscnprintf compares signed int with size_t;
                # disabled upstream inline stub intentionally ignores args.
                subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                                '-Wno-sign-compare', '-Wno-unused-parameter',
                                '-fsanitize=undefined', '-fno-sanitize-recover=all',
                                f'-DPAGE_SHIFT={shift}', *flags, str(src), '-o',
                                str(exe)], check=True)
                result = subprocess.check_output([str(exe)], text=True).strip()
                assert result == ('10 cases' if on else '2 cases'), result
                print(f'PASS: PAGE_SHIFT={shift} CONFIG_SYSFS={int(on)}: {result}')
    print('PASS: 24 bounded text/guard/disabled-output cases (ordinary host buffers)')


if __name__ == '__main__':
    main()
