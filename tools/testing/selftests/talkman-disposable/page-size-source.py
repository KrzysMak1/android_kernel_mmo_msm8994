#!/usr/bin/env python3
"""Read-only arithmetic regression using synthetic order metadata, never actual pages."""
from pathlib import Path
import argparse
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cross-cc', help='optional genuine target GCC path (compile only)')
    parser.add_argument('--cross-output', type=Path, help='optional directory for cross objects')
    args = parser.parse_args()
    if bool(args.cross_cc) != bool(args.cross_output):
        parser.error('specify --cross-cc and --cross-output together')
    hdr = (ROOT / 'include/linux/mm.h').read_text()
    arch = (ROOT / 'arch/arm64/include/asm/page.h').read_text()
    config = (ROOT / 'arch/arm64/configs/mmo_defconfig').read_text()
    mmzone = (ROOT / 'include/linux/mmzone.h').read_text()
    max_order = re.search(r'^CONFIG_FORCE_MAX_ZONEORDER=(\d+)$', config, re.M)
    assert max_order and '#define MAX_ORDER CONFIG_FORCE_MAX_ZONEORDER' in mmzone
    max_order = int(max_order[1])
    page_size_macro = re.search(r'^#define PAGE_SIZE\s+[^\n]+', arch, re.M)
    shifts = sorted(map(int, re.findall(r'^#define PAGE_SHIFT\s+(\d+)$', arch, re.M)))
    assert page_size_macro and shifts == [12, 16] and max_order == 11
    order = function(hdr, 'static inline int compound_order(')
    helper = function(hdr, 'static inline unsigned long page_size(')
    assert order
    # The *actual* target compound_order and page_size source bodies run only
    # against this tiny ordinary synthetic record. `prev` is a scalar order,
    # not a pointer or a page; the predicate is a synthetic metadata bit.
    source = r'''
#define _AC(x, y) x##y
struct page {
    unsigned int head;
    struct { unsigned long prev; } lru;
};
#define PageHead(p) ((p)->head)
'''
    source += page_size_macro[0] + '\n' + order + '\n' + helper + '\n'
    host = source + r'''
#include <assert.h>
#include <stdio.h>
int main(void) {
    unsigned int i, cases = 0;
    struct page synthetic[2] = {{0}};
    struct page single = {0};
    /* A nonhead has only the base-page-size result, even if a second
     * synthetic record would contain an arbitrary nonzero order. */
    assert(page_size(&single) == PAGE_SIZE); cases++;
    for (i = 0; i < MAX_ORDER; ++i) {
        synthetic[1].lru.prev = i;
        synthetic[0].head = 0;
        assert(page_size(synthetic) == PAGE_SIZE); cases++;
        synthetic[0].head = 1;
        assert(page_size(synthetic) == PAGE_SIZE * (1UL << i)); cases++;
    }
    printf("%u metadata cases\n", cases);
    return 0;
}
'''
    # This additional translation unit is *compiled*, never executed, with
    # exactly the same synthetic record and production wrapper. It verifies
    # that the selected target compiler accepts the API and scalar widths.
    cross = source + r'''
unsigned long page_size_fixture(unsigned int order, int head)
{
    struct page synthetic[2] = {{0}};
    synthetic[0].head = !!head;
    synthetic[1].lru.prev = order;
    return page_size(synthetic);
}
'''
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / 'page-size.c'; objsrc = Path(d) / 'cross-page-size.c'
        exe = Path(d) / 'page-size'
        src.write_text(host); objsrc.write_text(cross)
        for shift in shifts:
            flags = [f'-DPAGE_SHIFT={shift}', f'-DMAX_ORDER={max_order}']
            subprocess.run(['cc', '-std=c99', '-Wall', '-Wextra', '-Werror',
                            '-fsanitize=undefined', '-fno-sanitize-recover=all',
                            *flags, str(src), '-o', str(exe)], check=True)
            result = subprocess.check_output([exe], text=True).strip()
            assert result == f'{1 + 2*max_order} metadata cases', result
            print(f'PASS: PAGE_SHIFT={shift}: {result}')
            if args.cross_cc:
                args.cross_output.mkdir(parents=True, exist_ok=True)
                obj = args.cross_output / f'page-size-{shift}.o'
                subprocess.run([args.cross_cc, '-std=c99', '-ffreestanding', '-O2',
                                '-Wall', '-Wextra', '-Werror', *flags, '-c',
                                str(objsrc), '-o', str(obj)], check=True)
                elf = subprocess.check_output(['readelf', '-h', str(obj)], text=True)
                assert re.search(r'Class:\s+ELF64', elf) and re.search(r'Machine:\s+AArch64', elf)
                symbols = subprocess.check_output(['readelf','-Ws',str(obj)],text=True)
                assert re.search(r'FUNC\s+GLOBAL.*\bpage_size_fixture$', symbols, re.M)
                print(f'PASS: compiled AArch64 synthetic header fixture PAGE_SHIFT={shift}')
    print(f'PASS: {len(shifts)*(1 + 2*max_order)} synthetic scalar/metadata cases; no real page operations')


if __name__ == '__main__':
    main()
