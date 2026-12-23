#!/usr/bin/env python3
"""Read-only source/emission regression, no proc, kernel page allocation or device I/O."""
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[4]


def main():
    alloc = (ROOT / 'mm/page_alloc.c').read_text()
    cma = (ROOT / 'drivers/base/dma-contiguous.c').read_text()
    info = (ROOT / 'fs/proc/meminfo.c').read_text()
    hdr = (ROOT / 'include/linux/mm.h').read_text()
    # The only additional counter update must be in the actual __init
    # conversion alongside the existing addition to system-managed RAM.
    assert 'extern unsigned long totalcma_pages;' in hdr
    assert alloc.count('totalcma_pages += pageblock_nr_pages;') == 1
    start = alloc.index('void __init init_cma_reserved_pageblock(')
    code = alloc[start:alloc.index('\n}\n', start)]
    assert code.index('set_pageblock_migratetype(page, MIGRATE_CMA);') < code.index('totalcma_pages += pageblock_nr_pages;')
    assert 'totalram_pages += pageblock_nr_pages;\n\ttotalcma_pages += pageblock_nr_pages;' in code
    assert cma.count('init_cma_reserved_pageblock(') == 1
    assert 'if (cma->in_system) {\n\t\tret = cma_activate_area(base_pfn, count);' in cma
    assert cma.count('core_initcall(cma_init_reserved_areas);') == 1
    assert cma.count('cma_activate_area(base_pfn, count)') == 1
    # Compile the exact production format and argument block with only
    # predetermined scalar inputs; do not invoke page routines or procfs.
    pattern = r'#ifdef CONFIG_CMA\n\s*seq_printf\(m,\s*"CmaTotal:.*?global_page_state\(NR_FREE_CMA_PAGES\)\)\);\n#endif'
    matched = re.search(pattern, info, re.DOTALL)
    assert matched, 'missing CMA meminfo emission'
    snippet = matched[0]
    template = '''#include <stdio.h>
#include <stdlib.h>
#define K(x) ((x) << (PAGE_SHIFT - 10))
#define seq_printf fprintf
#define NR_FREE_CMA_PAGES 23
#ifdef CONFIG_CMA
static unsigned long totalcma_pages, free_cma;
static unsigned long global_page_state(int i) {
    if (i != NR_FREE_CMA_PAGES) abort();
    return free_cma;
}
#endif
static void emit(FILE *m) {
    (void)m;
''' + snippet + '''
}
int main(int argc, char **argv) {
    if (argc != 3) return 1;
#ifdef CONFIG_CMA
    totalcma_pages = strtoul(argv[1], NULL, 10);
    free_cma = strtoul(argv[2], NULL, 10);
#else
    (void)argv;
#endif
    emit(stdout); return 0;
}
'''
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / 'emit.c'; exe = Path(d) / 'emit'
        src.write_text(template)
        for shift in (12, 14, 16):
            for enabled in (False, True):
                flags = ['-DCONFIG_CMA=1'] if enabled else []
                subprocess.run(['cc', '-std=c99', '-Wall', '-Wextra', '-Werror',
                                f'-DPAGE_SHIFT={shift}', *flags, src, '-o', exe], check=True)
                for total, free in ((0,0), (1,0), (4096,0), (4096,1024), (4096,4096)):
                    result = subprocess.check_output([exe, str(total), str(free)], text=True)
                    parsed = dict((line.split(':',1)[0], int(line.split(':',1)[1].split()[0]))
                                  for line in result.splitlines())
                    expected = {'CmaTotal':total << (shift - 10), 'CmaFree':free << (shift - 10)} if enabled else {}
                    assert parsed == expected, (shift, enabled, parsed, expected)
    print('PASS: 30 CMA emission cases, conditional field absence, exact kB conversion, source lifetime contract')


if __name__ == '__main__':
    main()
