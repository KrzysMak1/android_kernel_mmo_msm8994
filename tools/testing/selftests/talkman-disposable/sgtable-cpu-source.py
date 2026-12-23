#!/usr/bin/env python3
"""CPU sg_table iterator source test; synthetic metadata only, no DMA, pages or devices."""
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[4]


def macro(source, name):
    m = re.search(r'^#define[ \t]+' + re.escape(name) + r'\(', source, re.M)
    # Absence on the pre-port baseline deliberately leaves the API undefined
    # so the same test compilation fails on the missing production wrapper.
    if not m:
        return ''
    # Macro bodies may continue across multiple lines. A separate bounded
    # line scan avoids accidentally matching another definition.
    pos = m.start()
    lines = source[pos:].splitlines()
    n = 1
    while lines[n - 1].endswith('\\'):
        n += 1
    return '\n'.join(lines[:n])


def struct(source, name):
    return source[source.index('struct ' + name + ' {'):
                  source.index('\n};', source.index('struct ' + name + ' {')) + 3]


def function(source, signature):
    start = source.index(signature)
    return source[start:source.index('\n}', start) + 2]


def main():
    hdr = (ROOT / 'include/linux/scatterlist.h').read_text()
    scatter = (ROOT / 'lib/scatterlist.c').read_text()
    generic = (ROOT / 'include/asm-generic/scatterlist.h').read_text()
    # Compile the actual header structures and macros, and the unchanged
    # kernel traversal/counting functions. Host PAGE_ALIGN is ordinary
    # scalar rounding; the fixtures contain descriptor indices, not pages.
    source = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define PAGE_SIZE (1UL << PAGE_SHIFT)
#define PAGE_ALIGN(n) (((n) + PAGE_SIZE - 1UL) & ~(PAGE_SIZE - 1UL))
#define unlikely(x) (x)
#define BUG_ON(x) assert(!(x))
#define SG_MAGIC 0x87654321
/* Only a type needed by the actual descriptor declaration. Never used. */
typedef uint64_t dma_addr_t;
'''
    source += '\n'.join([struct(generic, 'scatterlist'), struct(hdr, 'sg_table'),
                        struct(hdr, 'sg_page_iter')])
    source += '\n' + '\n'.join(macro(hdr, name) for name in (
        'sg_is_chain', 'sg_is_last', 'sg_chain_ptr', 'for_each_sg', 'for_each_sg_page',
        'for_each_sgtable_sg', 'for_each_sgtable_page'))
    source += '\n' + '\n'.join(function(scatter, sig) for sig in (
        'struct scatterlist *sg_next(', 'void __sg_page_iter_start(',
        'static int sg_page_count(', 'bool __sg_page_iter_next('))
    source += r'''
/* Descriptor traversal only; no struct page, physical or device address. */
static unsigned entry_index(const struct scatterlist *s,
                            struct scatterlist *const expected[3]) {
    unsigned j;
    for (j = 0; j < 3; j++)
        if (s == expected[j])
            return j;
    assert(!"unexpected descriptor");
    return 3;
}
static void check_entries(struct sg_table *table,
                          struct scatterlist *const expected[3], unsigned count) {
    struct scatterlist *sg;
    unsigned i, seen = 0;
    for_each_sgtable_sg(table, sg, i) {
        assert(i == seen && seen < count);
        assert(entry_index(sg, expected) == i);
        seen++;
    }
    assert(i == count && seen == count);
}
static void check_pages(struct sg_table *table,
                        struct scatterlist *const expected[3], unsigned count,
                        unsigned start) {
    /* Expected scalar indices from lengths/offsets below. */
    static const unsigned index[] = {0, 0, 0, 1, 2, 2};
    static const unsigned offset[] = {0, 1, 2, 0, 0, 1};
    struct sg_page_iter iter;
    unsigned seen = start;
    for_each_sgtable_page(table, &iter, start) {
        assert(seen < count);
        assert(entry_index(iter.sg, expected) == index[seen]);
        assert(iter.sg_pgoffset == offset[seen]);
        seen++;
    }
    assert(seen == (start < count ? count : start));
}
int main(void) {
    /* A chained ordinary host descriptor array, not a mapped SG buffer.
     * page_link is used only for the existing list chain/end tags. */
    struct scatterlist first[2] = {{0}}, next[2] = {{0}};
    struct scatterlist *const expected[3] = { &first[0], &next[0], &next[1] };
    struct sg_table table = { .sgl = first, .orig_nents = 3 };
    const unsigned mapped_counts[] = {0, 1, 2, 3};
    unsigned j, start, cases = 0;
#ifdef CONFIG_DEBUG_SG
    first[0].sg_magic = first[1].sg_magic = SG_MAGIC;
    next[0].sg_magic = next[1].sg_magic = SG_MAGIC;
#endif
    assert(((uintptr_t)next & 3U) == 0);
    first[1].page_link = (unsigned long)(uintptr_t)next | 1UL;
    next[1].page_link = 2UL;
    first[0].offset = PAGE_SIZE / 2;
    first[0].length = 2 * PAGE_SIZE;
    next[0].offset = PAGE_SIZE / 2;
    next[0].length = PAGE_SIZE / 2;
    next[1].length = 2 * PAGE_SIZE;
    for (j = 0; j < sizeof(mapped_counts) / sizeof(mapped_counts[0]); j++) {
        /* Original descriptors still all exist even if fewer mapped
         * entries would have been returned. No mapping is performed. */
        table.nents = mapped_counts[j];
        check_entries(&table, expected, 3); cases++;
        for (start = 0; start <= 7; start++) {
            check_pages(&table, expected, 6, start); cases++;
        }
    }
    /* Original count limits the walk irrespective of a remaining chain. */
    table.nents = table.orig_nents = 1;
    check_entries(&table, expected, 1); cases++;
    for (start = 0; start <= 4; start++) {
        check_pages(&table, expected, 3, start); cases++;
    }
    table.sgl = NULL;
    table.nents = table.orig_nents = 0;
    check_entries(&table, expected, 0); cases++;
    for (start = 0; start <= 1; start++) {
        check_pages(&table, expected, 0, start); cases++;
    }
    printf("%u metadata cases\n", cases);
    return 0;
}
'''
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / 'sgtable.c'
        exe = Path(d) / 'sgtable'
        src.write_text(source)
        for shift in (12, 16):
            for debug in (False, True):
                flags = ['-DCONFIG_DEBUG_SG=1'] if debug else []
                # Legacy sg_page_count returns int; its existing signed
                # vs unsigned comparison is not part of the backport.
                subprocess.run(['cc', '-std=c99', '-Wall', '-Wextra', '-Werror',
                                '-Wno-sign-compare', '-fsanitize=undefined',
                                '-fno-sanitize-recover=all',
                                f'-DPAGE_SHIFT={shift}', *flags, str(src),
                                '-o', str(exe)], check=True)
                result = subprocess.check_output([str(exe)], text=True).strip()
                assert result == '45 metadata cases', result
                print(f'PASS: PAGE_SHIFT={shift} DEBUG_SG={int(debug)}: {result}')
    print('PASS: 180 cases using production CPU sg_table traversal metadata')


if __name__ == '__main__':
    main()
