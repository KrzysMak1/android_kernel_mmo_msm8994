#!/usr/bin/env python3
"""Read-only source/ordinary scalar range contracts; no kernel or device calls."""
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[4]
path = 'drivers/gpu/msm/kgsl.c'
src = (root / path).read_text()
# The public #74 parent and normal aggregate share this exact source blob.
prior = subprocess.check_output(
    ['git', '-C', str(root), 'cat-file', 'blob', '132be901d2b3eaa5f03f3d7b31a7dd7375bd05d4'],
    text=True)
def segment(text, start, end):
    return text.split(start, 1)[1].split(end, 1)[0]
caller = segment(src, 'long kgsl_ioctl_map_user_mem(', 'static int _kgsl_gpumem_sync_cache(')
oldcaller = segment(prior, 'long kgsl_ioctl_map_user_mem(', 'static int _kgsl_gpumem_sync_cache(')
guard = (
    '\t/* A DMA-BUF maps the whole backing; the returned offset must fit. */\n'
    '\tif (kgsl_memdesc_usermem_type(&entry->memdesc) == KGSL_MEM_ENTRY_ION &&\n'
    '\t\tparam->offset &&\n'
    '\t\t(param->offset & PAGE_MASK) >= entry->memdesc.size) {\n'
    '\t\tresult = -ERANGE;\n'
    '\t\tgoto error_attach;\n'
    '\t}\n\n')
cleanup = segment(caller, 'error_attach:\n', '\nerror:\n')
oldcleanup = segment(oldcaller, 'error_attach:\n', '\nerror:\n')
setup = segment(src, '#ifdef CONFIG_DMA_SHARED_BUFFER\nstatic int kgsl_setup_dma_buf(', 'static int kgsl_setup_ion(')
setupold = segment(prior, '#ifdef CONFIG_DMA_SHARED_BUFFER\nstatic int kgsl_setup_dma_buf(', 'static int kgsl_setup_ion(')
user = segment(src, 'static int kgsl_setup_useraddr(', '#ifdef CONFIG_ASHMEM')
compat = (root/'drivers/gpu/msm/kgsl_compat.c').read_text()
mmu = (root/'drivers/gpu/msm/kgsl_mmu.c').read_text()
guard_at = caller.find(guard)
checks = {
    'new-exact-recorded-type-offset-range-guard': guard_at >= 0,
    'new-guard-after-success-and-secure-validation-before-attach':
        guard_at >= 0 and caller.index('if (result)\n\t\tgoto error;') <
        caller.index('Secure buffer size %zx must be 1MB aligned') < guard_at <
        caller.index('result = kgsl_mem_entry_attach_process(entry, dev_priv);'),
    'unchanged-all-existing-offset-caller-source':
        guard_at >= 0 and caller.replace(guard, '', 1) == oldcaller,
    'actual-size-from-whole-original-dmabuf-sg':
        setup == setupold and 'entry->memdesc.size += s->length;' in setup and
        'entry->memdesc.size = PAGE_ALIGN(entry->memdesc.size);' in setup and
        'entry->memdesc.flags |= KGSL_MEMFLAGS_USERMEM_ION;' in setup,
    'actual-allocated-range-uses-backing-size':
        'size = memdesc->size;' in mmu and
        'size += kgsl_memdesc_guard_page_size(memdesc);' in mmu,
    'unchanged-success-address-accounting-and-publish':
        'param->gpuaddr = entry->memdesc.gpuaddr + (param->offset & PAGE_MASK);' in caller and
        'KGSL_STATS_ADD(param->len, kgsl_driver.stats.mapped,' in caller and
        'kgsl_mem_entry_commit_process(private, entry);' in caller,
    'unchanged-actual-dmabuf-cleanup':
        cleanup == oldcleanup and 'switch (kgsl_memdesc_usermem_type(&entry->memdesc))' in cleanup and
        cleanup.index('kgsl_destroy_ion(entry->priv_data)') < cleanup.index('entry->memdesc.sg = NULL') <
        cleanup.index('kgsl_sharedmem_free(&entry->memdesc)'),
    'unchanged-useraddr-zero-offset-and-compat-width':
        'param->len == 0 || param->offset != 0' in user and
        'param.offset = (size_t)param32->offset;' in compat and
        'result = kgsl_ioctl_map_user_mem(dev_priv, cmd, &param);' in compat,
}
for name, ok in checks.items():
    print('PASS' if ok else 'FAIL', name)
assert all(checks.values()), f'{sum(checks.values())}/{len(checks)} source contracts'

# Only mathematical range/offset values, no addresses or operations.
# Source proof above binds the scalar predicate to exact production logic.
cases = 0
for width in (32, 64):
    mask = ((1 << width) - 1) & ~4095
    for actual_type in ('dmabuf', 'pmem', 'user', 'ashmem'):
        for size in (0, 4096, 8192, 16384, 1048576):
            for offset in (0, 1, 4095, 4096, 4097, 8191, 8192, 12288, 16383, 16384, 16400, 1048575, 1048576):
                rounded = offset & mask
                reject = actual_type == 'dmabuf' and offset != 0 and rounded >= size
                # Independent page-index formulation: the offset's containing
                # page is part of the complete allocation iff page index is
                # strictly below the count of backing pages.
                expected = (actual_type == 'dmabuf' and offset != 0 and
                            offset // 4096 >= size // 4096)
                assert reject == expected, (width, actual_type, size, offset)
                cases += 1
print(f'PASS: {cases} ordinary scalar range cases, source-only; no kernel/device operation')
