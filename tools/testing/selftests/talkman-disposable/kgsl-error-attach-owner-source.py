#!/usr/bin/env python3
"""Read-only actual source contract: no kernel, allocation, or device operation."""
from pathlib import Path
import sys
r=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
s=(r/'drivers/gpu/msm/kgsl.c').read_text(); h=(r/'drivers/gpu/msm/kgsl_sharedmem.h').read_text(); u=(r/'include/uapi/linux/msm_kgsl.h').read_text()
def part(a,b):return s.split(a,1)[1].split(b,1)[0]
setup=part('static int kgsl_setup_useraddr(', '#ifdef CONFIG_ASHMEM')
importer=part('#ifdef CONFIG_DMA_SHARED_BUFFER\nstatic int kgsl_setup_dma_buf(', 'static int kgsl_setup_ion(')
caller=part('long kgsl_ioctl_map_user_mem(', 'static int _kgsl_gpumem_sync_cache(')
cleanup=caller.split('error_attach:\n',1)[1].split('\nerror:\n',1)[0]
checks={
 'useraddr-can-own-imported-buffer': 'kgsl_setup_dma_buf(entry, pagetable, device, dmabuf)' in setup and 'entry->memdesc.flags |= KGSL_MEMFLAGS_USERMEM_ION;' in importer,
 'user-supplied-usermem-bits-not-retained': 'KGSL_MEMFLAGS_USERMEM_MASK' not in caller.split('param->flags &=',1)[1].split(';',1)[0],
 'actual-helper-reads-committed-type': 'memdesc->flags & KGSL_MEMFLAGS_USERMEM_MASK' in h and 'KGSL_MEMFLAGS_USERMEM_SHIFT' in h and 'KGSL_MEMFLAGS_USERMEM_MASK 0x000000e0' in u,
 'cleanup-selects-actual-type': 'switch (kgsl_memdesc_usermem_type(&entry->memdesc))' in cleanup,
 'existing-import-cleanup-order': cleanup.index('kgsl_destroy_ion(entry->priv_data)') < cleanup.index('entry->memdesc.sg = NULL') < cleanup.index('kgsl_sharedmem_free(&entry->memdesc)') and 'case KGSL_MEM_ENTRY_ION:' in cleanup,
}
for k,v in checks.items():print('PASS' if v else 'FAIL',k)
assert all(checks.values()), f'{sum(checks.values())}/{len(checks)} source contracts'
print('PASS: actual recorded ownership cleanup; no runtime operations')
