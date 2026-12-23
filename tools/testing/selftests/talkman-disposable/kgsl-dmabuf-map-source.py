#!/usr/bin/env python3
"""Read-only source contracts, not actual buffer/driver operations."""
from pathlib import Path
import re,sys,subprocess
root=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
p='drivers/gpu/msm/kgsl.c'
s=(root/p).read_text()
# Compare protected validation to the shared actual parent tree, not a local SHA.
old=subprocess.check_output(['git','-C',str(root),'show','be11f529c0104b977b223a127667b8e2cc43196f:'+p],text=True)
def section(src,a,b):return src.split(a,1)[1].split(b,1)[0]
a='#ifdef CONFIG_DMA_SHARED_BUFFER\nstatic int kgsl_setup_dma_buf('
b='static int kgsl_setup_ion('
setup=section(s,a,b); prior=section(old,a,b)
release=section(s,'static void kgsl_destroy_ion(struct kgsl_dma_buf_meta *meta)','\n#else')
prior_release=section(old,'static void kgsl_destroy_ion(struct kgsl_dma_buf_meta *meta)','\n#else')
cleanup=setup.split('out:\n',1)[1]
checks={
 'matching-bidirectional-map-unmap': 'dma_buf_map_attachment(attach, DMA_BIDIRECTIONAL)' in setup and re.search(r'dma_buf_unmap_attachment\(meta->attach, meta->table,\s*DMA_BIDIRECTIONAL\)',release)!=None,
 'explicit-null-map-error': 'ret = sg_table ? PTR_ERR(sg_table) : -EINVAL;' in setup,
 'only-valid-mapping-unwinds': 'struct sg_table *sg_table = NULL;' in setup and re.search(r'if \(!IS_ERR_OR_NULL\(sg_table\)\)\s*dma_buf_unmap_attachment\(attach, sg_table,\s*DMA_BIDIRECTIONAL\);',cleanup)!=None,
 'unmap-before-detach-before-metadata-free': all(x in cleanup for x in ('dma_buf_unmap_attachment','dma_buf_detach','kfree(meta)')) and cleanup.index('dma_buf_unmap_attachment') < cleanup.index('dma_buf_detach') < cleanup.index('kfree(meta)'),
 'original-validation-identical': section(setup,'/* Calculate the size of the memdesc from the sglist */','out:\n')==section(prior,'/* Calculate the size of the memdesc from the sglist */','out:\n'),
 'release-otherwise-identical': release.replace('DMA_BIDIRECTIONAL','DMA_FROM_DEVICE')==prior_release,
 'direct-import-and-disabled-stub-unchanged': s.split(a,1)[1].split(b,1)[1].split('long kgsl_ioctl_map_user_mem(',1)[0]==old.split(a,1)[1].split(b,1)[1].split('long kgsl_ioctl_map_user_mem(',1)[0],
}
for k,v in checks.items():print('PASS' if v else 'FAIL',k)
assert all(checks.values()), f'{sum(checks.values())}/{len(checks)} source contracts'
print('PASS: source-only ownership/direction contracts; no mapping, device, memory or kernel operations')
# The exact source checks above bind scalar ownership order to the real code.
# These are event labels only; no mappings, references or driver calls occur.
cases=0
for event,want in {
    'metadata-error': [],
    'attach-error': ['meta','free'],
    'attach-null': ['meta','free'],
    'map-error': ['meta','attach','detach','free'],
    'map-null': ['meta','attach','detach','free'],
    'validation-error': ['meta','attach','map','unmap','detach','free'],
    'success': ['meta','attach','map','publish','unmap','detach','drop-held-ref','free'],
}.items():
    events=[]
    if event!='metadata-error':
        events.append('meta')
        if event not in ('attach-error','attach-null'):
            events.append('attach')
            if event not in ('map-error','map-null'):
                events.append('map')
                if event=='success': events.append('publish')
                events.append('unmap')
            events.append('detach')
        if event=='success': events.append('drop-held-ref')
        events.append('free')
    assert events==want,(event,events)
    cases+=1
print(f'PASS: {cases} scalar error/final-release sequences; no actual operations')
