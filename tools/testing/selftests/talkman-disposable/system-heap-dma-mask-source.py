#!/usr/bin/env python3
"""Neutral source/scalar check, not an actual attachment or DMA operation."""
from pathlib import Path
import subprocess
import sys

ROOT=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
BASE='832b08f5aaf00ae1c7fa01d724a65746abd8dd64'
SRC='drivers/base/system-heap.c'
def prior(path):return subprocess.check_output(['git','-C',str(ROOT),'show',BASE+':'+path],text=True)
def load(path):return (ROOT/path).read_text()
def region(source,begin,end):return source.split(begin,1)[-1].split(end,1)[0] if begin in source else ''
def ordered(s,*tokens):
    p=0
    for t in tokens:
        p=s.find(t,p)
        if p<0:return False
        p+=len(t)
    return True


def main():
    c=load(SRC);before=prior(SRC)
    attach=region(c,'static int system_heap_attach(','/* The DMA API takes original entries')
    oldattach=region(before,'static int system_heap_attach(','/* The DMA API takes original entries')
    generic=region(load('drivers/base/dma-buf.c'),'struct dma_buf_attachment *dma_buf_attach(','EXPORT_SYMBOL_GPL(dma_buf_attach)')
    dm=load('include/linux/dma-mapping.h');arch=prior('arch/arm64/include/asm/dma-mapping.h')
    kgsl=prior('drivers/gpu/msm/kgsl.c');core=prior('drivers/base/core.c')
    create=region(core,'device_create_groups_vargs(struct class *class,','/**\n * device_create_vargs')
    guard='if (!dev || !is_device_dma_capable(dev))\n\t\treturn -ENODEV;'
    expected_suffix=oldattach[oldattach.index('a = kzalloc'):]
    checks={
      'real-old-capability-predicate':ordered(dm,'#define DMA_MASK_NONE\t0x0ULL','static inline int is_device_dma_capable(struct device *dev)','return dev->dma_mask != NULL && *dev->dma_mask != DMA_MASK_NONE;') and ordered(arch,'static inline bool dma_capable(','if (!dev->dma_mask)','return 0;','return addr + size - 1 <= *dev->dma_mask;'),
      'maskless-class-is-concrete-old-importer':ordered(kgsl,'attach = dma_buf_attach(dmabuf, device->dev);','device->dev = device_create(kgsl_driver.class,','&device->pdev->dev,') and 'dma_mask' not in kgsl and ordered(create,'dev = kzalloc(sizeof(*dev), GFP_KERNEL);','dev->class = class;','dev->parent = parent;','device_register(dev);') and 'dma_mask' not in create,
      'exporter-rejects-before-own-resources':ordered(attach,guard,'a = kzalloc','get_device(dev)','sg_alloc_table','list_add_tail','attachment->priv = a;'),
      'generic-attach-error-frees-only-unpublished-wrapper':load('drivers/base/dma-buf.c')==prior('drivers/base/dma-buf.c') and ordered(generic,'WARN_ON(!dmabuf || !dev)','return ERR_PTR(-EINVAL);','attach = kzalloc','mutex_lock(&dmabuf->lock);','ret = dmabuf->ops->attach(dmabuf, dev, attach);','if (ret)','goto err_attach;','list_add(&attach->node, &dmabuf->attachments);','mutex_unlock(&dmabuf->lock);','return attach;','err_attach:','kfree(attach);','mutex_unlock(&dmabuf->lock);','return ERR_PTR(ret);'),
      'old-valid-device-attach-flow-byte-identical':attach[attach.index('a = kzalloc'):]==expected_suffix and attach.split('/*',1)[0].strip()==oldattach.split('a = kzalloc',1)[0].strip(),
      'only-new-exporter-attach-function-changes':c.split('static int system_heap_attach(',1)[0]==before.split('static int system_heap_attach(',1)[0] and c.split('/* The DMA API takes original entries',1)[1]==before.split('/* The DMA API takes original entries',1)[1],
      'no-mask-write-or-fake-dma-promise':guard in attach and all(x not in attach for x in ('->dma_mask =','*dev->dma_mask =','dma_set_mask','set_dma_ops','DMA_ATTR_SKIP_CPU_SYNC','dma_map_sg','sg_dma_address')),
    }
    for key,passed in checks.items():print('PASS' if passed else 'FAIL',key)
    assert all(checks.values()), f'{sum(checks.values())}/{len(checks)} source contracts'

    # Pure records: a capability mask value is only an integer, no actual
    # device or mapping. Nonzero is a minimum condition, not proof of reach.
    def generic_model(dmabuf=True,dev=True,mask=None,fail=None):
        if not dmabuf or not dev:return 'EINVAL',[]
        if fail=='wrapper':return 'ENOMEM',[]
        ev=['wrapper','core_lock','call_exporter']
        if mask is None or mask==0:return 'ENODEV',ev+['free_wrapper','core_unlock']
        if fail=='metadata':return 'ENOMEM',ev+['free_wrapper','core_unlock']
        ev.append('metadata')
        if fail=='device':return 'ENODEV',ev+['free_metadata','free_wrapper','core_unlock']
        ev.append('device_ref')
        if fail=='sg':return 'sg_errno',ev+['put_device','free_metadata','free_wrapper','core_unlock']
        return 0,ev+['sg','publish_exporter','publish_core','core_unlock']
    ncases=0
    for kw,want in [({'dmabuf':False},('EINVAL',[])),({'dev':False},('EINVAL',[])),({'mask':1,'fail':'wrapper'},('ENOMEM',[]))]:
        assert generic_model(**kw)==want;ncases+=1
    for mask in (None,0):
        assert generic_model(mask=mask)==('ENODEV',['wrapper','core_lock','call_exporter','free_wrapper','core_unlock']);ncases+=1
    for mask in (1,0xffffffff,0xffffffffffffffff):
        for fail,want in [('metadata','ENOMEM'),('device','ENODEV'),('sg','sg_errno'),(None,0)]:
            result,events=generic_model(mask=mask,fail=fail)
            assert result==want and ('publish_core' in events)==(fail is None)
            assert ('device_ref' in events)==(fail not in ('metadata','device'))
            if fail is not None:
                assert events[-2:]==['free_wrapper','core_unlock'] and 'publish_exporter' not in events
                assert ('metadata' in events)==('free_metadata' in events)
                assert ('device_ref' in events)==('put_device' in events)
            ncases+=1
    print(f'PASS: {len(checks)} source contracts, {ncases} scalar masked/maskless/error lifetime cases; no real operation')

if __name__=='__main__':main()
