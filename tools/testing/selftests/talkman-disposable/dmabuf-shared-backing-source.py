#!/usr/bin/env python3
"""Source contracts plus scalar ownership model; never call kernel/driver operations."""
from pathlib import Path
import itertools
import re
import subprocess
import sys

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
# Parent content identity, independent of public versus local commit metadata.
BASE = '8ee7d0e9f11a294a168e4d4a734b7432418e1af6'
ION = 'drivers/staging/android/ion/ion.c'
IONH = 'drivers/staging/android/ion/ion_priv.h'
HEAP = 'drivers/staging/android/ion/ion_heap.c'
VB = 'drivers/media/v4l2-core/videobuf2-dma-contig.c'
VBC = 'drivers/media/v4l2-core/videobuf2-core.c'

def source(p):
    return (ROOT/p).read_text()

def old(p):
    return subprocess.check_output(['git','-C',str(ROOT),'show',BASE+':'+p],text=True)

def body(s,start,end):
    return s.split(start,1)[-1].split(end,1)[0] if start in s else ''

def ordered(s,*tokens):
    pos=0
    for token in tokens:
        pos=s.find(token,pos)
        if pos<0:return False
        pos+=len(token)
    return True

def main():
    ion=source(ION); ionh=source(IONH); vb=source(VB); heap=source(HEAP); core=source(VBC)
    create=body(ion,'static struct ion_buffer *ion_buffer_create(','void ion_buffer_destroy(')
    destroy=body(ion,'void ion_buffer_destroy(','static void _ion_buffer_destroy(')
    defer=body(ion,'static void _ion_buffer_destroy(','static void ion_buffer_get(')
    share=body(ion,'struct dma_buf *ion_share_dma_buf(','EXPORT_SYMBOL(ion_share_dma_buf)')
    irel=body(ion,'static void ion_dma_buf_release(','static void *ion_dma_buf_kmap(')
    alloc=body(vb,'static void *vb2_dc_alloc(','static int vb2_dc_mmap(')
    put=body(vb,'static void vb2_dc_put(','static void *vb2_dc_alloc(')
    vshare=body(vb,'static struct dma_buf *vb2_dc_get_dmabuf(','/*       callbacks for USERPTR buffers')
    vrel=body(vb,'static void vb2_dc_dmabuf_ops_release(','static void *vb2_dc_dmabuf_ops_kmap(')
    expbuf=body(core,'int vb2_expbuf(','EXPORT_SYMBOL_GPL(vb2_expbuf)')
    checks={
        'ion-real-backing-member': 'struct reservation_object resv;' in body(ionh,'struct ion_buffer {','void ion_buffer_destroy('),
        'ion-init-after-fallible-work-before-tree-publish':ordered(create,'heap->ops->allocate','heap->ops->map_dma','goto err1;','reservation_object_init(&buffer->resv);','mutex_lock(&dev->buffer_lock);','ion_buffer_add(dev, buffer);','return buffer;','err:'),
        'ion-no-new-error-after-init':not re.search(r'\b(goto|return ERR_PTR)\b',body(create,'reservation_object_init(&buffer->resv);','return buffer;')) and create.count('reservation_object_init(')==1,
        'ion-fini-only-final-backing-destruction':ordered(destroy,'reservation_object_fini(&buffer->resv);','buffer->heap->ops->free(buffer);','kfree(buffer);') and ion.count('reservation_object_fini(')==1 and 'reservation_object_' not in defer,
        'ion-deferred-destruction-unchanged':defer==body(old(ION),'static void _ion_buffer_destroy(','static void ion_buffer_get(') and heap==old(HEAP) and heap.count('ion_buffer_destroy(buffer);')==2,
        'ion-existing-reference-export-error':ordered(share,'ion_buffer_get(buffer);','mutex_unlock(&client->lock);','exp_info.resv = &buffer->resv;','dmabuf = dma_buf_export_with_info(&exp_info);','if (IS_ERR(dmabuf))','ion_buffer_put(buffer);','return dmabuf;') and 'ion_buffer_put(buffer);' in irel and irel==body(old(ION),'static void ion_dma_buf_release(','static void *ion_dma_buf_kmap('),
        'ion-legacy-inputs':all(x in share for x in ('DEFINE_DMA_BUF_EXPORT_INFO(exp_info);','exp_info.exp_name = __FILE__;','exp_info.ops = &dma_buf_ops;','exp_info.size = buffer->size;','exp_info.flags = O_RDWR;','exp_info.priv = buffer;')),
        'vb2-real-backing-member':'struct reservation_object resv;' in body(vb,'struct vb2_dc_buf {','};'),
        'vb2-init-only-successful-coherent-alloc':ordered(alloc,'dma_alloc_coherent','if (!buf->vaddr)','return ERR_PTR(-ENOMEM);','get_device(dev);','atomic_inc(&buf->refcount);','reservation_object_init(&buf->resv);','return buf;') and vb.count('reservation_object_init(')==1,
        'vb2-fini-only-final-put':ordered(put,'if (!atomic_dec_and_test(&buf->refcount))','return;','reservation_object_fini(&buf->resv);','dma_free_coherent','put_device(buf->dev);','kfree(buf);') and vb.count('reservation_object_fini(')==1,
        'vb2-role-only-mmap':core==old(VBC) and ordered(expbuf,'q->memory != V4L2_MEMORY_MMAP','return -EINVAL;','get_dmabuf') and 'call_memop(q, get_dmabuf, vb_plane->mem_priv)' in expbuf and vb.count('.get_dmabuf')==1 and '.get_dmabuf = vb2_dc_get_dmabuf' in re.sub(r'[\t ]+', ' ',vb),
        'vb2-same-ref-and-export-order':ordered(vshare,'if (WARN_ON(!buf->sgt_base))','return NULL;','exp_info.resv = &buf->resv;','dbuf = dma_buf_export_with_info(&exp_info);','if (IS_ERR(dbuf))','return NULL;','atomic_inc(&buf->refcount);','return dbuf;') and 'vb2_dc_put(dbuf->priv);' in vrel and vrel==body(old(VB),'static void vb2_dc_dmabuf_ops_release(','static void *vb2_dc_dmabuf_ops_kmap('),
        'vb2-original-inputs':all(x in vshare for x in ('DEFINE_DMA_BUF_EXPORT_INFO(exp_info);','exp_info.exp_name = __FILE__;','exp_info.ops = &vb2_dc_dmabuf_ops;','exp_info.size = buf->size;','exp_info.flags = 0;','exp_info.priv = buf;')),
        'other-vb2-roles-unchanged':vb.split('/*       callbacks for USERPTR buffers')[1]==old(VB).split('/*       callbacks for USERPTR buffers')[1],
        'no-new-fence-or-sync-consumers':not re.search(r'\b(?:reservation_object_(?:add|wait|test|get|reserve)|fence_(?:init|signal|wait))',ion+vb),
    }
    # All actual export callbacks and final-destruction routes were audited
    # in the pinned source tree, including deferred workers and shrinker.
    getdmabuf=subprocess.check_output(['git','-C',str(ROOT),'grep','-n','-E',r'get_dmabuf[[:space:]]*\(','HEAD','--','drivers'],text=True)
    checks['no-other-direct-get-dmabuf-implementations']=len(getdmabuf.splitlines())==1 and 'videobuf2-dma-contig.c' in getdmabuf
    destroycalls=subprocess.check_output(['git','-C',str(ROOT),'grep','-n','-E',r'\bion_buffer_destroy[[:space:]]*\(','HEAD','--','drivers/staging/android/ion'],text=True)
    checks['all-actual-ion-destroy-sites']=len(destroycalls.splitlines())==5 and sum('ion_heap.c:' in x for x in destroycalls.splitlines())==2
    for k,v in checks.items():
        print('PASS' if v else 'FAIL',k)
    assert all(checks.values()), f'{sum(checks.values())}/{len(checks)} source contracts'

    # Only scalar state, using the verified branch ordering above. A reference
    # here is an integer; an export has an identity number and a reservation
    # token, NOT a pointer. No memory, file, module, lock or DMA operation is
    # exercised. Test every release permutation of two successful exports
    # and the original backing owner, with failure before/between exports.
    completed=0
    for kind in ('ion-direct','ion-deferred','vb2-mmap'):
        for release_order in itertools.permutations(('original','export1','export2')):
            refs=1
            inits=1
            finis=0
            token=19
            wrappers={}
            queued=False
            for key,success in (('fail1',False),('export1',True),('fail2',False),('export2',True)):
                if kind.startswith('ion-'):
                    refs+=1    # source get precedes export
                if success:
                    wrappers[key]=token
                    if kind=='vb2-mmap':
                        refs+=1  # source inc follows successful export
                elif kind.startswith('ion-'):
                    refs-=1   # existing failed-export put
                assert finis==0 and set(wrappers.values())<={token}
            assert refs==3 and inits==1 and wrappers['export1']==wrappers['export2']
            for key in release_order:
                if key!='original':
                    assert wrappers.pop(key)==token
                refs-=1
                if refs==0:
                    if kind=='ion-deferred':
                        queued=True
                    else:
                        finis+=1
                else:
                    assert finis==0 and not queued
            assert not wrappers and refs==0
            if kind=='ion-deferred':
                assert queued and finis==0
                queued=False
                finis+=1  # real destruction site, not enqueue
            assert inits==finis==1
            completed+=1
    print(f'PASS: {completed} scalar sharing/ref/error/release-order cases; no actual DMA, memory, or driver operations')


if __name__=='__main__':
    main()
