#!/usr/bin/env python3
"""Source contracts and scalar lifecycle models only; no real kernel operations."""
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
BASE='93f44c66c041c4496e27bc7000776c6628615bfa'
def load(path):
    p=ROOT/path
    return p.read_text() if p.is_file() else ''
def prior(path):
    return subprocess.check_output(['git','-C',str(ROOT),'show',BASE+':'+path],text=True)
def region(s,a,b):return s.split(a,1)[-1].split(b,1)[0] if a in s else ''
def ordered(s,*tokens):
    p=0
    for token in tokens:
        p=s.find(token,p)
        if p<0:return False
        p+=len(token)
    return True
def fn(s,name):
    # First actual definition, not an earlier call/prototype.
    m=re.search(r'\b'+re.escape(name)+r'\s*\([^;{}]*?\)\s*\{',s,re.S)
    if not m:return ''
    p=m.end(); depth=1
    while depth and p<len(s):
        if s[p]=='{':depth+=1
        elif s[p]=='}':depth-=1
        p+=1
    return s[m.start():p]


def main():
    c=load('drivers/base/system-heap.c');core=load('drivers/base/dma-buf.c')
    oldcore=prior('drivers/base/dma-buf.c');h=load('include/linux/dma-buf.h');oldh=prior('include/linux/dma-buf.h')
    u=load('include/uapi/linux/dma-buf.h')
    cfg=region(load('drivers/base/Kconfig'),'config DMABUF_HEAPS_SYSTEM','config CMA')
    a=fn(c,'system_heap_allocate');fre=fn(c,'system_heap_free');release=fn(c,'system_heap_release')
    attach=fn(c,'system_heap_attach');detach=fn(c,'system_heap_detach');mp=fn(c,'system_heap_map_dma_buf');unmp=fn(c,'system_heap_unmap_dma_buf');last=fn(c,'system_heap_unmap_locked')
    sync=fn(c,'system_heap_sync');validdir=fn(c,'system_heap_valid_dir');begin=fn(c,'system_heap_begin_cpu_access');end=fn(c,'system_heap_end_cpu_access')
    mmap=fn(c,'system_heap_mmap');fault=fn(c,'system_heap_fault');vmap=fn(c,'system_heap_vmap');vunmap=fn(c,'system_heap_vunmap')
    io=fn(core,'dma_buf_ioctl');compat=fn(core,'dma_buf_compat_ioctl');exp=fn(core,'dma_buf_export_with_info');old_release=fn(core,'dma_buf_release')
    ops=region(c,'static const struct dma_buf_ops system_heap_buf_ops = {','};')
    syncops=region(c,'static const struct dma_buf_full_sync_ops system_heap_sync_ops = {','};')
    init=fn(c,'system_heap_init')
    checks={
      'coupled-default-off':all(x in cfg for x in ('bool','depends on DMABUF_HEAPS && MMU && HAS_DMA','default n')) and 'obj-$(CONFIG_DMABUF_HEAPS_SYSTEM) += system-heap.o' in load('drivers/base/Makefile'),
      'real-complete-system-registration':ordered(init,'.name = "system",','.ops = &system_heap_ops,','dma_heap_add(&exp_info)','IS_ERR(heap)','PTR_ERR(heap)') and '.allocate = system_heap_allocate' in c and 'device_initcall(system_heap_init)' in c and 'EXPORT_SYMBOL' not in c and all(x in ops for x in ('.attach = system_heap_attach','.detach = system_heap_detach','.map_dma_buf = system_heap_map_dma_buf','.unmap_dma_buf = system_heap_unmap_dma_buf','.release = system_heap_release','.mmap = system_heap_mmap','.kmap = system_heap_kmap','.kunmap = system_heap_kunmap','.kmap_atomic = system_heap_kmap_atomic','.kunmap_atomic = system_heap_kunmap_atomic','.vmap = system_heap_vmap','.vunmap = system_heap_vunmap','.begin_cpu_access = system_heap_legacy_begin')),
      'checked-page-vector-size':ordered(a,'!len','!IS_ALIGNED(len, PAGE_SIZE)','len > INT_MAX','npages = len >> PAGE_SHIFT;','npages > totalram_pages','npages > SIZE_MAX / sizeof(*buffer->pages)','buffer = kzalloc','buffer->pages = vzalloc'),
      'zeroed-real-pages-prefix-unwind':ordered(a,'if (!buffer->pages)','goto err_buffer;','while (buffer->npages < npages)','fatal_signal_pending(current)','ret = -EINTR;','goto err_pages;','alloc_page(GFP_HIGHUSER | __GFP_ZERO)','if (!page)','ret = -ENOMEM;','goto err_pages;','buffer->pages[buffer->npages++] = page;') and ordered(fre,'while (buffer->npages)','__free_page(buffer->pages[--buffer->npages]);','vfree(buffer->pages);','kfree(buffer);'),
      'genuine-export-transfer':ordered(a,'exp_info.exp_name = dma_heap_get_name(heap);','exp_info.ops = &system_heap_buf_ops;','exp_info.size = len;','exp_info.flags = fd_flags;','exp_info.priv = buffer;','exp_info.full_sync_ops = &system_heap_sync_ops;','dmabuf = dma_buf_export_with_info(&exp_info);','if (IS_ERR(dmabuf))','ret = PTR_ERR(dmabuf);','goto err_pages;','return dmabuf;','err_pages:','system_heap_free(buffer);','return ERR_PTR(ret);','err_buffer:','kfree(buffer);','return ERR_PTR(-ENOMEM);') and 'DEFINE_DMA_BUF_EXPORT_INFO(exp_info)' in a and 'exp_info.resv =' not in a,
      'per-attachment-real-pages':ordered(attach,'kzalloc','get_device(dev)','if (!a->dev)','goto err_attachment;','sg_alloc_table(&a->table, buffer->npages, GFP_KERNEL);','if (ret)','goto err_device;','for_each_sg(a->table.sgl, sg, a->table.orig_nents, i)','sg_set_page(sg, buffer->pages[i], PAGE_SIZE, 0);','mutex_lock(&buffer->lock);','list_add_tail(&a->list, &buffer->attachments);','attachment->priv = a;','mutex_unlock(&buffer->lock);','return 0;','err_device:','put_device(a->dev);','err_attachment:','kfree(a);','return ret;') and 'sg_free_table(' not in attach,
      'strict-real-map-dir':all(x in validdir for x in ('DMA_BIDIRECTIONAL','DMA_TO_DEVICE','DMA_FROM_DEVICE')) and 'DMA_NONE' not in validdir and ordered(mp,'!system_heap_valid_dir(direction)','ERR_PTR(-EINVAL)','mutex_lock(&buffer->lock);','if (a->map_refs)','a->direction != direction','ERR_PTR(-EBUSY)','a->map_refs == UINT_MAX','ERR_PTR(-EOVERFLOW)','a->map_refs++;','goto out;'),
      'real-map-count-only-after-success':ordered(mp,'mapped = dma_map_sg(a->dev, a->table.sgl, a->table.orig_nents,','direction);','if (!mapped)','ERR_PTR(-ENOMEM)','goto out;','WARN_ON(mapped < 0)','ERR_PTR(-EIO)','goto out;','WARN_ON(mapped > a->table.orig_nents)','dma_unmap_sg(a->dev, a->table.sgl, a->table.orig_nents,','direction);','ERR_PTR(-EIO)','goto out;','a->table.nents = mapped;','a->direction = direction;','a->map_refs = 1;','out:','mutex_unlock(&buffer->lock);','return result;'),
      'last-unmap-original-count-saved-dir':ordered(unmp,'mutex_lock(&buffer->lock);','WARN_ON','table != &a->table','!a->map_refs','a->direction != direction','goto out;','if (--a->map_refs == 0)','system_heap_unmap_locked(a);','out:','mutex_unlock(&buffer->lock);') and ordered(last,'dma_unmap_sg(a->dev, a->table.sgl, a->table.orig_nents,','a->direction);','a->table.nents = a->table.orig_nents;','a->map_refs = 0;','a->direction = DMA_NONE;') and 'sg_dma_len' not in last+unmp,
      'quiesced-detach-only-balanced':ordered(detach,'mutex_lock(&buffer->lock);','list_del(&a->list);','if (WARN_ON(a->map_refs))','system_heap_unmap_locked(a);','attachment->priv = NULL;','mutex_unlock(&buffer->lock);','sg_free_table(&a->table);','put_device(a->dev);','kfree(a);'),
      'broken-release-retains-backing':ordered(release,'mutex_lock(&buffer->lock);','WARN_ON(!list_empty(&buffer->attachments) || buffer->vaddr ||','dmabuf->vmapping_counter || dmabuf->vmap_ptr)','mutex_unlock(&buffer->lock);','return;','mutex_unlock(&buffer->lock);','system_heap_free(buffer);') and 'system_heap_unmap_locked' not in release and 'vunmap(' not in release and 'sg_free_table' not in release,
      'old-range-never-fake-success': 'return -EOPNOTSUPP;' in fn(c,'system_heap_legacy_begin') and '.end_cpu_access =' not in ops,
      'real-paired-sync-opt-in':all(x in syncops for x in ('.begin = system_heap_begin_cpu_access','.end = system_heap_end_cpu_access')) and 'system_heap_sync(dmabuf, direction, true)' in begin and 'system_heap_sync(dmabuf, direction, false)' in end and ordered(exp,'#ifdef CONFIG_DMABUF_HEAPS_SYSTEM','exp_info->full_sync_ops &&','!exp_info->full_sync_ops->begin','!exp_info->full_sync_ops->end','return ERR_PTR(-EINVAL);','#endif','try_module_get','owned->full_sync_ops = exp_info->full_sync_ops;') and '#ifdef CONFIG_DMABUF_HEAPS_SYSTEM' in h,
      'all-live-directions-before-effects':ordered(sync,'!system_heap_valid_dir(direction)','return -EINVAL;','mutex_lock(&buffer->lock);','list_for_each_entry(a, &buffer->attachments, list)','a->map_refs','a->direction != direction','a->direction != DMA_BIDIRECTIONAL','ret = -EINVAL;','goto out;','if (buffer->vaddr)','invalidate_kernel_vmap_range','flush_kernel_vmap_range','list_for_each_entry(a, &buffer->attachments, list)','if (!a->map_refs)','continue;','dma_sync_sg_for_cpu(a->dev, a->table.sgl,','a->table.orig_nents, a->direction);','dma_sync_sg_for_device(a->dev, a->table.sgl,','a->table.orig_nents, a->direction);','out:','mutex_unlock(&buffer->lock);','return ret;'),
      'fault-bounds-real-ref':ordered(fault,'if (!buffer || vmf->pgoff >= buffer->npages)','return VM_FAULT_SIGBUS;','vmf->page = buffer->pages[vmf->pgoff];','get_page(vmf->page);','return 0;') and '.fault = system_heap_fault' in c,
      'mmap-validates-before-vma-no-ptes':ordered(mmap,'VM_SHARED | VM_MAYSHARE','VM_PFNMAP | VM_MIXEDMAP | VM_IO','vma->vm_end <= vma->vm_start','!IS_ALIGNED','return -EINVAL;','vma->vm_pgoff >= buffer->npages','npages > buffer->npages - vma->vm_pgoff','return -EINVAL;','vma->vm_flags |= VM_DONTEXPAND | VM_DONTDUMP;','vma->vm_ops = &system_heap_vm_ops;','vma->vm_private_data = buffer;','return 0;') and all(x not in mmap for x in ('vm_insert_page','remap_pfn_range','vm_insert_pfn')),
      'real-bounded-page-maps':ordered(fn(c,'system_heap_kmap'),'page_num >= buffer->npages','return NULL;','return kmap(buffer->pages[page_num]);') and ordered(fn(c,'system_heap_kunmap'),'WARN_ON(page_num >= buffer->npages)','return;','kunmap(buffer->pages[page_num]);') and ordered(fn(c,'system_heap_kmap_atomic'),'page_num >= buffer->npages','return NULL;','return kmap_atomic(buffer->pages[page_num]);') and ordered(fn(c,'system_heap_kunmap_atomic'),'WARN_ON(page_num >= buffer->npages || !addr)','return;','kunmap_atomic(addr);') and 'mutex_lock' not in fn(c,'system_heap_kmap_atomic'),
      'real-vmap-core-first-last':ordered(vmap,'mutex_lock(&buffer->lock);','addr = vmap(buffer->pages, buffer->npages, VM_MAP, PAGE_KERNEL);','buffer->vaddr = addr;','mutex_unlock(&buffer->lock);','return addr;') and ordered(vunmap,'mutex_lock(&buffer->lock);','WARN_ON(!addr || buffer->vaddr != addr)','goto out;','vunmap(addr);','buffer->vaddr = NULL;','out:','mutex_unlock(&buffer->lock);') and 'vmap_count' not in c and fn(core,'dma_buf_vmap')==fn(oldcore,'dma_buf_vmap') and fn(core,'dma_buf_vunmap')==fn(oldcore,'dma_buf_vunmap'),
      'fixed-uapi':re.findall(r'(__u64)\s+(\w+)\s*;',region(u,'struct dma_buf_sync {','};'))==[('__u64','flags')] and all(x in u for x in ('DMA_BUF_SYNC_READ (1ULL << 0)','DMA_BUF_SYNC_WRITE (2ULL << 0)','DMA_BUF_SYNC_START (0ULL << 2)','DMA_BUF_SYNC_END (1ULL << 2)',"DMA_BUF_BASE 'b'",'_IOW(DMA_BUF_BASE, 0, struct dma_buf_sync)')) and 'header-y += dma-buf.h' in load('include/uapi/linux/Kbuild'),
      'exact-unknown-legacy-and-copy-reject':ordered(io,'cmd != DMA_BUF_IOCTL_SYNC || !owned->full_sync_ops','return -ENOTTY;','copy_from_user(&sync, (void __user *)arg, sizeof(sync))','return -EFAULT;','sync.flags & ~DMA_BUF_SYNC_VALID_FLAGS_MASK','return -EINVAL;','switch (sync.flags & DMA_BUF_SYNC_RW)','case DMA_BUF_SYNC_READ:','direction = DMA_FROM_DEVICE;','case DMA_BUF_SYNC_WRITE:','direction = DMA_TO_DEVICE;','case DMA_BUF_SYNC_RW:','direction = DMA_BIDIRECTIONAL;','default:','return -EINVAL;'),
      'start-real-resv-wait-before-callback-errno':ordered(io,'if (sync.flags & DMA_BUF_SYNC_END)','return owned->full_sync_ops->end(dmabuf, direction);','reservation_object_wait_timeout_rcu(dmabuf->resv,','direction != DMA_FROM_DEVICE, true, MAX_SCHEDULE_TIMEOUT);','if (ret < 0)','return ret;','if (!ret)','return -ETIMEDOUT;','return owned->full_sync_ops->begin(dmabuf, direction);') and 'dma_buf_begin_cpu_access(' not in io and 'dma_buf_end_cpu_access(' not in io,
      'gated-native-compat-and-legacy-release':ordered(core,'#ifdef CONFIG_DMABUF_HEAPS_SYSTEM','static long dma_buf_ioctl(','static long dma_buf_compat_ioctl(','#endif') and 'compat_ptr(arg)' in compat and '.unlocked_ioctl = dma_buf_ioctl' in re.sub(r'[\t ]+',' ',core) and '.compat_ioctl = dma_buf_compat_ioctl' in re.sub(r'[\t ]+',' ',core) and ordered(old_release,'#ifdef CONFIG_DMABUF_HEAPS_SYSTEM','if (!owned->full_sync_ops)','#endif','BUG_ON(dmabuf->vmapping_counter);','dmabuf->ops->release(dmabuf);') and 'retain backing if release detects an outstanding live vmap' in h,
      'old-public-ops-dmabuf-attachment-layout':all(region(h,t,'};')==region(oldh,t,'};') for t in ('struct dma_buf_ops {','struct dma_buf {','struct dma_buf_attachment {')),
      'old-export-and-range-api-exact':all(fn(core,x)==fn(oldcore,x) for x in ('dma_buf_export_named','dma_buf_begin_cpu_access','dma_buf_end_cpu_access','dma_buf_attach','dma_buf_detach','dma_buf_map_attachment','dma_buf_unmap_attachment','dma_buf_mmap')),
      'old-registry-and-public-legacy-uapi-exact':all(load(p)==prior(p) for p in ('drivers/base/dma-heap.c','include/linux/dma-heap.h','include/uapi/linux/dma-heap.h')),
    }
    for key,val in checks.items():print('PASS' if val else 'FAIL',key)
    assert all(checks.values()), f'{sum(checks.values())}/{len(checks)} source contracts'

    # Scalar records describe ownership/control flow only, not calls to any
    # kernel, allocations, pages, maps, file or ioctl API.
    ncases=0
    def allocate(n,fail=None,ram=8):
        if n<=0 or n%4096 or n>0x7fffffff or n//4096>ram:return 'EINVAL',[]
        events=[];n//=4096
        if fail=='meta':return 'ENOMEM',events
        events.append('metadata')
        if fail=='vector':return 'ENOMEM',events+['free_metadata']
        events.append('vector')
        for i in range(n):
            if fail in (('page',i),('signal',i)):
                return ('EINTR' if fail[0]=='signal' else 'ENOMEM'),events+[f'free:{j}' for j in reversed(range(i))]+['free_vector','free_metadata']
            events.append(f'page:{i}')
        if fail=='export':return 'export_errno',events+[f'free:{i}' for i in reversed(range(n))]+['free_vector','free_metadata']
        return 0,events+['transfer']
    for n in (0,-1,1,4097,0x80000000,9*4096):
        assert allocate(n)==('EINVAL',[]);ncases+=1
    for fail,want in [('meta','ENOMEM'),('vector','ENOMEM'),('export','export_errno')]+[( (kind,i),errno) for kind,errno in [('page','ENOMEM'),('signal','EINTR')] for i in range(3)]:
        got,ev=allocate(3*4096,fail)
        assert got==want and 'transfer' not in ev
        assert sorted(x[5:] for x in ev if x.startswith('page:'))==sorted(x[5:] for x in ev if x.startswith('free:'))
        assert ('metadata' in ev)==('free_metadata' in ev) and ('vector' in ev)==('free_vector' in ev)
        ncases+=1
    assert allocate(4096)==(0,['metadata','vector','page:0','transfer']);ncases+=1

    def attach_model(fail=None):
        if fail=='meta':return 'ENOMEM',[]
        if fail=='dev':return 'ENODEV',['meta','free_meta']
        if fail=='sg':return 'sg_errno',['meta','get_dev','put_dev','free_meta']
        return 0,['meta','get_dev','sg','publish']
    for fail,want in [('meta',('ENOMEM',[])),('dev',('ENODEV',['meta','free_meta'])),('sg',('sg_errno',['meta','get_dev','put_dev','free_meta'])),(None,(0,['meta','get_dev','sg','publish']))]:
        assert attach_model(fail)==want;ncases+=1

    B,T,F,N=0,1,2,3
    def map_model(state,d,mapped=2,orig=4):
        refs,saved,count=state
        if d not in (B,T,F):return 'EINVAL',state,[]
        if refs:
            if d!=saved:return 'EBUSY',state,[]
            if refs==0xffffffff:return 'EOVERFLOW',state,[]
            return 0,(refs+1,saved,count),[]
        if not mapped:return 'ENOMEM',state,[('map',orig,d)]
        if mapped<0:return 'EIO',state,[('map',orig,d)]
        if mapped>orig:return 'EIO',state,[('map',orig,d),('unmap',orig,d)]
        return 0,(1,d,mapped),[('map',orig,d)]
    def unmap_model(state,d,table_ok=True,orig=4):
        refs,saved,count=state
        if not table_ok or not refs or d!=saved:return 'WARN',state,[]
        if refs>1:return 0,(refs-1,saved,count),[]
        return 0,(0,N,orig),[('unmap',orig,saved)]
    empty=(0,N,4)
    for d in (B,T,F):
        assert map_model(empty,d)==(0,(1,d,2),[('map',4,d)]);ncases+=1
        assert map_model(empty,d,mapped=0)==('ENOMEM',empty,[('map',4,d)]);ncases+=1
        assert map_model(empty,d,mapped=-1)==('EIO',empty,[('map',4,d)]);ncases+=1
        assert map_model(empty,d,mapped=5)==('EIO',empty,[('map',4,d),('unmap',4,d)]);ncases+=1
        assert map_model((1,d,2),d)==(0,(2,d,2),[]);ncases+=1
        assert map_model((0xffffffff,d,2),d)==('EOVERFLOW',(0xffffffff,d,2),[]);ncases+=1
        for other in (x for x in (B,T,F) if x!=d):
            assert map_model((1,d,2),other)==('EBUSY',(1,d,2),[]);ncases+=1
            assert unmap_model((1,d,2),other)==('WARN',(1,d,2),[]);ncases+=1
        assert unmap_model((1,d,2),d,False)==('WARN',(1,d,2),[]);ncases+=1
        assert unmap_model((2,d,2),d)==(0,(1,d,2),[]);ncases+=1
        assert unmap_model((1,d,2),d)==(0,empty,[('unmap',4,d)]);ncases+=1
    assert map_model(empty,N)==('EINVAL',empty,[]) and unmap_model(empty,B)==('WARN',empty,[]);ncases+=2
    def detach_model(state):
        refs,d,count=state
        return ([('warn_unmap',4,d)] if refs else [])+['free_sg','put_dev','free_meta']
    assert detach_model(empty)==['free_sg','put_dev','free_meta'];ncases+=1
    assert detach_model((2,B,2))==[('warn_unmap',4,B),'free_sg','put_dev','free_meta'];ncases+=1
    def release_model(att,alias,count,ptr):
        if att or alias or count or ptr:return ['warn_retain']
        return ['free_pages','free_vector','free_metadata']
    for case,want in [((0,0,0,0),['free_pages','free_vector','free_metadata']),((1,0,0,0),['warn_retain']),((0,1,0,0),['warn_retain']),((0,0,1,0),['warn_retain']),((0,0,0,1),['warn_retain']),((1,1,1,1),['warn_retain'])]:
        assert release_model(*case)==want;ncases+=1

    def cache_model(direction,states,begin,alias):
        if direction not in (B,T,F) or any(r and d not in (direction,B) for r,d,_ in states):return 'EINVAL',[]
        ev=(['invalidate' if begin else 'flush'] if alias else [])
        return 0,ev+[('cpu' if begin else 'device',4,d) for r,d,_ in states if r]
    for begin in (True,False):
        for d in (B,T,F):
            assert cache_model(d,[(0,N,4),(1,B,2),(2,d,1)],begin,True)==(0,['invalidate' if begin else 'flush',('cpu' if begin else 'device',4,B),('cpu' if begin else 'device',4,d)]);ncases+=1
            for other in (x for x in (T,F) if x!=d):
                assert cache_model(d,[(1,B,2),(1,other,2)],begin,True)==('EINVAL',[]);ncases+=1
            assert cache_model(d,[empty],begin,False)==(0,[]);ncases+=1
    def dispatch(flags,qualified=True,canonical=True,copy=True,wait=1,callback=0):
        if not canonical or not qualified:return 'ENOTTY',[]
        if not copy:return 'EFAULT',[]
        if flags&~7 or not(flags&3):return 'EINVAL',[]
        d={1:F,2:T,3:B}[flags&3]
        if flags&4:return callback,[('end',d)]
        events=[('wait',d!=F)]
        if wait<0:return wait,events
        if not wait:return 'ETIMEDOUT',events
        return callback,events+[('begin',d)]
    for flags in (0,4,8,0x100000000,0xffffffffffffffff):
        assert dispatch(flags)==('EINVAL',[]);ncases+=1
    for kw,err in [({'qualified':False},'ENOTTY'),({'canonical':False},'ENOTTY'),({'copy':False},'EFAULT')]:
        assert dispatch(3,**kw)==(err,[]);ncases+=1
    for flags,d in [(1,F),(2,T),(3,B)]:
        for err in (-4,-12,0):
            assert dispatch(flags,wait=err)==(err if err else 'ETIMEDOUT',[('wait',d!=F)]);ncases+=1
        for err in (0,-22,-5):
            assert dispatch(flags,callback=err)==(err,[('wait',d!=F),('begin',d)]) and dispatch(flags|4,wait=-4,callback=err)==(err,[('end',d)]);ncases+=2
    def vma_model(pgoff,count,npages=4,shared=True,bad=False):
        return 'EINVAL' if not shared or bad or count<=0 or pgoff<0 or pgoff>=npages or count>npages-pgoff else ('vm_ops','private','flags')
    for off,count,shared,bad in [(4,1,True,False),(3,2,True,False),(0,0,True,False),(0,1,False,False),(0,1,True,True),(2**64-1,2,True,False)]:
        assert vma_model(off,count,shared=shared,bad=bad)=='EINVAL';ncases+=1
    assert vma_model(3,1)==('vm_ops','private','flags');ncases+=1
    def fault_model(index,pages):
        if pages is None or index>=len(pages):return 'SIGBUS'
        return ('get_page',pages[index])
    for i,pages,want in [(0,[19,22,93,42],('get_page',19)),(3,[19,22,93,42],('get_page',42)),(4,[19,22,93,42],'SIGBUS'),(2**64-1,[19,22,93,42],'SIGBUS'),(0,None,'SIGBUS')]:
        assert fault_model(i,pages)==want;ncases+=1
    print(f'PASS: {len(checks)} source contracts, {ncases} scalar ownership/direction/error cases; no real operations')

if __name__=='__main__':main()
