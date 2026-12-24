#!/usr/bin/env python3
"""Source and scalar ownership checks only; no real heap, device, fd or ioctl operations."""
from pathlib import Path
import re
import sys

ROOT=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
def load(path): return (ROOT/path).read_text()
def region(s,a,b):return s.split(a,1)[-1].split(b,1)[0] if a in s else ''
def ordered(s,*tokens):
    pos=0
    for t in tokens:
        pos=s.find(t,pos)
        if pos<0:return False
        pos+=len(t)
    return True


def main():
    cpath='drivers/base/dma-heap.c'
    assert (ROOT/cpath).is_file(), 'actual optional DMA heap framework is missing'
    c=load(cpath);h=load('include/linux/dma-heap.h');u=load('include/uapi/linux/dma-heap.h')
    cfg=region(load('drivers/base/Kconfig'),'config DMABUF_HEAPS','config CMA')
    add=region(c,'struct dma_heap *dma_heap_add(','static char *dma_heap_devnode(')
    namecheck=region(c,'static bool dma_heap_name_valid(','struct dma_heap *dma_heap_add(')
    init=region(c,'static int __init dma_heap_init(','subsys_initcall')
    op=region(c,'static int dma_heap_open(','static long dma_heap_ioctl(')
    io=region(c,'static long dma_heap_ioctl(','#ifdef CONFIG_COMPAT')
    compat=region(c,'static long dma_heap_compat_ioctl(','#endif')
    checks={
        'default-off-dependent-core':all(x in cfg for x in ('bool','depends on DMA_SHARED_BUFFER','default n')) and 'obj-$(CONFIG_DMABUF_HEAPS)' in load('drivers/base/Makefile'),
        'canonical-final-uapi':re.findall(r'(__u(?:32|64))\s+(\w+)\s*;',region(u,'struct dma_heap_allocation_data {','};'))==[('__u64','len'),('__u32','fd'),('__u32','fd_flags'),('__u64','heap_flags')] and "_IOWR(DMA_HEAP_IOC_MAGIC, 0x0," in u and "'H'" in u and 'header-y += dma-heap.h' in load('include/uapi/linux/Kbuild'),
        'actual-buffer-return-callback':'struct dma_buf *(*allocate)' in h and 'void *priv;' in h,
        'permanent-no-dynamic-api':'EXPORT_SYMBOL' not in c and 'dma_heap_put(' not in c+h and 'dma_heap_remove(' not in c+h and 'cdev_del(' not in c,
        'real-3.10-idr-common-char-range':'DEFINE_IDR(dma_heap_minors)' in c and 'DEFINE_MUTEX(dma_heap_lock)' in c and 'NUM_HEAP_MINORS 128' in c and 'int minor, ret;' in add and 'idr_alloc(&dma_heap_minors, heap, 0, NUM_HEAP_MINORS,' in add and 'idr_find(&dma_heap_minors, minor)' in op and 'DEFINE_XARRAY' not in c,
        'init-ready-only-after-range':ordered(init,'mutex_lock(&dma_heap_lock);','dma_heap_class = class_create(THIS_MODULE, DMA_HEAP_DEVNAME);','if (IS_ERR(dma_heap_class))','ret = PTR_ERR(dma_heap_class);','dma_heap_class = NULL;','goto out;','dma_heap_class->devnode = dma_heap_devnode;','ret = __register_chrdev(0, 0, NUM_HEAP_MINORS,','if (ret < 0)','class_destroy(dma_heap_class);','dma_heap_class = NULL;','goto out;','dma_heap_major = ret;','ret = 0;','out:','mutex_unlock(&dma_heap_lock);','return ret;'),
        'strict-actual-registration-args':all(x in add for x in ('!exp_info','!dma_heap_name_valid(exp_info->name)','!exp_info->ops','!exp_info->ops->allocate','kstrdup(exp_info->name, GFP_KERNEL)','heap->ops = exp_info->ops;','heap->priv = exp_info->priv;')),
        'reject-invalid-name-components':all(x in namecheck for x in ('!name || !*name','!strcmp(name, ".")','!strcmp(name, "..")',"*p == '/'","*p == '!'","*p < ' '","*p == 0x7f")),
        'duplicate-and-publish-under-same-mutex':ordered(add,'mutex_lock(&dma_heap_lock);','if (!dma_heap_class || dma_heap_major <= 0)','list_for_each_entry(h, &heap_list, list)','!strcmp(h->name, heap->name)','ret = -EINVAL;','goto err_unlock;','minor = idr_alloc','if (minor < 0)','ret = minor;','goto err_unlock;','heap->heap_devt = MKDEV(dma_heap_major, minor);','heap->heap_dev = device_create','if (IS_ERR(heap->heap_dev))','ret = PTR_ERR(heap->heap_dev);','idr_remove(&dma_heap_minors, minor);','goto err_unlock;','list_add_tail(&heap->list, &heap_list);','mutex_unlock(&dma_heap_lock);','return heap;'),
        'registration-failure-balanced':ordered(add,'err_unlock:','mutex_unlock(&dma_heap_lock);','kfree(heap->name);','kfree(heap);','return ERR_PTR(ret);') and add.count('idr_remove(')==1,
        'open-lookup-only-registered':ordered(op,'mutex_lock(&dma_heap_lock);','!dma_heap_class || dma_heap_major <= 0','imajor(inode) != dma_heap_major','minor >= NUM_HEAP_MINORS','goto out;','heap = idr_find','if (!heap)','goto out;','ret = nonseekable_open(inode, file);','if (!ret)','file->private_data = heap;','out:','mutex_unlock(&dma_heap_lock);','return ret;'),
        'no-policy-or-default-registration':'kasprintf(GFP_KERNEL, "dma_heap/%s", dev_name(dev))' in c and '*mode =' not in c and c.count('dma_heap_add(')==1 and 'module_init(' not in c,
        'canonical-exact-ioctl-copy-in':ordered(io,'cmd != DMA_HEAP_IOCTL_ALLOC','return -ENOTTY;','if (!heap)','return -ENODEV;','copy_from_user(&data, user, sizeof(data))','return -EFAULT;','data.fd','data.fd_flags & ~DMA_HEAP_VALID_FD_FLAGS','data.heap_flags != 0','return -EINVAL;'),
        'width-safe-roundup':ordered(io,'if (!data.len || data.len > SIZE_MAX - (PAGE_SIZE - 1))','return -EINVAL;','len = PAGE_ALIGN((size_t)data.len);','if (!len)','return -EINVAL;','dmabuf = heap->ops->allocate(heap, len, data.fd_flags,','data.heap_flags);'),
        'error-return-no-fake-success':ordered(io,'if (IS_ERR(dmabuf))','return PTR_ERR(dmabuf);','if (WARN_ON(!dmabuf))','return -EIO;','fd = get_unused_fd_flags(data.fd_flags);','if (fd < 0)','dma_buf_put(dmabuf);','return fd;'),
        'reserve-copy-final-install-balanced':ordered(io,'fd = get_unused_fd_flags','data.fd = fd;','if (copy_to_user(user, &data, sizeof(data)))','put_unused_fd(fd);','dma_buf_put(dmabuf);','return -EFAULT;','fd_install(fd, dmabuf->file);','return 0;') and io.count('fd_install(')==1 and 'dma_buf_fd(' not in io and 'close_fd(' not in io and 'sys_close(' not in io,
        'allocator-no-registry-lock':'mutex_lock' not in io and 'mutex_unlock' not in io,
        'compat-real-pointer':'(unsigned long)compat_ptr(arg)' in compat and '.compat_ioctl = dma_heap_compat_ioctl' in re.sub(r'[\t ]+',' ',c),
    }
    for k,v in checks.items():print('PASS' if v else 'FAIL',k)
    assert all(checks.values()), f'{sum(checks.values())}/{len(checks)} source contracts'

    # Below are ordinary scalar records, NOT calls to any kernel / device
    # interface. The source contracts above bind them to actual branch order.
    # Registry model: ready and allocated IDs, names, complete cleanup on
    # every pre-publication failure. No mock device is exposed to a user.
    def register(ready=True, valid=True, name='fixture_a', occupied=None, fail=None):
        slots={} if occupied is None else dict(occupied)
        original=dict(slots);events=[]
        if not valid:return 'EINVAL',slots,events
        if fail=='metadata':
            return 'ENOMEM',slots,events
        events.append('metadata')
        if fail=='name':
            return 'ENOMEM',slots,events+['free_metadata']
        events.append('name')
        if not ready:return 'ENODEV',slots,events+['free_name','free_metadata']
        if name in slots.values():return 'EINVAL',slots,events+['free_name','free_metadata']
        unused=next((x for x in range(128) if x not in slots),None)
        if fail=='idr' or unused is None:
            return ('ENOMEM' if fail=='idr' else 'ENOSPC'),slots,events+['free_name','free_metadata']
        events.append('reserve_id')
        slots[unused]=name # visible to no opener while transaction is locked
        if fail=='device':
            slots.pop(unused)
            assert slots==original
            return 'device_errno',slots,events+['remove_id','free_name','free_metadata']
        events+=['register_device','publish']
        return unused,slots,events

    scalar=0
    def registry_init(fail=None):
        events=['class_create']
        if fail=='class':return 'class_errno',0,events
        events.append('register_chrdev')
        if fail=='char':return 'char_errno',0,events+['class_destroy']
        return 0,42,events+['ready'] # symbolic major, not actual registration
    for failure,wanted in [('class',('class_errno',0,['class_create'])),
                           ('char',('char_errno',0,['class_create','register_chrdev','class_destroy'])),
                           (None,(0,42,['class_create','register_chrdev','ready']))]:
        assert registry_init(failure)==wanted
        scalar+=1
    def valid_name(name):
        return bool(name) and name not in ('.','..') and all(ch not in '/!' and 0x20<=ord(ch)!=0x7f for ch in name)
    for name in (None,'','.','..','a/b','a!b','\x1b','\n','\x7f'):
        assert not valid_name(name)
        result,slots,events=register(valid=False,name=name)
        assert result=='EINVAL' and not slots and not events
        scalar+=1
    assert valid_name('fixture-name')
    for fail,want in [('metadata','ENOMEM'),('name','ENOMEM'),('idr','ENOMEM'),('device','device_errno')]:
        result,slots,events=register(fail=fail)
        assert result==want and not slots and 'publish' not in events
        scalar+=1
    for kwargs,want in [({'ready':False},'ENODEV'),({'valid':False},'EINVAL'),
                         ({'occupied':{4:'fixture_a'}},'EINVAL'),
                         ({'occupied':{i:str(i) for i in range(128)}},'ENOSPC')]:
        result,slots,events=register(**kwargs)
        assert result==want and slots==kwargs.get('occupied',{}) and 'publish' not in events
        scalar+=1
    result,slots,events=register(occupied={0:'fixture_old'})
    assert result==1 and slots=={0:'fixture_old',1:'fixture_a'} and events[-1]=='publish'
    scalar+=1

    def ioctl_model(bits,length,fd=0,flags=0,heapflags=0,fail=None,canonical=True,registered=True):
        events=[]
        if not canonical:return 'ENOTTY',events
        if not registered:return 'ENODEV',events
        if fail=='copyin':return 'EFAULT',events
        if fd or flags & ~(0o2000000|3) or heapflags:return 'EINVAL',events
        max_size=(1<<bits)-1
        if not length or length>max_size-(4096-1):return 'EINVAL',events
        rounded=(length+4095)&~4095
        assert rounded and rounded<=max_size
        events.append('allocate')
        if fail=='export':return 'export_errno',events
        if fail=='null':return 'EIO',events
        if fail=='reserve':return 'fd_errno',events+['drop_buffer']
        events+=['reserve_fd','copy_out']
        if fail=='copyout':return 'EFAULT',events+['release_reserved_fd','drop_buffer']
        return 0,events+['install_fd']
    for bits in (32,64):
        cases=[
            (1,{'canonical':False},'ENOTTY',[]),
            (1,{'registered':False},'ENODEV',[]),
            (0,{},'EINVAL',[]),
            (1<<bits,{},'EINVAL',[]),
            ((1<<bits)-1,{},'EINVAL',[]),
            (1,{'fd':9},'EINVAL',[]),
            (1,{'flags':1<<31},'EINVAL',[]),
            (1,{'heapflags':1},'EINVAL',[]),
            (1,{'fail':'copyin'},'EFAULT',[]),
            (1,{'fail':'export'},'export_errno',['allocate']),
            (1,{'fail':'null'},'EIO',['allocate']),
            (1,{'fail':'reserve'},'fd_errno',['allocate','drop_buffer']),
            (1,{'fail':'copyout'},'EFAULT',['allocate','reserve_fd','copy_out','release_reserved_fd','drop_buffer']),
            (1,{'flags':0o2000000|2},0,['allocate','reserve_fd','copy_out','install_fd']),
            ((1<<bits)-4096,{},0,['allocate','reserve_fd','copy_out','install_fd']),
        ]
        for n,kw,want,events in cases:
            assert ioctl_model(bits,n,**kw)==(want,events)
            scalar+=1
    print(f'PASS: {len(checks)} source contracts, {scalar} scalar error/publication cases; no real operations')


if __name__=='__main__':
    main()
