#!/usr/bin/env python3
"""Neutral source and scalar checks: no map, device, memory or kernel operation."""
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
BASE='6138b073cf40def755fcfcc66f89e326a86fa2d0'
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
    mp=region(c,'static struct sg_table *system_heap_map_dma_buf(','static void system_heap_unmap_dma_buf(')
    oldmp=region(before,'static struct sg_table *system_heap_map_dma_buf(','static void system_heap_unmap_dma_buf(')
    loop=region(mp,'for_each_sg(a->table.sgl, sg, a->table.orig_nents, i) {','\n\t}')
    sg=prior('include/asm-generic/scatterlist.h');lib=prior('lib/scatterlist.c')
    api=prior('include/linux/scatterlist.h')
    checks={
      'real-old-sg-output-layout':ordered(sg,'dma_addr_t\tdma_address;','#ifdef CONFIG_NEED_SG_DMA_LENGTH','unsigned int\tdma_length;','#endif') and ordered(sg,'#define sg_dma_address(sg)\t((sg)->dma_address)','#ifdef CONFIG_NEED_SG_DMA_LENGTH','#define sg_dma_len(sg)\t\t((sg)->dma_length)','#else','#define sg_dma_len(sg)\t\t((sg)->length)','#endif'),
      'fresh-sg-input-zero-real-page':ordered(lib,'void sg_init_table(','memset(sgl, 0, sizeof(*sgl) * nents);') and ordered(api,'static inline void sg_set_page(','sg_assign_page(sg, page);','sg->offset = offset;','sg->length = len;') and 'sg_dma_address' not in region(api,'static inline void sg_set_page(','static inline struct page *sg_page('),
      'first-map-under-lock-only-reset-before-actual-map':ordered(mp,'!system_heap_valid_dir(direction)','return ERR_PTR(-EINVAL);','mutex_lock(&buffer->lock);','if (a->map_refs)','a->map_refs++;','goto out;','for_each_sg(a->table.sgl, sg, a->table.orig_nents, i) {','sg_dma_address(sg) = 0;','#ifdef CONFIG_NEED_SG_DMA_LENGTH','sg_dma_len(sg) = 0;','#endif','mapped = dma_map_sg(a->dev, a->table.sgl, a->table.orig_nents,','direction);','if (!mapped)','goto out;','a->table.nents = mapped;','a->direction = direction;','a->map_refs = 1;','out:','mutex_unlock(&buffer->lock);'),
      'reset-only-dma-outputs-never-physical-input':bool(loop) and re.findall(r'([\w()]+)\s*=\s*([^;]+);',loop)==[('sg_dma_address(sg)','0'),('sg_dma_len(sg)','0')] and ordered(loop,'sg_dma_address(sg) = 0;','#ifdef CONFIG_NEED_SG_DMA_LENGTH','sg_dma_len(sg) = 0;','#endif') and all(x not in loop for x in ('sg_set_page','sg->length','sg->offset','sg_page','page_to_phys','sg_phys','memset','sg_init_table')),
      'unchanged-nonattach-exporter-source':c.split('static int system_heap_attach(',1)[0]==before.split('static int system_heap_attach(',1)[0] and region(c,'/* The DMA API takes original entries','static struct sg_table *system_heap_map_dma_buf(')==region(before,'/* The DMA API takes original entries','static struct sg_table *system_heap_map_dma_buf(') and c.split('static void system_heap_unmap_dma_buf(',1)[1]==before.split('static void system_heap_unmap_dma_buf(',1)[1],
    }
    # The repeated map block ends at a stable closing brace before the new
    # reset, so compare the pre-reset control flow without comments.
    oldprefix=oldmp.split('mapped = dma_map_sg(',1)[0]
    newprefix=mp.split('/*',1)[0]
    expected=oldprefix.replace('struct sg_table *result;','struct sg_table *result;\n\tstruct scatterlist *sg;').replace('int mapped;','int i, mapped;')
    checks['unchanged-map-validation-and-success-failure']=newprefix.strip()==expected.strip() and region(mp,'mapped = dma_map_sg(','out:')==region(oldmp,'mapped = dma_map_sg(','out:') and bool(loop)
    for key,passed in checks.items():print('PASS' if passed else 'FAIL',key)
    assert all(checks.values()), f'{sum(checks.values())}/{len(checks)} source contracts'

    # Ordinary scalar entries: physical page IDs and DMA output tokens are
    # deliberately different; no addresses, allocations, maps or DMA APIs.
    ncases=0
    initial=[(19,0,4096,0,0),(42,0,4096,0,0),(93,0,4096,0,0)]
    def inputs(entries):return [e[:3] for e in entries]
    def clear_outputs(entries,distinct):
        return [(p,o,n,0,0 if distinct else dl) for p,o,n,da,dl in entries]
    def first_or_repeat(entries,state,requested,distinct,outcome='ok'):
        refs,direction,count=state;orig=len(entries)
        if requested not in (0,1,2):return 'EINVAL',entries,state,[]
        if refs:
            if requested!=direction:return 'EBUSY',entries,state,[]
            if refs==0xffffffff:return 'EOVERFLOW',entries,state,[]
            return 0,entries,(refs+1,direction,count),[]
        clean=clear_outputs(entries,distinct)
        assert inputs(clean)==inputs(entries) and all(e[3]==0 for e in clean)
        if distinct:assert all(e[4]==0 for e in clean)
        # Fake DMA output *tokens*, never actual addresses; failing provider
        # may leave prior output state just as the old backend does.
        changed=[(p,o,n,100+i,orig-i if distinct else dl) for i,(p,o,n,da,dl) in enumerate(clean)]
        if outcome=='fail':return 'ENOMEM',changed,state,[('first',clean)]
        return 0,changed,(1,requested,orig),[('first',clean)]
    empty=(0,3,len(initial))
    for separate in (False,True):
        for dir in (0,1,2):
            err,live,state,trace=first_or_repeat(initial,empty,dir,separate)
            assert err==0 and state==(1,dir,3) and trace==[('first',initial)];ncases+=1
            assert first_or_repeat(live,state,dir,separate)==(0,live,(2,dir,3),[]);ncases+=1
            for other in (x for x in (0,1,2) if x!=dir):
                assert first_or_repeat(live,state,other,separate)==('EBUSY',live,state,[]);ncases+=1
            assert first_or_repeat(live,state,3,separate)==('EINVAL',live,state,[]);ncases+=1
            assert first_or_repeat(live,(0xffffffff,dir,3),dir,separate)==('EOVERFLOW',live,(0xffffffff,dir,3),[]);ncases+=1
            # Last genuine unmap may leave previous provider output tokens.
            err,remapped,st,trace=first_or_repeat(live,empty,dir,separate)
            assert err==0 and st==state and trace==[('first',initial)] and inputs(remapped)==inputs(initial);ncases+=1
            err,dirty,st,trace=first_or_repeat(live,empty,dir,separate,'fail')
            assert err=='ENOMEM' and st==empty and trace==[('first',initial)];ncases+=1
            err,retry,st,trace=first_or_repeat(dirty,empty,dir,separate)
            assert err==0 and st==state and trace==[('first',initial)] and inputs(retry)==inputs(initial);ncases+=1
        # CONFIG_NEED_SG_DMA_LENGTH=n: the length macro aliases the original
        # length, therefore *never* clear it. Test nonuniform page fields too.
        special=[(71,11,101,991,23),(84,29,632,992,31)]
        result=clear_outputs(special,separate)
        assert inputs(result)==inputs(special) and all(e[3]==0 for e in result)
        assert [e[4] for e in result]==([0,0] if separate else [23,31]);ncases+=1
    print(f'PASS: {len(checks)} source contracts; {ncases} scalar first/repeat/unmap/remap/failure/direction cases; no real operation')

if __name__=='__main__':main()
