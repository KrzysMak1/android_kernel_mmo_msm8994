#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Neutral source/scalar check of ION pool error ownership; no ION operations."""
from pathlib import Path
import itertools, re, subprocess, sys
ROOT = Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
def read(p): return (ROOT/p).read_text()
def blob(sha): return subprocess.check_output(['git','-C',str(ROOT),'cat-file','blob',sha],text=True)
def fn(s,n):
 m = re.search(r'^[A-Za-z_][\w \t*]*?\b'+n+r'\([^;{}]*\)\s*\n\{',s,re.M)
 assert m,n
 return s[m.start():s.index('\n}',m.end())+2]
def cp(s): return re.sub(r'\s+','',re.sub(r'/\*.*?\*/','',s,flags=re.S))
src=read('drivers/staging/android/ion/ion_system_heap.c')
old=blob('144c3294959e572b74ca76ebf791a6766937fd3c')
# Complete exact projections of affected functions, with only the intended
# error-path changes. Unrelated later changes elsewhere need not fail this test.
helpers=('free_buffer_page','ion_system_heap_allocate','ion_system_heap_free')
current={n:fn(src,n) for n in helpers}; expected={n:fn(old,n) for n in helpers}
def rep(n,a,b):
 assert expected[n].count(a)==1,(n,a)
 expected[n]=expected[n].replace(a,b)
rep(helpers[0],'unsigned int order)','unsigned int order, bool bypass_pool)')
rep(helpers[0],'if (!(buffer->private_flags & ION_PRIV_FLAG_SHRINKER_FREE)) {','if (!bypass_pool &&\n\t    !(buffer->private_flags & ION_PRIV_FLAG_SHRINKER_FREE)) {')
rep(helpers[1],'sg_sync = table_sync.sgl;','sg_sync = nents_sync ? table_sync.sgl : NULL;')
rep(helpers[1],'\tbuffer->flags |= ION_PRIV_FLAG_SHRINKER_FREE;\n\n','')
rep(helpers[1],'get_order(sg->length));','get_order(sg->length), true);')
rep(helpers[1],'&pages, list) {\n\t\tfree_buffer_page(sys_heap, buffer, info->page, info->order);','&pages, list) {\n\t\tfree_buffer_page(sys_heap, buffer, info->page, info->order, true);')
rep(helpers[1],'&pages_from_pool, list) {\n\t\tfree_buffer_page(sys_heap, buffer, info->page, info->order);','&pages_from_pool, list) {\n\t\tfree_buffer_page(sys_heap, buffer, info->page, info->order, false);')
rep(helpers[2],'\tLIST_HEAD(pages);\n','\tLIST_HEAD(pages);\n\tbool zero_failed = false;\n')
rep(helpers[2],'\t\tmsm_ion_heap_buffer_zero(buffer);','\t\tzero_failed = msm_ion_heap_buffer_zero(buffer) != 0;')
rep(helpers[2],'get_order(sg->length));','get_order(sg->length), zero_failed);')
# Actual field and ownership dependencies, same in normal and optional C2.
ion=read('drivers/staging/android/ion/ion.c'); pool=read('drivers/staging/android/ion/ion_page_pool.c'); heap=read('drivers/staging/android/ion/ion_heap.c'); msm=read('drivers/staging/android/ion/msm/msm_ion.c')
alloc=cp(current[helpers[1]]); free=cp(current[helpers[2]]); helper=cp(current[helpers[0]])
fails=0
def check(n,yes):
 global fails
 print(('PASS ' if yes else 'FAIL ')+n); fails+=not yes
for n in helpers: check('exact-source-function:'+n,current[n]==expected[n])
bypass_guard='if(!bypass_pool&&!(buffer->private_flags&ION_PRIV_FLAG_SHRINKER_FREE)){' in helper
batch_bypass='free_buffer_page(sys_heap,buffer,sg_page(sg),get_order(sg->length),true);' in alloc
fresh_bypass=bool(re.search(r'list_for_each_entry_safe\(info,tmp_info,&pages,list\)\{free_buffer_page\(sys_heap,buffer,info->page,info->order,true\);',alloc))
pool_bypass=bool(re.search(r'list_for_each_entry_safe\(info,tmp_info,&pages_from_pool,list\)\{free_buffer_page\(sys_heap,buffer,info->page,info->order,true\);',alloc))
pool_return=bool(re.search(r'list_for_each_entry_safe\(info,tmp_info,&pages_from_pool,list\)\{free_buffer_page\(sys_heap,buffer,info->page,info->order,false\);',alloc))
flag_corrupt='buffer->flags|=ION_PRIV_FLAG_SHRINKER_FREE;' in alloc
retry_private_mutation='buffer->private_flags|=ION_PRIV_FLAG_SHRINKER_FREE;' in alloc
terminal_records='if(!(buffer->private_flags&ION_PRIV_FLAG_SHRINKER_FREE))zero_failed=msm_ion_heap_buffer_zero(buffer)!=0;' in free
terminal_bypass='free_buffer_page(sys_heap,buffer,sg_page(sg),get_order(sg->length),zero_failed);' in free
check('one-genuine-buddy-branch-keeps-original-pool-class', bypass_guard and 'boolcached=ion_buffer_cached(buffer);' in helper and 'ion_page_pool_free(pool,page);}else{__free_pages(page,order);' in helper)
check('fresh-premerge-errors-bypass-and-untouched-pool-return', fresh_bypass and pool_return and not pool_bypass)
check('failed-merged-zero-bypasses-without-mutation',batch_bypass and not flag_corrupt and not re.search(r'buffer->(?:flags|private_flags)\s*(?:\|=|&=|=)',current[helpers[1]]))
check('terminal-real-zero-result-and-existing-shrinker-skip',terminal_records and terminal_bypass and 'boolzero_failed=false;' in free and not re.search(r'buffer->(?:flags|private_flags)\s*(?:\|=|&=|=)',current[helpers[2]]))
check('absent-sync-table-not-read', 'sg_sync=nents_sync?table_sync.sgl:NULL;' in alloc and 'if(nents_sync){ret=sg_alloc_table(&table_sync,nents_sync,GFP_KERNEL);if(ret)gotoerr_free_sg;}' in alloc)
check('actual-distinct-pool-origin-and-orders', 'boolcached=ion_buffer_cached(buffer);' in cp(fn(src,'alloc_buffer_page')) and 'info->from_pool=from_pool;' in cp(fn(src,'alloc_largest_available')) and 'if(info->from_pool){list_add_tail(&info->list,&pages_from_pool);}else{list_add_tail(&info->list,&pages);data.size+=sz;++nents_sync;}' in alloc)
gfp_macro=re.search(r'^#define GFP_HIGHUSER\b[^\n]*(?:\\\n[^\n]*)*',read('include/linux/gfp.h'),re.M)
# The actual selected pool flags and underlying GFP_HIGHUSER macro do not ask
# for ZERO. The page-pool allocator itself explicitly masks that bit.
check('actual-fresh-buddy-not-yet-zeroed', bool(gfp_macro and '__GFP_ZERO' not in gfp_macro[0]) and 'staticgfp_thigh_order_gfp_flags=(GFP_HIGHUSER|__GFP_NOWARN|__GFP_NO_KSWAPD|__GFP_NORETRY)&~__GFP_WAIT;' in cp(src) and 'staticgfp_tlow_order_gfp_flags=(GFP_HIGHUSER|__GFP_NOWARN);' in cp(src) and 'alloc_pages(pool->gfp_mask&~__GFP_ZERO,pool->order)' in cp(fn(pool,'ion_page_pool_alloc_pages')) and '__GFP_ZERO' not in cp(fn(src,'ion_system_heap_create_pools')) and 'if(!page){page=ion_page_pool_alloc_pages(pool);*from_pool=false;}' in cp(fn(pool,'ion_page_pool_alloc')))
check('one-owner-primary-sg-transfer-vector-alias', 'sg_set_page(sg,page,(1<<info->order)*PAGE_SIZE,0);' in cp(fn(src,'process_info')) and 'list_del(&info->list);kfree(info);returni;' in cp(fn(src,'process_info')) and 'sg_assign_page(sg,page);sg->offset=offset;sg->length=len;' in cp(read('include/linux/scatterlist.h')))
check('actual-existing-success-zero-sync-publication', 'ret=msm_ion_heap_pages_zero(data.pages,data.size>>PAGE_SHIFT);if(ret){pr_err("Unabletozeropages\\n");gotoerr_free_sg2;}if(nents_sync)dma_sync_sg_for_device(NULL,table_sync.sgl,table_sync.nents,DMA_BIDIRECTIONAL);buffer->priv_virt=table;' in alloc)
check('actual-sg-metadata-unwind', 'if(unlikely(ret))__sg_free_table(table,SG_MAX_SINGLE_ALLOC,sg_kfree);' in cp(fn(read('lib/scatterlist.c'),'sg_alloc_table')) and 'err_free_sg:sg_free_table(table);err1:kfree(table);err_free_data_pages:msm_ion_heap_free_pages_mem(&data);err:' in alloc)
check('same-descriptor-deferred-drain-and-retry', 'ret=heap->ops->allocate(heap,buffer,len,align,flags);if(ret){if(!(heap->flags&ION_HEAP_FLAG_DEFER_FREE))gotoerr2;ion_heap_freelist_drain(heap,0);ret=heap->ops->allocate(heap,buffer,len,align,flags);if(ret)gotoerr2;}' in cp(fn(ion,'ion_buffer_create')))
check('real-shrinker-private-field-and-final-free', 'if(skip_pools)buffer->private_flags|=ION_PRIV_FLAG_SHRINKER_FREE;' in cp(fn(heap,'_ion_heap_freelist_drain')) and 'if(heap->flags&ION_HEAP_FLAG_DEFER_FREE)ion_heap_freelist_add(heap,buffer);elseion_buffer_destroy(buffer);' in cp(fn(ion,'_ion_buffer_destroy')))
check('actual-zero-helper-real-error-propagation', 'if(msm_ion_heap_alloc_pages_mem(&pages_mem))return-ENOMEM;' in cp(fn(msm,'msm_ion_heap_buffer_zero')) and 'ret=msm_ion_heap_pages_zero(pages_mem.pages,npages);' in cp(fn(msm,'msm_ion_heap_buffer_zero')) and 'msm_ion_heap_free_pages_mem(&pages_mem);returnret;' in cp(fn(msm,'msm_ion_heap_buffer_zero')))
check('distinct-public-and-private-fields-bits', 'unsignedlongflags;unsignedlongprivate_flags;' in cp(read('drivers/staging/android/ion/ion_priv.h')) and '#defineION_PRIV_FLAG_SHRINKER_FREE(1<<0)' in cp(read('drivers/staging/android/ion/ion_priv.h')) and '#defineION_FLAG_CACHED1' in cp(read('drivers/staging/android/uapi/ion.h')))
# Pure integer symbolic disposition only: fresh=0, pooled=1; each entry has
# origin and order tags (not actual pages). Model exact source guard/results.
# Destinations are labels, never operations. Check every position once and
# verify cached/uncached selection and same-descriptor retry flags.
def dest(cached,private,bypass,order):
 return ('buddy',order) if private or (bypass_guard and bypass) else ('pool',cached,order)
count=0;bad=0; first=None
for n in (1,2,3):
 for records in itertools.product(itertools.product((0,1),(0,4,8,9)),repeat=n):
  for cached,private,stage in itertools.product((0,1),(0,1),('initial','vector','primary','sync','merged_zero','terminal_ok','terminal_error','shrinker')):
   # Existing allocation private flag initially zero; include terminal shrinker
   # scenarios but do not assume a fabricated shrinker allocation state.
   if private and stage in ('initial','vector','primary','sync','merged_zero'): continue
   if stage=='shrinker' and not private: continue
   count+=1
   current_cached=cached | (flag_corrupt and stage=='merged_zero')
   current_private=private | (retry_private_mutation and stage=='merged_zero')
   got=[];wanted=[]
   for origin,order in records:
    if stage in ('initial','vector','primary','sync'):
     bypass=fresh_bypass if origin==0 else pool_bypass
     want=origin==0
    elif stage=='merged_zero': bypass=batch_bypass;want=True
    elif stage=='terminal_error': bypass=terminal_records and terminal_bypass and not private;want=True
    else: bypass=False;want=bool(private)
    got.append(dest(current_cached,current_private,bypass,order))
    wanted.append(('buddy',order) if want else ('pool',cached,order))
   # Same descriptor retry must retain its original public/private tags.
   if got!=wanted or current_cached!=cached or current_private!=private:
    bad+=1
    if first is None: first=(records,cached,private,stage,got,wanted)
check('symbolic-disposition-and-retry-ownership',bad==0)
print(f'{count} neutral scalar cases; {bad} mismatches. No actual allocation, zeroing, buffer data, mapping, IO or device operations.')
if first: print('First mismatched symbolic state:',first)
print(f'{fails} failed source/ledger clauses')
sys.exit(bool(fails))
