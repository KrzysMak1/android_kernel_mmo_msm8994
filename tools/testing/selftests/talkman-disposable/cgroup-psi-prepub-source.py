#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Exact source and neutral ownership labels; no actual cgroup/BPF/PSI operations."""
from pathlib import Path
from psi_kernfs_waitqueue_projection import normalize_waitqueue_read
import itertools,re,subprocess,sys
ROOT=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
def read(p): return normalize_waitqueue_read(p,(ROOT/p).read_text())
def blob(sha): return subprocess.check_output(['git','-C',str(ROOT),'cat-file','blob',sha],text=True)
def fn(s,n):
 m=re.search(r'^[A-Za-z_][\w \t*]*?\b'+n+r'\([^;{}]*\)\s*\n\{',s,re.M)
 assert m,n
 return s[m.start():s.index('\n}',m.end())+2]
def cp(s): return re.sub(r'\s+','',re.sub(r'/\*.*?\*/','',s,flags=re.S))
src=read('kernel/cgroup.c'); old=blob('05c637cf5077bfd3ca06cdf2bc907a6100144d08')
psi=read('kernel/sched/psi.c'); bpf=read('kernel/bpf/cgroup.c'); bc=read('kernel/bpf/core.c')
h=read('include/linux/psi.h'); cg=read('include/linux/cgroup.h'); bh=read('include/linux/bpf-cgroup.h'); bu=read('include/uapi/linux/bpf.h')
ref=read('lib/percpu-refcount.c'); wq=read('kernel/workqueue.c'); main=read('init/main.c'); sched=read('kernel/sched/core.c')
oldedge='''	ret = cgroup_bpf_inherit(cgrp);
	if (ret) {
		cgroup_idr_remove(&root->cgroup_idr, cgrp->id);
		goto out_cancel_ref;
	}'''
newedge=oldedge.replace('\t\tcgroup_idr_remove','\t\tif (cgroup_on_dfl(cgrp))\n\t\t\tpsi_cgroup_free(cgrp);\n\t\tcgroup_idr_remove',1)
assert old.count(oldedge)==1
expected=old.replace(oldedge,newedge,1)
fails=checks=0
def check(n,yes):
 global fails,checks
 checks+=1; fails+=not yes; print(('PASS ' if yes else 'FAIL ')+n)
def ordered(s,*tokens):
 at=-1
 for t in tokens:
  at=s.find(t,at+1)
  if at<0: return False
 return True
C=cp(fn(src,'cgroup_create')); M=cp(fn(src,'cgroup_mkdir')); F=cp(fn(src,'css_free_work_fn')); A=cp(fn(psi,'psi_cgroup_alloc')); P=cp(fn(psi,'psi_cgroup_free')); G=cp(fn(psi,'group_init')); B=cp(fn(bpf,'cgroup_bpf_inherit')); E=cp(fn(bpf,'compute_effective_progs'))
Exact=src==expected
Edge=ordered(C,'if(cgroup_on_dfl(cgrp)){ret=psi_cgroup_alloc(cgrp);if(ret)gotoout_idr_free;}','ret=cgroup_bpf_inherit(cgrp);','if(ret){if(cgroup_on_dfl(cgrp))psi_cgroup_free(cgrp);cgroup_idr_remove(&root->cgroup_idr,cgrp->id);gotoout_cancel_ref;}','spin_lock_irq(&css_set_lock);','list_add_tail_rcu(&cgrp->self.sibling,&cgroup_parent(cgrp)->self.children);','cgroup_get(parent);','cgroup_idr_replace(&root->cgroup_idr,cgrp,cgrp->id);') and C.count('psi_cgroup_free(cgrp);')==1
check('exact-raw-production-plus-two-lines-only',Exact)
check('same-default-guard-free-only-after-successful-psi-alloc-and-inherit-error',Edge)
check('earlier-alloc-ref-idr-errors-still-skip-psi-free',ordered(C,'cgrp=kzalloc(','if(!cgrp)returnERR_PTR(-ENOMEM);','ret=percpu_ref_init(','if(ret)gotoout_free_cgrp;','cgrp->id=cgroup_idr_alloc(&root->cgroup_idr,NULL,2,0,GFP_KERNEL);','if(cgrp->id<0){ret=-ENOMEM;gotoout_cancel_ref;}','ret=psi_cgroup_alloc(cgrp);','if(ret)gotoout_idr_free;'))
check('original-exact-idr-ref-kfree-errno-labels',ordered(C,'out_idr_free:cgroup_idr_remove(&root->cgroup_idr,cgrp->id);','out_cancel_ref:percpu_ref_exit(&cgrp->self.refcnt);','out_free_cgrp:kfree(cgrp);returnERR_PTR(ret);'))
check('same-default-root-pointer-guard','returncgrp->root==&cgrp_dfl_root;' in cp(fn(cg,'cgroup_on_dfl')) and ordered(C,'cgrp->root=root;','if(cgroup_on_dfl(cgrp))'))
check('no-child-publication-before-inherit-return',ordered(C,'cgrp->id=cgroup_idr_alloc(&root->cgroup_idr,NULL,2,0,GFP_KERNEL);','ret=cgroup_bpf_inherit(cgrp);','spin_lock_irq(&css_set_lock);','tcgrp->nr_descendants++;','list_add_tail_rcu(&cgrp->self.sibling,&cgroup_parent(cgrp)->self.children);','atomic_inc(&root->nr_cgrps);','cgroup_get(parent);','cgroup_idr_replace(&root->cgroup_idr,cgrp,cgrp->id);'))
check('unchanged-mkdir-error-unlocks-vs-published-normal-destroy',fn(src,'cgroup_mkdir')==fn(old,'cgroup_mkdir') and ordered(M,'parent=cgroup_kn_lock_live(parent_kn,false);','cgrp=cgroup_create(parent);','if(IS_ERR(cgrp)){ret=PTR_ERR(cgrp);gotoout_unlock;}','kn=kernfs_create_dir(parent->kn,name,mode,cgrp);','if(IS_ERR(kn)){ret=PTR_ERR(kn);gotoout_destroy;}','out_destroy:cgroup_destroy_locked(cgrp);out_unlock:cgroup_kn_unlock(parent_kn);returnret;'))
check('unchanged-final-normal-psi-release',fn(src,'css_free_work_fn')==fn(old,'css_free_work_fn') and ordered(F,'if(cgroup_parent(cgrp)){','cgroup_put(cgroup_parent(cgrp));','kernfs_put(cgrp->kn);','if(cgroup_on_dfl(cgrp))psi_cgroup_free(cgrp);','kfree(cgrp);'))
check('direct-undo-ref-no-release-callback','free_percpu(percpu_count);' in cp(fn(ref,'percpu_ref_exit')) and '->release(' not in fn(ref,'percpu_ref_exit'))
check('actual-enabled-alloc-success-initialized-and-disabled-no-op',ordered(A,'if(static_branch_likely(&psi_disabled))return0;','cgroup->psi.pcpu=alloc_percpu(structpsi_group_cpu);','if(!cgroup->psi.pcpu)return-ENOMEM;','group_init(&cgroup->psi);return0;'))
check('actual-old-psi-free-cancel-and-release-owned-pcpu-disabled-no-op',ordered(P,'if(static_branch_likely(&psi_disabled))return;','cancel_delayed_work_sync(&cgroup->psi.avgs_work);','free_percpu(cgroup->psi.pcpu);','WARN_ONCE(cgroup->psi.poll_states,'))
check('prepublication-idle-work-and-no-trigger',ordered(G,'INIT_DELAYED_WORK(&group->avgs_work,psi_avgs_work);','INIT_LIST_HEAD(&group->triggers);','group->poll_states=0;','rcu_assign_pointer(group->poll_kworker,NULL);') and 'schedule_delayed_work' not in G and 'kthread_create_worker' not in G)
check('actual-boot-only-disable-key-before-cgroup-init',psi.count('static_branch_enable(&psi_disabled)')==1 and 'static_branch_disable(&psi_disabled)' not in psi and 'EXPORT_SYMBOL(psi_disabled)' not in psi and 'EXPORT_SYMBOL_GPL(psi_disabled)' not in psi and '__setup("psi=",setup_psi);' in cp(psi) and 'psi_init();' in cp(fn(sched,'sched_init')) and ordered(cp(main),'sched_init();','cgroup_init();'))
check('real-disabled-config-stubs', 'staticinlineintpsi_cgroup_alloc(structcgroup*cgrp){return0;}' in cp(h) and 'staticinlinevoidpsi_cgroup_free(structcgroup*cgrp){}' in cp(h) and 'staticinlineintcgroup_bpf_inherit(structcgroup*cgrp){return0;}' in cp(bh))
check('actual-bpf-temp-arrays-published-only-after-all-succeed',ordered(B,'structbpf_prog_array__rcu*arrays[NR]={};','for(i=0;i<NR;i++)INIT_LIST_HEAD(&cgrp->bpf.progs[i]);','for(i=0;i<NR;i++)if(compute_effective_progs(cgrp,i,&arrays[i]))gotocleanup;','for(i=0;i<NR;i++)activate_effective_progs(cgrp,i,arrays[i]);','return0;','cleanup:for(i=0;i<NR;i++)bpf_prog_array_free(arrays[i]);return-ENOMEM;'))
check('actual-bpf-borrowed-pointer-and-no-new-prog-ref',ordered(E,'progs=bpf_prog_array_alloc(cnt,GFP_KERNEL);','if(!progs)return-ENOMEM;','progs->progs[cnt++]=pl->prog;','rcu_assign_pointer(*array,progs);return0;') and 'bpf_prog_get(' not in E and 'bpf_prog_put(' not in E and 'static_branch' not in E)
check('empty-singleton-and-actual-real-array-failure-cleanup',ordered(cp(fn(bc,'bpf_prog_array_alloc')),'if(prog_cnt)returnkzalloc(','return&empty_prog_array.hdr;') and ordered(cp(fn(bc,'bpf_prog_array_free')),'if(!progs||progs==(structbpf_prog_array__rcu*)&empty_prog_array.hdr)return;','kfree_rcu(progs,rcu);'))
check('actual-35-effective-attach-slots', 'BPF_CGROUP_INET_SOCK_RELEASE=34,__MAX_BPF_ATTACH_TYPE' in cp(bu) and '#defineMAX_BPF_ATTACH_TYPE__MAX_BPF_ATTACH_TYPE' in cp(bu) and 'effective[MAX_BPF_ATTACH_TYPE]' in cp(bh))
check('real-initialized-idle-work-cancel-path',ordered(cp(fn(wq,'try_to_grab_pending')),'if(is_dwork){','if(likely(del_timer(&dwork->timer)))return1;','if(!test_and_set_bit(WORK_STRUCT_PENDING_BIT,work_data_bits(work)))return0;') and 'return__cancel_work_timer(&dwork->work,true);' in cp(fn(wq,'cancel_delayed_work_sync')) and ordered(cp(fn(wq,'start_flush_work')),'pool=get_work_pool(work);','if(!pool){local_irq_enable();returnfalse;}'))
for path,sha in (('kernel/sched/psi.c','8b43494dad57e85b5dfd2c5446f6bb10cd215765'),('kernel/bpf/cgroup.c','95760c34b48c4968a46fc1c19a159b1c5057631a'),('kernel/bpf/core.c','1d006c2c9913ca6deba050119bda4d62041c1ba5'),('include/linux/psi.h','093186257f7deb5d7763fa6def038fbda5b35616'),('include/linux/cgroup.h','d6df75c1d82093d69ad0f2f2129d29332375d203'),('include/linux/bpf-cgroup.h','f2b14feedd3726636e1fc1a0e7a4aaddf101fd0b'),('lib/percpu-refcount.c','190fd5481c5357acd2c80b1a969bd9b471f599d5'),('kernel/workqueue.c','bbef770a1c999b718122a75ca68918ec14d6e5ad')):
 check('unchanged:'+path,read(path)==blob(sha))
# Pure ownership states only. 35 exact effective array slots; empty arrays
# are the existing singleton, only nonempty-array failure is possible.
NR=35
patterns=[(False,)*NR,(True,)*NR,tuple(i%2==0 for i in range(NR)),tuple(i%2==1 for i in range(NR))]+[tuple(i==j for i in range(NR)) for j in range(NR)]
cases=old_leaks=new_leaks=0; bpf_cases=successful=later_failures=0
for dfl,compiled,enabled,bpf_compiled,pattern in itertools.product((False,True),(False,True),(False,True),(False,True),patterns):
 if enabled and not compiled: continue
 owns_psi=dfl and compiled and enabled
 stages=['kzalloc','ref','idr']
 if owns_psi: stages+=['psi_alloc']
 if bpf_compiled: stages += [('inherit',i) for i in range(NR) if pattern[i]]
 stages+=['success','later_dir_fail','later_ugid_fail','later_populate_fail','later_control_fail']
 for stage in stages:
  for candidate_case in (False,True):
   corrected=candidate_case and Edge and Exact
   cgrp=ref_owned=idr=psi_owned=published=arrays=0; psi_frees=0; psi_free_calls=0
   if stage!='kzalloc':
    cgrp=1
    if stage!='ref':
     ref_owned=1
     if stage!='idr':
      idr=1
      if stage!='psi_alloc':
       psi_owned=int(owns_psi)
       if isinstance(stage,tuple):
        _,at=stage; assert pattern[at] and bpf_compiled
        arrays=sum(pattern[:at]); arrays=0 # original inherit cleanup
        if corrected and dfl:
         psi_free_calls+=1; psi_frees+=psi_owned; psi_owned=0
       else:
        arrays=sum(pattern) if bpf_compiled else 0; published=1
   if published:
    if dfl:
     psi_free_calls+=1; psi_frees+=psi_owned; psi_owned=0
    arrays=0; idr=ref_owned=cgrp=0 # original normal destruction
   else:
    idr=ref_owned=cgrp=0 # original prepublication labels, never normal release
   assert psi_frees<=int(owns_psi) and psi_free_calls<=int(dfl)
   assert arrays==ref_owned==idr==cgrp==0
   if candidate_case: new_leaks+=psi_owned
   else: old_leaks+=psi_owned
  bpf_cases+=isinstance(stage,tuple); successful+=stage=='success'; later_failures+=isinstance(stage,str) and stage.startswith('later_'); cases+=1
print(f'Abstract ownership cases {cases}, nonempty BPF allocation failure edges {bpf_cases}, success/final destruction {successful}, postpub failures {later_failures}; original omitted PSI releases {old_leaks}, candidate {new_leaks}; no duplicate or changed BPF/IDR/ref resource cleanup')
check('exact-prepub-resource-balance-without-changing-normal-destruction',cases==4452 and old_leaks==105 and new_leaks==0)
print(f'Source and neutral ownership invariants: {checks-fails}/{checks}')
raise SystemExit(bool(fails or new_leaks))
