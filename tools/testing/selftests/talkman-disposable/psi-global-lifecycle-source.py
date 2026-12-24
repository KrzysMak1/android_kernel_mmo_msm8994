#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Neutral source and abstract ownership order checks; no PSI/process/worker operations."""
from pathlib import Path
from psi_kernfs_waitqueue_projection import normalize_waitqueue_read
from psi_window_arithmetic_projection import normalize_arithmetic_source
import itertools,re,subprocess,sys
ROOT=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
def read(p): return normalize_waitqueue_read(p,(ROOT/p).read_text())
def blob(sha): return subprocess.check_output(['git','-C',str(ROOT),'cat-file','blob',sha],text=True)
def fn(s,n):
 m=re.search(r'^[A-Za-z_][\w \t*]*?\b'+n+r'\([^;{}]*\)\s*\n\{',s,re.M)
 assert m,n
 return s[m.start():s.index('\n}',m.end())+2]
def cp(s): return re.sub(r'\s+','',re.sub(r'/\*.*?\*/','',s,flags=re.S))
src=read('kernel/sched/psi.c'); old=blob('76e6313c77376fcbc58481ae425cfe41bd2c59b6')
src=normalize_arithmetic_source(src)
hdr=read('include/linux/psi_types.h'); oldhdr=blob('0023052eab23f8e9a7b68fbb49245417b4a297b4')
# Exact inverse projection of the later private trigger baseline fix.
# Retain every original lifecycle assertion on the normalized source; the
# separate baseline fixture checks the complete raw forward projection.
if 'window_initialized' in src or 'window_initialized' in hdr:
 baseline_field='\t/* True after the first actual polling sample sets the baseline. */\n\tbool window_initialized;\n\n'
 assert hdr.count(baseline_field)==1
 hdr=hdr.replace(baseline_field,'',1)
 baseline_create='\twindow_reset(&t->win, 0, 0, 0);\n'
 baseline_init=('\tlist_for_each_entry(t, &group->triggers, node)\n'
                '\t\twindow_reset(&t->win, now,\n'
                '\t\t\t\tgroup->total[PSI_POLL][t->state], 0);\n')
 baseline_helper="""static void init_pending_triggers(struct psi_group *group, u64 now)
{
\tstruct psi_trigger *t;

\t/* Newly added triggers form a prefix at the head of the list. */
\tlist_for_each_entry(t, &group->triggers, node) {
\t\tif (t->window_initialized)
\t\t\tbreak;
\t\twindow_reset(&t->win, now,
\t\t\t\tgroup->total[PSI_POLL][t->state], 0);
\t\tt->window_initialized = true;
\t}
}

"""
 baseline_update_anchor='static u64 update_triggers(struct psi_group *group, u64 now)'
 baseline_worker='\tif (now >= group->polling_next_update)\n'
 for a,b in ((baseline_create+'\tt->window_initialized = false;\n',baseline_create),
              (baseline_init.replace('node)\n','node) {\n',1)+'\t\tt->window_initialized = true;\n\t}\n',baseline_init),
              (baseline_helper+baseline_update_anchor,baseline_update_anchor),
              ('\tinit_pending_triggers(group, now);\n\n'+baseline_worker,baseline_worker)):
  assert src.count(a)==1
  src=src.replace(a,b,1)
names=('group_init','psi_trigger_create','psi_trigger_destroy')
current={n:fn(src,n) for n in names}; expected={n:fn(old,n) for n in names}
def rep(n,a,b):
 assert expected[n].count(a)==1,(n,a)
 expected[n]=expected[n].replace(a,b)
for n in names[1:]:
 rep(n,'\tmutex_lock(&group->trigger_lock);','\tmutex_lock(&psi_trigger_lifecycle_lock);\n\tmutex_lock(&group->trigger_lock);')
rep(names[1],'\t\t\tmutex_unlock(&group->trigger_lock);\n\t\t\treturn ERR_CAST(kworker);','\t\t\tmutex_unlock(&group->trigger_lock);\n\t\t\tmutex_unlock(&psi_trigger_lifecycle_lock);\n\t\t\treturn ERR_CAST(kworker);')
rep(names[1],'\tmutex_unlock(&group->trigger_lock);\n\n\treturn t;','\tmutex_unlock(&group->trigger_lock);\n\tmutex_unlock(&psi_trigger_lifecycle_lock);\n\n\treturn t;')
rep(names[2],'\tkfree(t);\n}','\tkfree(t);\n\tmutex_unlock(&psi_trigger_lifecycle_lock);\n}')
# Static private source-only mutex, deliberately outside every group ABI.
declaration=("/*\n * Serialize slow trigger operations across groups so shared poll work\n"
             " * cannot be reinitialized until the retiring worker is gone.\n"
             " * The worker and scheduler paths never acquire this mutex.\n"
             " */\nstatic DEFINE_MUTEX(psi_trigger_lifecycle_lock);\n\n")
anchor='static void psi_avgs_work(struct work_struct *work);'

I,C,D=(cp(current[n]) for n in names)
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
for n in names: check('exact-source-function:'+n,current[n]==expected[n])
check('original-psi-group-and-cgroup-embedded-ABI-header',hdr==oldhdr)
static_gate=src.count(declaration)==1 and src.count(declaration+anchor)==1 and src.count('DEFINE_MUTEX(psi_trigger_lifecycle_lock)')==1
check('exactly-one-static-file-scope-lifecycle-mutex',static_gate)
check('original-group-init-no-added-layout-or-lock',current['group_init']==fn(old,'group_init') and 'psi_trigger_lifecycle_lock' not in I and 'group_init(&psi_system);' in cp(fn(src,'psi_init')) and 'group_init(&cgroup->psi);' in cp(fn(src,'psi_cgroup_alloc')))

cl='mutex_lock(&psi_trigger_lifecycle_lock);'; cu='mutex_unlock(&psi_trigger_lifecycle_lock);'; tl='mutex_lock(&group->trigger_lock);'; tu='mutex_unlock(&group->trigger_lock);'
Cgate=ordered(C,'init_waitqueue_head(&t->event_wait);',cl,tl,'if(!rcu_access_pointer(group->poll_kworker)){','kthread_init_delayed_work(&group->poll_work,psi_poll_work);','rcu_assign_pointer(group->poll_kworker,kworker);','list_add(&t->node,&group->triggers);',tu,cu,'returnt;')
Cfail=ordered(C,cl,tl,'if(IS_ERR(kworker)){','kfree(t);',tu,cu,'returnERR_CAST(kworker);') and C.count(cl)==1 and C.count(cu)==2
Dgate=ordered(D,'wake_up_interruptible(&t->event_wait);',cl,tl,'rcu_assign_pointer(group->poll_kworker,NULL);',tu,'synchronize_rcu();','kthread_cancel_delayed_work_sync(&group->poll_work);','atomic_set(&group->poll_scheduled,0);','kthread_destroy_worker(kworker_to_destroy);','kfree(t);',cu) and D.count(cl)==D.count(cu)==1
check('one-slow-create-lock-through-publication',Cgate)
check('actual-worker-create-failure-unlocks-both-and-original-errno',Cfail)
check('destroy-keeps-outer-lock-until-retired-releases-trigger-before-wait',Dgate)
# All source except the two slow functions and one static declaration stays exact.
def opaque(s):
 for n in names: s=s.replace(fn(s,n),n,1)
 return s.replace(declaration,'',1)
check('all-other-PSI-source-byte-identical',opaque(src)==opaque(old))
for n in ('psi_schedule_poll_work','psi_poll_work','psi_task_change','psi_memstall_tick','psi_memstall_enter','psi_memstall_leave','psi_trigger_poll','psi_write','window_update','init_triggers','update_triggers','psi_cgroup_alloc','psi_cgroup_free'):
 check('unchanged:'+n,fn(src,n)==fn(old,n) and 'psi_trigger_lifecycle_lock' not in fn(src,n))
kh=cp(read('include/linux/kthread.h')); kc=cp(read('kernel/kthread.c')); cg=cp(read('kernel/cgroup.c'))
check('genuine-shared-work-reinit-and-owner-contract','memset((work),0,sizeof(structkthread_work));' in kh and 'kthread_init_work(&(dwork)->work,(fn));' in kh and 'WARN_ON_ONCE(work->worker&&work->worker!=worker);' in kc and 'return__kthread_cancel_work_sync(&dwork->work,true);' in kc)
check('existing-cgroup-ref-and-unlock-before-create',ordered(cg,'cgrp=cgroup_kn_lock_live(of->kn,false);','cgroup_get(cgrp);','cgroup_kn_unlock(of->kn);','new=psi_trigger_create(&cgrp->psi,buf,nbytes,res);','smp_store_release(&of->priv,new);','cgroup_put(cgrp);'))
check('existing-system-file-one-trigger-and-release',ordered(cp(fn(src,'psi_write')),'mutex_lock(&seq->lock);','if(seq->private){','new=psi_trigger_create(&psi_system,buf,nbytes,res);','smp_store_release(&seq->private,new);','mutex_unlock(&seq->lock);') and 'psi_trigger_destroy(seq->private);' in cp(fn(src,'psi_fop_release')))
# Pure symbolic membership and ownership ordering. Labels are integers/strings
# only. Initially one real-existing trigger is abstracted as count=1 and
# worker=A. C enters existing trigger_lock, may create B if worker absent;
# D removes original trigger, unpublishes A if last, then retires A outside
# trigger_lock. Static lifecycle lock confines C and D globally. No actual threads,
# timers, allocators, process, PSI reads/writes or waitqueues are exercised.
life=Cgate and Cfail and Dgate and static_gate and hdr==oldhdr
cs=('C_enter','C_lock','C_add','C_unlock','C_exit')
ds=('D_enter','D_lock','D_remove','D_unlock','D_grace','D_cancel','D_retire','D_exit')
def traces():
 for pos in itertools.combinations(range(len(cs)+len(ds)),len(cs)):
  pos=set(pos); c=iter(cs); d=iter(ds)
  yield tuple(next(c) if i in pos else next(d) for i in range(len(cs)+len(ds)))
def evaluate(order,serialize,worker_ok):
 lock=None; outer=None; count=1; published='A'; old_work_live=False; overlap=False; created=False; new_worker=False; retired=False
 for step in order:
  who=step[0]
  if step.endswith('_enter') and serialize:
   if outer is not None: return None
   outer=who
  if step.endswith('_lock'):
   if lock is not None: return None
   lock=who
  if step=='C_add':
   assert lock=='C'
   if published is None:
    if worker_ok:
     overlap|=old_work_live
     published='B'; new_worker=True; count+=1; created=True
   else: count+=1; created=True
  if step=='D_remove':
   assert lock=='D'; count-=1
   if count==0:
    assert published=='A'; published=None; old_work_live=True
  if step.endswith('_unlock'):
   assert lock==who; lock=None
  if step=='D_cancel' and old_work_live:
   overlap|=(published=='B')
  if step=='D_retire' and old_work_live:
   retired=True; old_work_live=False
  if step.endswith('_exit') and serialize:
   assert outer==who; outer=None
 assert count==int(created) and (published is not None)==created and not old_work_live
 assert not (new_worker and not worker_ok)
 return overlap,new_worker,retired,created
old_n=old_bad=new_n=new_bad=0
for worker_ok in (False,True):
 for order in traces():
  old_result=evaluate(order,False,worker_ok)
  if old_result is not None: old_n+=1; old_bad+=old_result[0]
  result=evaluate(order,life,worker_ok)
  if result is not None: new_n+=1; new_bad+=result[0]
assert old_bad>0
print(f'Abstract ownership orders: original admissible {old_n}, unretired ownership overlap {old_bad}; candidate admissible {new_n}, unretired ownership overlap {new_bad}; both worker-create outcomes')
check('no-old-work-reuse-before-retirement-in-admissible-orders',new_n>0 and new_bad==0)
# Distinct groups have independent existing trigger_locks, but the new slow
# lifecycle critical intervals are deliberately serialized by the one static
# mutex. Enumerate pure labels for all constructor/destructor pair types.
# Neither group shares its own poll_work with the other; the global wait is a
# conscious ABI-preservation tradeoff, not a new correctness requirement.
def cross_orders(a,b):
 for pos in itertools.combinations(range(len(a)+len(b)),len(a)):
  pos=set(pos); aa=iter(a); bb=iter(b)
  yield tuple((0,next(aa)) if i in pos else (1,next(bb)) for i in range(len(a)+len(b)))
def cross_evaluate(order,serialize):
 held=set(); overlap=False
 for group,step in order:
  if step.endswith('_enter'):
   assert group not in held
   if serialize and held: return None
   held.add(group); overlap|=len(held)>1
  elif step.endswith('_exit'):
   assert group in held
   held.remove(group)
 assert not held
 return overlap
old_cross=old_overlap=new_cross=new_overlap=0
for a,b in itertools.product((cs,ds),repeat=2):
 for order in cross_orders(a,b):
  old_result=cross_evaluate(order,False)
  assert old_result is not None
  old_cross+=1; old_overlap+=old_result
  result=cross_evaluate(order,life)
  if result is not None: new_cross+=1; new_overlap+=result
assert old_overlap>0
print(f'Abstract distinct-group slow intervals: original admissible {old_cross}, overlapping {old_overlap}; candidate admissible {new_cross}, overlapping {new_overlap}; all create/destroy pair types')
check('single-static-mutex-serializes-distinct-group-slow-intervals-only',new_cross==8 and new_overlap==0)
print(f'Source and neutral ownership invariants: {checks-fails}/{checks}')
raise SystemExit(bool(fails or new_bad or new_overlap))
