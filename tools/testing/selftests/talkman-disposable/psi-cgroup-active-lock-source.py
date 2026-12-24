#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Exact source and neutral ownership labels, no actual cgroup/PSI operations."""
from pathlib import Path
from cgroup_noop_release_projection import normalize_noop_release_read
from collections import Counter,deque
import itertools,re,subprocess,sys
ROOT=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
def read(p): return normalize_noop_release_read(p,(ROOT/p).read_text())
def blob(sha): return subprocess.check_output(['git','-C',str(ROOT),'cat-file','blob',sha],text=True)
def fn(s,n):
 m=re.search(r'^[A-Za-z_][\w \t*]*?\b'+n+r'\([^;{}]*\)\s*(?:__releases\([^\n]*\)\s*)?\n\{',s,re.M)
 return '' if not m else s[m.start():s.index('\n}',m.end())+2]
def cp(s): return re.sub(r'\s+','',re.sub(r'/\*.*?\*/','',s,flags=re.S))
def sub(s,a,b,n=1):
 assert s.count(a)==n,(a,s.count(a),n)
 return s.replace(a,b)
def ordered(s,*tokens):
 at=-1
 for token in tokens:
  at=s.find(token,at+1)
  if at<0: return False
 return True
# Exact selected public preimage and independent raw forward projection.
C='kernel/cgroup.c'
src=read(C); old=blob('aa039e0f91d6618ef345211f6e13a0a096fc189d')
oldfn=fn(old,'cgroup_pressure_write')
oldedge='''	cgrp = cgroup_kn_lock_live(of->kn, false);
	if (!cgrp)
		return -ENODEV;

	cgroup_get(cgrp);
	cgroup_kn_unlock(of->kn);
'''
newedge='''	/*
	 * Keep the active reference held by kernfs_fop_write(). Breaking
	 * it and taking cgroup_mutex under of->mutex can deadlock with
	 * kernfs drain. A writer already active may race marking the
	 * cgroup dead; drain waits for it before releasing any trigger.
	 */
	cgrp = of_css(of)->cgroup;
	if (!cgroup_tryget(cgrp))
		return -ENODEV;

	if (!(READ_ONCE(cgrp->self.flags) & CSS_ONLINE)) {
		cgroup_put(cgrp);
		return -ENODEV;
	}
'''
expected=sub(old,oldfn,sub(oldfn,oldedge,newedge))
fails=checks=0
def check(n,yes):
 global fails,checks
 checks+=1; fails+=not yes; print(('PASS ' if yes else 'FAIL ')+n)
W=cp(fn(src,'cgroup_pressure_write')); K=cp(fn(src,'cgroup_kn_lock_live')); U=cp(fn(src,'cgroup_kn_unlock')); R=cp(fn(src,'cgroup_destroy_locked'))
exact=src==expected
active=ordered(W,'poll_wait=kernfs_file_poll_wait(of);','if(!poll_wait)return-EINVAL;','cgrp=of_css(of)->cgroup;','if(!cgroup_tryget(cgrp))return-ENODEV;','if(!(READ_ONCE(cgrp->self.flags)&CSS_ONLINE)){cgroup_put(cgrp);return-ENODEV;}') and 'cgroup_kn_lock_live(' not in W and 'cgroup_kn_unlock(' not in W and 'kernfs_break_active_protection(' not in W and 'kernfs_unbreak_active_protection(' not in W and 'mutex_lock(' not in W and 'kernfs_get_active(' not in W and 'kernfs_put_active(' not in W and 'cgroup_get(' not in W
balanced=ordered(W,'if(of->priv){cgroup_put(cgrp);return-EBUSY;}','new=psi_trigger_create(&cgrp->psi,buf,nbytes,res,poll_wait);','if(IS_ERR(new)){cgroup_put(cgrp);returnPTR_ERR(new);}','smp_store_release(&of->priv,new);','cgroup_put(cgrp);','returnnbytes;') and W.count('cgroup_tryget(cgrp)')==1 and W.count('cgroup_put(cgrp);')==4
check('exact-raw-only-approved-pressure-write-change',exact)
check('keep-existing-active-ref-no-in-callback-break-or-cgroup-mutex',active)
check('real-tryget-online-snapshot-and-balanced-put-on-all-four-edges',balanced)
check('actual-existing-active-protected-base-css-helper',fn(src,'of_css')==fn(old,'of_css') and ordered(cp(fn(src,'of_css')),'cgrp=of->kn->parent->priv;','cft=of_cft(of);','if(cft->ss)returnrcu_dereference_raw(cgrp->subsys[cft->ss->id]);','elsereturn&cgrp->self;'))
check('old-generic-helper-active-break-cgroup-mutex-stays-unmodified',fn(src,'cgroup_kn_lock_live')==fn(old,'cgroup_kn_lock_live') and fn(src,'cgroup_kn_unlock')==fn(old,'cgroup_kn_unlock') and ordered(K,'if(!cgroup_tryget(cgrp))returnNULL;','kernfs_break_active_protection(kn);','if(drain_offline)cgroup_lock_and_drain_offline(cgrp);elsemutex_lock(&cgroup_mutex);','if(!cgroup_is_dead(cgrp))returncgrp;','cgroup_kn_unlock(kn);') and ordered(U,'mutex_unlock(&cgroup_mutex);','kernfs_unbreak_active_protection(kn);','cgroup_put(cgrp);'))
ff=read('fs/kernfs/file.c'); dd=read('fs/kernfs/dir.c'); psi=read('kernel/sched/psi.c'); h=read('include/linux/cgroup.h'); ref=read('include/linux/percpu-refcount.h')
check('actual-fop-write-owns-mutex-and-active-through-callback',ordered(cp(fn(ff,'kernfs_fop_write')),'mutex_lock(&of->mutex);','if(!kernfs_get_active(of->kn)){mutex_unlock(&of->mutex);len=-ENODEV;gotoout_free;}','ops=kernfs_ops(of->kn);','if(ops->write)len=ops->write(of,buf,len,*ppos);','out_unlock:kernfs_put_active(of->kn);mutex_unlock(&of->mutex);'))
check('exact-active-lifetime-and-break-not-restored-protection',ordered(cp(fn(dd,'kernfs_get_active')),'if(!atomic_inc_unless_negative(&kn->active))returnNULL;') and 'kernfs_put_active(kn);' in fn(dd,'kernfs_break_active_protection') and 'atomic_inc(&kn->active);' in fn(dd,'kernfs_unbreak_active_protection'))
check('actual-rmdir-holds-cgroup-mutex-marks-dead-removes-before-base-kill',ordered(cp(fn(src,'cgroup_rmdir')),'cgrp=cgroup_kn_lock_live(kn,false);','ret=cgroup_destroy_locked(cgrp);','cgroup_kn_unlock(kn);') and ordered(R,'lockdep_assert_held(&cgroup_mutex);','if(cgroup_is_populated(cgrp))return-EBUSY;','if(css_has_online_children(&cgrp->self))return-EBUSY;','cgrp->self.flags&=~CSS_ONLINE;','kernfs_remove(cgrp->kn);','percpu_ref_kill(&cgrp->self.refcnt);'))
check('actual-drain-waits-active-then-old-of-release-lock',ordered(cp(fn(dd,'__kernfs_remove')),'if(kernfs_active(pos))atomic_add(KN_DEACTIVATED_BIAS,&pos->active);','kernfs_drain(pos);') and ordered(cp(fn(dd,'kernfs_drain')),'mutex_unlock(&kernfs_mutex);','wait_event(root->deactivate_waitq,atomic_read(&kn->active)==KN_DEACTIVATED_BIAS);','kernfs_drain_open_files(kn);','mutex_lock(&kernfs_mutex);') and ordered(cp(fn(ff,'kernfs_drain_open_files')),'mutex_lock(&kernfs_open_file_mutex);','kernfs_release_file(kn,of);','mutex_unlock(&kernfs_open_file_mutex);') and ordered(cp(fn(ff,'kernfs_release_file')),'mutex_lock(&of->mutex);','if(!of->released){','kn->attr.ops->release(of);','of->released=true;','mutex_unlock(&of->mutex);'))
check('actual-group-init-before-base-files-activation',ordered(cp(fn(src,'cgroup_create')),'ret=psi_cgroup_alloc(cgrp);','ret=cgroup_bpf_inherit(cgrp);','list_add_tail_rcu(','cgroup_idr_replace(&root->cgroup_idr,cgrp,cgrp->id);') and ordered(cp(fn(src,'cgroup_mkdir')),'cgrp=cgroup_create(parent);','kn=kernfs_create_dir(parent->kn,name,mode,cgrp);','ret=css_populate_dir(&cgrp->self);','kernfs_activate(kn);'))
check('actual-final-self-ref-release-and-rcu-free-only-after-removal',ordered(cp(fn(src,'css_release')),'INIT_WORK(&css->destroy_work,css_release_work_fn);','queue_work(cgroup_destroy_wq,&css->destroy_work);') and ordered(cp(fn(src,'css_release_work_fn')),'mutex_lock(&cgroup_mutex);','RCU_INIT_POINTER(*(void__rcu__force**)&cgrp->kn->priv,NULL);','mutex_unlock(&cgroup_mutex);','call_rcu(&css->rcu_head,css_free_rcu_fn);') and ordered(cp(fn(src,'css_free_rcu_fn')),'INIT_WORK(&css->destroy_work,css_free_work_fn);','queue_work(cgroup_destroy_wq,&css->destroy_work);') and ordered(cp(fn(src,'css_free_work_fn')),'percpu_ref_exit(&css->refcnt);','kernfs_put(cgrp->kn);','if(cgroup_on_dfl(cgrp))psi_cgroup_free(cgrp);','kfree(cgrp);'))
check('real-nonblocking-existing-reference-operations', 'returncss_tryget(&cgrp->self);' in cp(fn(h,'cgroup_tryget')) and 'returnpercpu_ref_tryget(&css->refcnt);' in cp(fn(h,'css_tryget')) and ordered(cp(fn(ref,'percpu_ref_tryget')),'rcu_read_lock_sched();','this_cpu_inc(*percpu_count);','ret=atomic_long_inc_not_zero(&ref->count);','rcu_read_unlock_sched();','returnret;') and 'css_put(&cgrp->self);' in cp(fn(h,'cgroup_put')))
check('actual-boot-disabled-creator-returns-real-errno',ordered(cp(fn(psi,'psi_trigger_create')),'if(static_branch_likely(&psi_disabled))returnERR_PTR(-EOPNOTSUPP);','t=kmalloc(sizeof(*t),GFP_KERNEL);','init_waitqueue_head(&t->event_wait);','t->poll_wait=poll_wait?:&t->event_wait;','mutex_lock(&psi_trigger_lifecycle_lock);'))
check('existing-early-release-clears-priv-and-destroys-only-trigger',fn(src,'cgroup_pressure_release')==fn(old,'cgroup_pressure_release') and ordered(cp(fn(src,'cgroup_pressure_release')),'structpsi_trigger*t=of->priv;','smp_store_release(&of->priv,NULL);','psi_trigger_destroy(t);') and ordered(cp(fn(psi,'psi_trigger_destroy')),'wake_up_interruptible(t->poll_wait);','mutex_lock(&psi_trigger_lifecycle_lock);','mutex_unlock(&group->trigger_lock);','synchronize_rcu();','kthread_cancel_delayed_work_sync(&group->poll_work);','kthread_destroy_worker(kworker_to_destroy);','kfree(t);','mutex_unlock(&psi_trigger_lifecycle_lock);'))
for n in ('cgroup_pressure_poll','cgroup_io_pressure_write','cgroup_memory_pressure_write','cgroup_cpu_pressure_write','cgroup_add_file','cgroup_init_cftypes','cgroup_file_write','cgroup_file_release','__cgroup_procs_write','cgroup_subtree_control_write','cgroup_release_agent_write','cgroup_destroy_locked','cgroup_mkdir','cgroup_create','css_free_work_fn'):
 check('unchanged:'+n,fn(src,n)==fn(old,n) and bool(fn(src,n)))
for p,sha in (('fs/kernfs/file.c','77aa2897ac6b5ca7f10ecb29aa8b436189bd8b75'),('fs/kernfs/dir.c','f9f84834e306a21927e4536b96f6b361f830baab'),('include/linux/kernfs.h','d3062a048b9c49c8681256e435ae5f8e27d7c2f6'),('include/linux/cgroup.h','d6df75c1d82093d69ad0f2f2129d29332375d203'),('include/linux/cgroup-defs.h','8d1b35c472c5a3a783d714829f5805540d140583'),('include/linux/percpu-refcount.h','fb88dc1599a41c13bc125b145acdff4a173cdc38'),('kernel/sched/psi.c','e74eef935a6c679f0a52640dab00bad86ebbb9c3'),('kernel/kthread.c','62c33b18e4abd5ac7617eb2c90c1a013f162536d'),('kernel/fork.c','01539543dedd5dbc2d7e98eb80324adbe6e251eb')):
 check('unchanged:'+p,read(p)==blob(sha))

# Earlier #86-90 assertions remain exact. Only two recognized routing
# additions to #90 fixture and inverse helper; its raw forward assertion
# still checks #90, this test checks the new raw forward source.
base='tools/testing/selftests/talkman-disposable/'
prev='psi-kernfs-waitqueue-source.py'; invold='psi_kernfs_waitqueue_projection.py'
imp='from psi_cgroup_active_lock_projection import normalize_active_lock_read\n'
prevraw=blob('9b1361cac5914072ab59e5c45beadcce0172093a')
prevexpect=sub(sub(prevraw,'from pathlib import Path\n','from pathlib import Path\n'+imp),'def read(p): return (ROOT/p).read_text()\n','def read(p): return normalize_active_lock_read(p,(ROOT/p).read_text())\n')
check('prior-90-exact-assertions-preserved',read(base+prev)==prevexpect)
helper=blob('a0a40829c845e74ea9d56becf205784ad506a072')
helperexpect=sub(sub(helper,'def replace_exact(src, new, old, count=1):\n',imp+'\ndef replace_exact(src, new, old, count=1):\n'),'def normalize_waitqueue_read(path,src):\n','def normalize_waitqueue_read(path,src):\n    src=normalize_active_lock_read(path,src)\n')
check('prior-90-inverse-only-exact-new-normalization-line',read(base+invold)==helperexpect)
for name,sha in (('psi-global-lifecycle-source.py','e890585ca67854fcff841be7e0cf31b66b666378'),('psi-new-trigger-baseline-source.py','7de599061da28c0067e915538737aa158c605775'),('psi-window-arithmetic-source.py','08743de098d356194a30310d7a990ffc3439fcbc'),('cgroup-psi-prepub-source.py','c511d361cf76a31b331cf4f153f142dd21d4ca6c')):
 check('prior-86-to-89-raw-assertions-byte-identical:'+name,read(base+name)==blob(sha))
try:
 from psi_cgroup_active_lock_projection import normalize_active_lock_read
 inv=normalize_active_lock_read(C,expected)==old and normalize_active_lock_read(C,old)==old and normalize_active_lock_read(C,expected+'\n/* unrelated */\n')==old+'\n/* unrelated */\n'
 rejected=False
 try: normalize_active_lock_read(C,expected.replace('READ_ONCE(cgrp->self.flags)','cgrp->self.flags',1))
 except AssertionError: rejected=True
except ImportError:
 inv=rejected=False
check('recognized-exact-only-inverse-and-unrelated-text-preserved',inv)
check('inverse-rejects-weakened-dead-snapshot',rejected)

# Pure finite-state labels. W owns O, A and explicit reference; R owns C and
# drains A before taking O. Old temporary extra cgroup refs are collapsed to
# one net balanced reference. Never run actual kernel locks/tasks/files.
actual=exact and active and balanced
def explore(pressure_retains_active,release_needed,can_create):
 start=(0,0,'-','-',0,0,1,1,0,0,0,0,0,0)
 # W/R step, O/C owner, A count, dead/visible/base/ref, trigger/released,
 # number of frees/created, error.
 todo=deque([(start,())]); seen={start}; terminal=Counter(); stuck=[]; edges=0
 while todo:
  s,trace=todo.popleft()
  w,r,O,C,A,dead,visible,base,ref,trigger,released,frees,created,err=s
  def put(label,**kw):
   nonlocal edges
   names=('w','r','O','C','A','dead','visible','base','ref','trigger','released','frees','created','err')
   d=dict(zip(names,s)); d.update(kw); t=tuple(d[n] for n in names)
   assert t[4]>=0 and t[8]>=0 and t[11]<=1,(label,t)
   edges+=1
   if t not in seen: seen.add(t); todo.append((t,trace+(label,)))
   return True
  if w==9 and r==8:
   assert A==ref==trigger==base==0 and O==C=='-' and frees==created
   terminal[(created,err)]+=1; continue
  moved=False
  if w==0 and O=='-': moved|=put('W: of_mutex',w=1,O='W')
  elif w==1:
   if not visible: moved|=put('W: get_active fails ENODEV',w=9,O='-',err=1)
   else: moved|=put('W: get_active + pin cgroup',w=2,A=A+1,ref=1)
  elif w==2:
   if pressure_retains_active: moved|=put('W: retain actual active, sample online',w=5,err=int(dead))
   else: moved|=put('W: break_active; of mutex held',w=3,A=A-1)
  elif w==3 and C=='-': moved|=put('W: cgroup_mutex then existing liveness check',w=4,C='W',err=int(dead))
  elif w==4: moved|=put('W: unlock C and restore numerical active',w=5,C='-',A=A+1)
  elif w==5:
   if not err and can_create:
    assert not released
    moved|=put('W: successful trigger',w=6,trigger=1,created=1)
   else: moved|=put('W: no trigger, old error/ordinary write',w=6)
  elif w==6: moved|=put('W: drop pinned ref',w=7,ref=0)
  elif w==7: moved|=put('W: put_active',w=8,A=A-1)
  elif w==8: moved|=put('W: unlock of mutex',w=9,O='-')
  if r==0 and C=='-': moved|=put('R: cgroup_mutex',r=1,C='R')
  elif r==1: moved|=put('R: mark dead',r=2,dead=1)
  elif r==2: moved|=put('R: deactivate all nodes',r=3,visible=0)
  elif r==3 and A==0: moved|=put('R: active drain complete',r=4 if release_needed else 6)
  elif r==4 and O=='-': moved|=put('R: open-file list then of mutex',r=5,O='R')
  elif r==5: moved|=put('R: release once and unlock of mutex',r=6,O='-',trigger=0,released=1,frees=frees+trigger)
  elif r==6: moved|=put('R: drop base ref after drain',r=7,base=0)
  elif r==7: moved|=put('R: unlock C',r=8,C='-')
  if not moved: stuck.append((s,trace))
 return len(seen),edges,terminal,stuck
results={}
for label,retain,release,create in (('original-PSI',False,True,True),('candidate-PSI',actual,True,True),('candidate-real-creator-failure',actual,True,False),('other-generic-null-release-still-unfixed',False,True,False)):
 n,e,t,st=explore(retain,release,create)
 print(label,'states',n,'edges',e,'completed',sum(t.values()),'terminal states',dict(t),'stuck',len(st))
 if st:
  assert all(x[0][0]==3 and x[0][1]==4 and x[0][2]=='W' and x[0][3]=='R' and x[0][4]==0 for x in st)
  print('  first exact symbolic wait cycle:', ' | '.join(st[0][1]))
 results[label]=(n,e,t,len(st))
check('old-actual-cycle-witness-remains-detectable',results['original-PSI'][:2]==(59,86) and results['original-PSI'][3]==1)
check('candidate-no-cycle-on-success-or-genuine-creator-failure',all(results[x][:2]==(63,95) and results[x][3]==0 for x in ('candidate-PSI','candidate-real-creator-failure')))
check('other-cft-release-cycle-explicitly-not-changed-by-this-scope',results['other-generic-null-release-still-unfixed'][3]==1)
n=wrong=0
for marker,ref,online,busy,ret in itertools.product((0,1),(0,1),(0,1),(0,1),(0,-12,-22,-95)):
 if not marker: want=-22
 elif not ref or not online: want=-19
 elif busy: want=-16
 else: want=ret
 # Same error order, one real reference after successful tryget only, no
 # new owner except actual allocation/registration success. Race outcome is
 # modeled by sampled online, never by fake metrics or forced policy.
 if not marker: got=-22
 elif not ref: got=-19
 elif actual and not online: got=-19
 elif busy: got=-16
 else: got=ret
 pin=int(bool(marker and ref))
 new=int(got==0)
 wrong+=got!=want or (new and not (marker and ref and online and not busy and not ret))
 pin-=int(bool(marker and ref)); assert pin==0
 n+=1
print('Pure error/ownership alternatives:',n,'wrong',wrong,'no double ref; abstract only')
check('all-error-order-and-ref-alternatives',n==64 and wrong==0)
print(f'Source and neutral ownership invariants: {checks-fails}/{checks}')
raise SystemExit(bool(fails or wrong))
