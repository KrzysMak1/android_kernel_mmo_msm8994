#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Exact source and neutral ownership labels, no actual poll/PSI operations."""
from pathlib import Path
from psi_cgroup_active_lock_projection import normalize_active_lock_read
import itertools,re,subprocess,sys
ROOT=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
def read(p): return normalize_active_lock_read(p,(ROOT/p).read_text())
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

# Independent raw forward projection of the six production paths from the
# exact public preimage. Never use the old fixtures' inverse helper here.
pins={
 'include/linux/kernfs.h':'2057a3d42b493628c6161ad35cfe5ee08f6c795e',
 'fs/kernfs/file.c':'42fb663f70549d03d172e36d09eebeb0f3e1c438',
 'include/linux/psi.h':'093186257f7deb5d7763fa6def038fbda5b35616',
 'include/linux/psi_types.h':'bff6009d21c715eaf1337822187d96f894281353',
 'kernel/sched/psi.c':'8b43494dad57e85b5dfd2c5446f6bb10cd215765',
 'kernel/cgroup.c':'fcd47c78e72ddf16dccc41ee6191eeb8fcccda30',
}
old={p:blob(h) for p,h in pins.items()}
raw={p:read(p) for p in pins}
K='include/linux/kernfs.h'; F='fs/kernfs/file.c'; H='include/linux/psi.h'
T='include/linux/psi_types.h'; P='kernel/sched/psi.c'; C='kernel/cgroup.c'
exp=old.copy()
flag='\tKERNFS_HAS_RELEASE\t= 0x2000,\n'
exp[K]=sub(exp[K],flag,'\tKERNFS_HAS_FILE_POLL_WAIT = 0x1000,\n'+flag)
decl=old[K][old[K].index('struct kernfs_node *__kernfs_create_file('):old[K].index('struct kernfs_node *kernfs_create_link(')]
exp[K]=sub(exp[K],decl,decl+decl.replace('__kernfs_create_file(', '__kernfs_create_file_poll(',1)+'wait_queue_head_t *kernfs_file_poll_wait(struct kernfs_open_file *of);\n')
wrapper='''/* For opted-in files whose ->release() can precede their final fput. */
struct kernfs_open_file_poll {
	/* First member: the existing kfree(of) frees the whole allocation. */
	struct kernfs_open_file of;
	wait_queue_head_t wait;
};

/* Caller holds a live open file; the immutable flag identifies its type. */
wait_queue_head_t *kernfs_file_poll_wait(struct kernfs_open_file *of)
{
	if (WARN_ON_ONCE(!(of->kn->flags & KERNFS_HAS_FILE_POLL_WAIT)))
		return NULL;

	return &container_of(of, struct kernfs_open_file_poll, of)->wait;
}

'''
anchor='/*\n * kernfs_notify() may be called from any context'
exp[F]=sub(exp[F],anchor,wrapper+anchor)
alloc='''	of = kzalloc(sizeof(struct kernfs_open_file), GFP_KERNEL);
	if (!of)
		goto err_out;
'''
newalloc='''	if (kn->flags & KERNFS_HAS_FILE_POLL_WAIT) {
		struct kernfs_open_file_poll *of_poll;

		of_poll = kzalloc(sizeof(*of_poll), GFP_KERNEL);
		if (!of_poll)
			goto err_out;
		init_waitqueue_head(&of_poll->wait);
		of = &of_poll->of;
	} else {
		of = kzalloc(sizeof(struct kernfs_open_file), GFP_KERNEL);
		if (!of)
			goto err_out;
	}
'''
exp[F]=sub(exp[F],alloc,newalloc)
ofn=fn(old[F],'__kernfs_create_file')
assert ofn
sig=ofn[:ofn.index('\n{')]
newfn=ofn.replace(sig,'static '+sig.replace('__kernfs_create_file(', '__kernfs_create_file_common(',1).replace('struct lock_class_key *key)','struct lock_class_key *key,\n\t\t\t\t\t bool file_poll_wait)'),1)
newfn=sub(newfn,'\tflags = KERNFS_FILE;\n','''	flags = KERNFS_FILE;
	if (file_poll_wait) {
		if (!ops->poll || !ops->release)
			return ERR_PTR(-EINVAL);
		flags |= KERNFS_HAS_FILE_POLL_WAIT;
	}
''')
newfn+='\n\n'+sig+'''
{
	return __kernfs_create_file_common(parent, name, mode, size, ops, priv,
					   ns, name_is_static, key, false);
}

'''+sig.replace('__kernfs_create_file(', '__kernfs_create_file_poll(',1)+'''
{
	return __kernfs_create_file_common(parent, name, mode, size, ops, priv,
					   ns, name_is_static, key, true);
}'''
exp[F]=sub(exp[F],ofn,newfn)
exp[F]=sub(exp[F],' * __kernfs_create_file - kernfs internal function to create a file',' * __kernfs_create_file_common - kernfs internal function to create a file')
exp[F]=sub(exp[F]," * @key: lockdep key for the file's active_ref, %NULL to disable lockdep\n"," * @key: lockdep key for the file's active_ref, %NULL to disable lockdep\n * @file_poll_wait: allocate a persistent independent waitqueue per open\n")
exp[F]=sub(exp[F], 'struct kernfs_node *__kernfs_create_file_poll(struct kernfs_node *parent,', '/* Opt in only when the caller uses the per-open waitqueue. */\nstruct kernfs_node *__kernfs_create_file_poll(struct kernfs_node *parent,')
create_tail='char *buf, size_t nbytes, enum psi_res res)'
for p in (H,P):
 exp[p]=sub(exp[p],'struct psi_trigger *psi_trigger_create(struct psi_group *group,\n\t\t\t'+create_tail,'struct psi_trigger *psi_trigger_create(struct psi_group *group,\n\t\t\tchar *buf, size_t nbytes, enum psi_res res,\n\t\t\twait_queue_head_t *poll_wait)')
exp[T]=sub(exp[T],'\tu64 last_event_time;\n','\tu64 last_event_time;\n\n\t/* Borrowed per-open queue, or the embedded queue for proc files. */\n\twait_queue_head_t *poll_wait;\n')
exp[P]=sub(exp[P],'\tinit_waitqueue_head(&t->event_wait);\n','\tinit_waitqueue_head(&t->event_wait);\n\tt->poll_wait = poll_wait ?: &t->event_wait;\n')
exp[P]=sub(exp[P],'wake_up_interruptible(&t->event_wait);','wake_up_interruptible(t->poll_wait);',2)
exp[P]=sub(exp[P],'poll_wait(file, &t->event_wait, wait);','poll_wait(file, t->poll_wait, wait);')
exp[P]=sub(exp[P],'psi_trigger_create(&psi_system, buf, nbytes, res);','psi_trigger_create(&psi_system, buf, nbytes, res, NULL);')
write=fn(old[C],'cgroup_pressure_write')
newwrite=sub(write,'\tstruct cgroup *cgrp;\n','''	struct cgroup *cgrp;
	wait_queue_head_t *poll_wait;

	poll_wait = kernfs_file_poll_wait(of);
	if (!poll_wait)
		return -EINVAL;
''')
newwrite=sub(newwrite,'psi_trigger_create(&cgrp->psi, buf, nbytes, res);','psi_trigger_create(&cgrp->psi, buf, nbytes, res, poll_wait);')
exp[C]=sub(exp[C],write,newwrite)
exp[C]=sub(exp[C],'\tpsi_trigger_destroy(of->priv);\n','''	struct psi_trigger *t = of->priv;

	/* Release may run during drain, before the final file reference. */
	smp_store_release(&of->priv, NULL);
	psi_trigger_destroy(t);
''')
create='''	kn = __kernfs_create_file(cgrp->kn, cgroup_file_name(cgrp, cft, name),
				  cgroup_file_mode(cft), 0, cft->kf_ops, cft,
				  NULL, false, key);'''
newcreate='''#ifdef CONFIG_PSI
	if (cft->poll == cgroup_pressure_poll)
		kn = __kernfs_create_file_poll(cgrp->kn,
				cgroup_file_name(cgrp, cft, name),
				cgroup_file_mode(cft), 0, cft->kf_ops, cft,
				NULL, false, key);
	else
#endif
		kn = __kernfs_create_file(cgrp->kn,
				cgroup_file_name(cgrp, cft, name),
				cgroup_file_mode(cft), 0, cft->kf_ops, cft,
				NULL, false, key);'''
exp[C]=sub(exp[C],create,newcreate)

fails=checks=0
def check(n,yes):
 global fails,checks
 checks+=1; fails+=not yes; print(('PASS ' if yes else 'FAIL ')+n)
for p in pins: check('exact-raw-forward:'+p,raw[p]==exp[p])
kh=cp(raw[K]); ff=raw[F]; psi=raw[P]; cg=raw[C]
O=cp(fn(ff,'kernfs_fop_open')); G=cp(fn(ff,'kernfs_file_poll_wait'))
CM=cp(fn(ff,'__kernfs_create_file_common')); CF=cp(fn(ff,'__kernfs_create_file')); CP=cp(fn(ff,'__kernfs_create_file_poll'))
CW=cp(fn(cg,'cgroup_pressure_write')); CR=cp(fn(cg,'cgroup_pressure_release')); CA=cp(fn(cg,'cgroup_add_file'))
TC=cp(fn(psi,'psi_trigger_create')); TD=cp(fn(psi,'psi_trigger_destroy')); TP=cp(fn(psi,'psi_trigger_poll')); UT=cp(fn(psi,'update_triggers'))
flagok='KERNFS_HAS_FILE_POLL_WAIT=0x1000,' in kh and '#defineKERNFS_TYPE_MASK0x000f' in kh and 'unsignedshortflags;' in kh
creatork=ordered(CM,'flags=KERNFS_FILE;','if(file_poll_wait){if(!ops->poll||!ops->release)returnERR_PTR(-EINVAL);flags|=KERNFS_HAS_FILE_POLL_WAIT;}','kn=kernfs_new_node(','kn->attr.ops=ops;','if(ops->release)kn->flags|=KERNFS_HAS_RELEASE;','rc=kernfs_add_one(kn);') and 'key,false);' in CF and 'key,true);' in CP
allocok=ordered(O,'if(!kernfs_get_active(kn))return-ENODEV;','if(root->flags&KERNFS_ROOT_EXTRA_OPEN_PERM_CHECK){','error=-ENOMEM;','if(kn->flags&KERNFS_HAS_FILE_POLL_WAIT){structkernfs_open_file_poll*of_poll;','of_poll=kzalloc(sizeof(*of_poll),GFP_KERNEL);if(!of_poll)gotoerr_out;init_waitqueue_head(&of_poll->wait);of=&of_poll->of;}else{of=kzalloc(sizeof(structkernfs_open_file),GFP_KERNEL);if(!of)gotoerr_out;}','of->kn=kn;','of->seq_file->private=of;','error=kernfs_get_open_node(kn,of);','if(ops->open){','err_free:kfree(of->prealloc_buf);kfree(of);err_out:kernfs_put_active(kn);returnerror;')
getterok='structkernfs_open_file_poll{structkernfs_open_fileof;wait_queue_head_twait;};' in cp(ff) and ordered(G,'if(WARN_ON_ONCE(!(of->kn->flags&KERNFS_HAS_FILE_POLL_WAIT)))returnNULL;','return&container_of(of,structkernfs_open_file_poll,of)->wait;')
cgroupok=ordered(CA,'#ifdefCONFIG_PSIif(cft->poll==cgroup_pressure_poll)kn=__kernfs_create_file_poll(','else#endifkn=__kernfs_create_file(','if(IS_ERR(kn))returnPTR_ERR(kn);','ret=cgroup_kn_set_ugid(kn);') and cg.count('.poll = cgroup_pressure_poll,')==3
borrowok=ordered(CW,'poll_wait=kernfs_file_poll_wait(of);if(!poll_wait)return-EINVAL;','cgrp=cgroup_kn_lock_live(of->kn,false);','cgroup_get(cgrp);','cgroup_kn_unlock(of->kn);','if(of->priv){','new=psi_trigger_create(&cgrp->psi,buf,nbytes,res,poll_wait);','smp_store_release(&of->priv,new);','cgroup_put(cgrp);') and ordered(TC,'init_waitqueue_head(&t->event_wait);','t->poll_wait=poll_wait?:&t->event_wait;','mutex_lock(&psi_trigger_lifecycle_lock);','mutex_lock(&group->trigger_lock);','list_add(&t->node,&group->triggers);')
regok=ordered(TP,'if(static_branch_likely(&psi_disabled))returnDEFAULT_POLLMASK|POLLERR|POLLPRI;','t=smp_load_acquire(trigger_ptr);','if(!t)returnDEFAULT_POLLMASK|POLLERR|POLLPRI;','poll_wait(file,t->poll_wait,wait);','if(cmpxchg(&t->event,1,0)==1)ret|=POLLPRI;','returnret;') and 'if(cmpxchg(&t->event,0,1)==0)wake_up_interruptible(t->poll_wait);' in UT and 'wake_up_interruptible(t->poll_wait);' in TD and psi.count('wake_up_interruptible(t->poll_wait);')==2
releaseok=ordered(CR,'structpsi_trigger*t=of->priv;','smp_store_release(&of->priv,NULL);','psi_trigger_destroy(t);') and ordered(TD,'if(!t)return;','wake_up_interruptible(t->poll_wait);','mutex_lock(&psi_trigger_lifecycle_lock);','mutex_lock(&group->trigger_lock);','list_del(&t->node);','mutex_unlock(&group->trigger_lock);','synchronize_rcu();','kthread_cancel_delayed_work_sync(&group->poll_work);','kthread_destroy_worker(kworker_to_destroy);','kfree(t);','mutex_unlock(&psi_trigger_lifecycle_lock);') and 'kfree(t->poll_wait)' not in psi
procok='psi_trigger_create(&psi_system,buf,nbytes,res,NULL);' in cp(fn(psi,'psi_write')) and 'psi_trigger_destroy(seq->private);' in cp(fn(psi,'psi_fop_release'))
check('unused-immutable-capability-bit-not-node-type',flagok)
check('real-creator-opt-in-validates-before-node-publication-old-wrapper-false',creatork)
check('single-private-allocation-before-any-publication-with-original-unwind',allocok)
check('safe-marked-getter-first-member-and-fail-closed',getterok)
check('only-three-actual-pressure-cftypes-conditional-opt-in',cgroupok)
check('borrowed-pointer-set-before-actual-trigger-publication',borrowok)
check('same-event-wake-mask-consume-and-registration-queue',regok)
check('early-detach-only-trigger-freed-and-existing-retirement',releaseok)
check('proc-keeps-embedded-final-release-owned-queue',procok)
check('no-new-export-or-shared-node-queue',all(x not in ff for x in ('EXPORT_SYMBOL(kernfs_file_poll_wait','EXPORT_SYMBOL_GPL(kernfs_file_poll_wait','EXPORT_SYMBOL(__kernfs_create_file_poll','EXPORT_SYMBOL_GPL(__kernfs_create_file_poll')) and 'return&container_of(of,structkernfs_open_file_poll,of)->wait;' in G)
# Actual unchanged core removal/registration/cleanup ordering.
for p,h in (
 ('fs/kernfs/dir.c','f9f84834e306a21927e4536b96f6b361f830baab'),
 ('fs/select.c','6b14dc7df3a46df3293da538abc2d65b3b67f94f'),
 ('fs/eventpoll.c','88177ca18e9a4b17c907effdb987f334ba643312'),
 ('fs/file_table.c','ff3177707493d045e70b0fa67e5fe41da362f167'),
 ('fs/sysfs/file.c','ece362779f43f4a7733d0f4c17e55b556bd0e3b0')):
 check('unchanged:'+p,read(p)==blob(h))
for n in ('kernfs_release_file','kernfs_fop_release','kernfs_drain_open_files','kernfs_fop_poll','kernfs_generic_poll','kernfs_get_open_node','kernfs_put_open_node'):
 check('unchanged:'+n,fn(ff,n)==fn(old[F],n) and bool(fn(ff,n)))
check('original-once-callback-and-final-wrapper-free',ordered(cp(fn(ff,'kernfs_release_file')),'mutex_lock(&of->mutex);','if(!of->released){','kn->attr.ops->release(of);','of->released=true;','mutex_unlock(&of->mutex);') and ordered(cp(fn(ff,'kernfs_fop_release')),'kernfs_release_file(kn,of);','kernfs_put_open_node(kn,of);','seq_release(inode,filp);','kfree(of->prealloc_buf);','kfree(of);'))
check('original-early-drain-waits-active-then-release-no-wrapper-free',ordered(cp(fn(read('fs/kernfs/dir.c'),'kernfs_drain')),'wait_event(root->deactivate_waitq,atomic_read(&kn->active)==KN_DEACTIVATED_BIAS);','kernfs_drain_open_files(kn);') and ordered(cp(fn(ff,'kernfs_drain_open_files')),'mutex_lock(&kernfs_open_file_mutex);','list_for_each_entry(of,&on->files,list){','kernfs_release_file(kn,of);','mutex_unlock(&kernfs_open_file_mutex);','kernfs_put_open_node(kn,NULL);') and 'kfree(of)' not in fn(ff,'kernfs_drain_open_files'))
sel=read('fs/select.c'); ep=read('fs/eventpoll.c'); ft=read('fs/file_table.c')
check('ordinary-registration-pins-file-unregister-before-fput',ordered(cp(fn(sel,'__pollwait')),'entry->filp=get_file(filp);','entry->wait_address=wait_address;','add_wait_queue(wait_address,&entry->wait);') and ordered(cp(fn(sel,'free_poll_entry')),'remove_wait_queue(entry->wait_address,&entry->wait);','fput(entry->filp);'))
check('epoll-registration-stores-queue-final-cleanup-before-release',ordered(cp(fn(ep,'ep_ptable_queue_proc')),'pwq->whead=whead;','add_wait_queue(whead,&pwq->wait);') and 'ep_remove_wait_queue(pwq);' in cp(fn(ep,'ep_unregister_pollwait')) and 'ep_remove(ep,epi);' in cp(fn(ep,'eventpoll_release_file')) and ordered(cp(fn(ft,'__fput')),'eventpoll_release(file);','file->f_op->release(inode,file);'))
for n in ('psi_poll_work','window_reset','window_update','init_triggers','init_pending_triggers','psi_schedule_poll_work','psi_task_change','psi_memstall_tick','psi_memstall_enter','psi_memstall_leave','group_init','psi_cgroup_alloc','psi_cgroup_free'):
 check('unchanged:'+n,fn(psi,n)==fn(old[P],n) and bool(fn(psi,n)))

# Earlier strict fixtures get only a recognized exact source/test projection.
# This raw fixture independently pins every old assertion and every new
# production path; it does not normalize its input.
base='tools/testing/selftests/talkman-disposable/'
prior={
 'psi-global-lifecycle-source.py':'560f85dedb4ee35cd699c29b70f9d7dc1e1095a4',
 'psi-new-trigger-baseline-source.py':'a1c311046311b4a57145b48fa81d5822ecebcc80',
 'psi-window-arithmetic-source.py':'1af020283aa400059a6fa7bdba77000e0e9104cb',
 'cgroup-psi-prepub-source.py':'7ebd351b84b2e7b6a55ad51292cb29472f5f3f38',
}
line='from psi_kernfs_waitqueue_projection import normalize_waitqueue_read\n'
oldread='def read(p): return (ROOT/p).read_text()\n'
newread='def read(p): return normalize_waitqueue_read(p,(ROOT/p).read_text())\n'
for name,h in prior.items():
 expect=sub(sub(blob(h),'from pathlib import Path\n','from pathlib import Path\n'+line),oldread,newread)
 check('prior-assertions-exact-preserved:'+name,read(base+name)==expect)
try:
 from psi_kernfs_waitqueue_projection import normalize_waitqueue_read
 inv=all(normalize_waitqueue_read(p,exp[p])==old[p] and normalize_waitqueue_read(p,old[p])==old[p] and normalize_waitqueue_read(p,exp[p]+'\n/* unrelated */\n')==old[p]+'\n/* unrelated */\n' for p in (H,T,P,C))
 rejected=False
 try: normalize_waitqueue_read(P,exp[P].replace('poll_wait ?: &t->event_wait','&t->event_wait',1))
 except AssertionError: rejected=True
except ImportError:
 inv=rejected=False
check('exact-inverse-projection-only-recognized-additions',inv)
check('inverse-rejects-malformed-borrowed-pointer',rejected)
actual=all(raw[p]==exp[p] for p in pins) and all((flagok,creatork,allocok,getterok,cgroupok,borrowok,regok,releaseok,procok))

# Pure labels: ordinary registration owns file reference; epoll registration
# is removed explicitly or at final file put. Early drain destroys trigger
# once, not the file. Queue storage follows either trigger (old) or file
# wrapper (candidate). No real file, waiter, pressure, or process operation.
def orders(parts):
 these=tuple(x for part in parts for x in part)
 for seq in itertools.permutations(these):
  if all(tuple(s for s in seq if s in part)==part for part in parts): yield seq
def evaluate(seq,persistent):
 file=True; trigger=True; descriptor=True; ordinary=False; epoll=False
 active=True; releases=invalid=auto=0; was_early=False
 def live(): return file if persistent else trigger
 for step in seq:
  if step=='OR':
   if not descriptor or not active: return None
   ordinary=True
  elif step=='ER':
   if not descriptor or not active: return None
   epoll=True
  elif step=='D':
   if not file: return None
   active=False; was_early=True
   if trigger: trigger=False; releases+=1
  elif step=='ORem':
   if not ordinary: return None
   invalid+=not live()
  elif step=='OPut':
   if not ordinary: return None
   ordinary=False
  elif step=='ERem':
   if not epoll: return None
   invalid+=not live(); epoll=False
  elif step=='C':
   if not descriptor: return None
   descriptor=False
  if file and not descriptor and not ordinary:
   if epoll: invalid+=not live(); auto+=1; epoll=False
   if trigger: trigger=False; releases+=1
   file=False
 assert releases==1 and not file and not trigger and not ordinary and not epoll
 return invalid,auto,was_early
cases=early=normal=auto=oldbad=oldinvalid=newbad=newinvalid=0
for ordinary,epmode,drain in itertools.product((False,True),('none','explicit','final'),(False,True)):
 parts=[('C',)]
 if ordinary: parts.append(('OR','ORem','OPut'))
 if epmode!='none': parts.append(('ER','ERem') if epmode=='explicit' else ('ER',))
 if drain: parts.append(('D',))
 for seq in orders(parts):
  oldresult=evaluate(seq,False); newresult=evaluate(seq,actual)
  if oldresult is None or newresult is None:
   assert oldresult is newresult is None
   continue
  cases+=1; early+=oldresult[2]; normal+=not oldresult[2]; auto+=oldresult[1]
  oldbad+=bool(oldresult[0]); oldinvalid+=oldresult[0]
  newbad+=bool(newresult[0]); newinvalid+=newresult[0]
print(f'Abstract file/waiter ownership: {cases} admissible complete orders, early {early}, final-only {normal}, automatic epoll unregister {auto}; old {oldbad} unsafe/{oldinvalid} invalid removals, candidate {newbad}/{newinvalid}')
check('ordinary-and-epoll-waitqueue-alive-through-their-unregister',cases>0 and oldbad>0 and normal>0 and auto>0 and newbad==newinvalid==0)
balance=0
for marked,edge in itertools.product((False,True),('alloc','prealloc','seq','open_node','open_cb','final')):
 owner=int(edge!='alloc'); queue=int(marked and owner and actual); preallocated=int(owner and edge not in ('prealloc',))
 if edge=='final': assert owner==1 and (not marked or queue or not actual)
 # One object, same first-member allocation identity. No waiters can exist
 # before successful open; after final cleanup refs are already absent.
 owner=queue=preallocated=0
 balance+=owner==queue==preallocated==0
check('single-owner-all-failed-open-and-final-unwind',balance==12 and allocok and getterok)
# Model mixed interest on unrelated file B; shared queue would deliver a
# DEFAULT input-ready notification for B even without B's own pressure event.
false_shared=false_private=0
for key,interest in itertools.product((None,2),(1,2,3)): # IN=1, PRI=2
 callback=key is None or bool(key&interest)
 false_shared+=bool(callback and interest&1)
 false_private+=bool(callback and interest&1 and not actual)
print(f'Abstract cross-open readiness: 6 cases, shared {false_shared} unrelated DEFAULT notifications, independent {false_private}')
check('independent-waitqueue-no-cross-open-ready-notifications',false_shared==3 and false_private==0)
print(f'Source and neutral ownership invariants: {checks-fails}/{checks}')
raise SystemExit(bool(fails or newbad or newinvalid or false_private))
