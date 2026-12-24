#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Exact source and neutral ownership labels, no actual cgroup/file operations."""
from pathlib import Path
from collections import Counter,deque
import itertools,re,subprocess,sys
ROOT=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
def read(p): return (ROOT/p).read_text()
def git(*a): return subprocess.check_output(['git','-C',str(ROOT),*a],text=True)
def blob(sha): return git('cat-file','blob',sha)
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
def ops(s,n):
 m=re.search(r'^static struct kernfs_ops '+n+r' = \{\n(.*?)\n\};',s,re.M|re.S)
 if not m: return ''
 return m.group(0)
def fields(s):
 return dict(re.findall(r'^\s*\.(\w+)\s*=\s*(\w+),$',s,re.M))
# Independent entire raw source projection from exact public parent.
C='kernel/cgroup.c'
src=read(C); old=blob('9d156f0bab406695c74a9d6ee6e4cbf6ef5bb403')
oldsingle=ops(old,'cgroup_kf_single_ops')
oldmulti=ops(old,'cgroup_kf_ops')
assert oldsingle and oldmulti
comment='''/*
 * Do not advertise a release callback for cftypes without one. A no-op
 * release can make kernfs drain wait on a writer's of->mutex while that
 * writer is waiting on cgroup_mutex.
 */
'''
def norelease(s,n):
 return sub(sub(s,'struct kernfs_ops '+n,'struct kernfs_ops '+n+'_no_release'),'\t.release\t\t= cgroup_file_release,\n','')
single=norelease(oldsingle,'cgroup_kf_single_ops')
multi=norelease(oldmulti,'cgroup_kf_ops')
variants=comment+single+'\n\n'+multi+'\n'
oldchoice='''		if (cft->seq_start)
			kf_ops = &cgroup_kf_ops;
		else
			kf_ops = &cgroup_kf_single_ops;
'''
newchoice='''		if (cft->seq_start)
			kf_ops = cft->release ? &cgroup_kf_ops :
					      &cgroup_kf_ops_no_release;
		else
			kf_ops = cft->release ? &cgroup_kf_single_ops :
					      &cgroup_kf_single_ops_no_release;
'''
expected=sub(sub(old,oldmulti+'\n',oldmulti+'\n\n'+variants),oldchoice,newchoice)
fails=checks=0
def check(n,yes):
 global fails,checks
 checks+=1; fails+=not yes; print(('PASS ' if yes else 'FAIL ')+n)
I=cp(fn(src,'cgroup_init_cftypes')); E=cp(fn(src,'cgroup_exit_cftypes'))
exact=src==expected
baseops=ops(src,'cgroup_kf_single_ops')==oldsingle and ops(src,'cgroup_kf_ops')==oldmulti
S=fields(ops(src,'cgroup_kf_single_ops_no_release')); M=fields(ops(src,'cgroup_kf_ops_no_release'))
variantsok=(S=={k:v for k,v in fields(oldsingle).items() if k!='release'} and M=={k:v for k,v in fields(oldmulti).items() if k!='release'} and ops(src,'cgroup_kf_single_ops_no_release')==single and ops(src,'cgroup_kf_ops_no_release')==multi)
selection=ordered(I,'WARN_ON(cft->ss||cft->kf_ops);','if(cft->seq_start)kf_ops=cft->release?&cgroup_kf_ops:&cgroup_kf_ops_no_release;elsekf_ops=cft->release?&cgroup_kf_single_ops:&cgroup_kf_single_ops_no_release;','if(cft->max_write_len&&cft->max_write_len!=PAGE_SIZE){kf_ops=kmemdup(kf_ops,sizeof(*kf_ops),GFP_KERNEL);if(!kf_ops){cgroup_exit_cftypes(cfts);return-ENOMEM;}kf_ops->atomic_write_len=cft->max_write_len;}','cft->kf_ops=kf_ops;cft->ss=ss;') and I.count('kmemdup(')==1
ownership=fn(src,'cgroup_exit_cftypes')==fn(old,'cgroup_exit_cftypes') and ordered(E,'if(cft->max_write_len&&cft->max_write_len!=PAGE_SIZE)kfree(cft->kf_ops);','cft->kf_ops=NULL;cft->ss=NULL;','cft->flags&=~(__CFTYPE_ONLY_ON_DFL|__CFTYPE_NOT_ON_DFL);')
check('exact-raw-only-two-static-variants-and-selection',exact)
check('original-real-release-bearing-ops-byte-identical',baseops)
check('two-static-no-release-variants-otherwise-identical-no-mmap',variantsok and 'mmap' not in S and 'mmap' not in M)
check('selection-only-by-real-cft-release-and-original-seq-start-no-new-allocation',selection)
check('exact-custom-max-write-clone-failure-and-original-free-condition',ownership)
FF=read('fs/kernfs/file.c'); DD=read('fs/kernfs/dir.c')
check('actual-kernfs-marker-only-for-real-advertised-callback',ordered(cp(fn(FF,'__kernfs_create_file_common')), 'if(ops->release)kn->flags|=KERNFS_HAS_RELEASE;','rc=kernfs_add_one(kn);'))
check('actual-dummy-noop-release-wrapper-unchanged',fn(src,'cgroup_file_release')==fn(old,'cgroup_file_release') and 'if(cft->release)cft->release(of);' in cp(fn(src,'cgroup_file_release')))
check('actual-no-release-and-no-mmap-skips-lock-not-real-cleanup',ordered(cp(fn(FF,'kernfs_drain_open_files')),'if(!(kn->flags&(KERNFS_HAS_MMAP|KERNFS_HAS_RELEASE)))return;','mutex_lock(&kernfs_open_file_mutex);','kernfs_release_file(kn,of);') and ordered(cp(fn(FF,'kernfs_release_file')),'if(!(kn->flags&KERNFS_HAS_RELEASE))return;','mutex_lock(&of->mutex);','if(!of->released){','kn->attr.ops->release(of);','of->released=true;','mutex_unlock(&of->mutex);'))
check('final-close-always-preserves-open-node-seq-and-original-buffer-free',ordered(cp(fn(FF,'kernfs_fop_release')),'kernfs_release_file(kn,of);','kernfs_put_open_node(kn,of);','seq_release(inode,filp);','kfree(of->prealloc_buf);','kfree(of);'))
check('actual-old-outer-writer-keeps-of-mutex-and-active',ordered(cp(fn(FF,'kernfs_fop_write')),'mutex_lock(&of->mutex);','if(!kernfs_get_active(of->kn))','len=ops->write(of,buf,len,*ppos);','kernfs_put_active(of->kn);','mutex_unlock(&of->mutex);'))
check('actual-ordinary-writer-breaks-active-before-cgroup-mutex',ordered(cp(fn(src,'cgroup_kn_lock_live')),'if(!cgroup_tryget(cgrp))returnNULL;','kernfs_break_active_protection(kn);','if(drain_offline)cgroup_lock_and_drain_offline(cgrp);elsemutex_lock(&cgroup_mutex);') and ordered(cp(fn(src,'cgroup_kn_unlock')),'mutex_unlock(&cgroup_mutex);','kernfs_unbreak_active_protection(kn);','cgroup_put(cgrp);'))
check('actual-remover-holds-cgroup-mutex-and-drains-active-before-base-kill',ordered(cp(fn(src,'cgroup_destroy_locked')),'lockdep_assert_held(&cgroup_mutex);','cgrp->self.flags&=~CSS_ONLINE;','kernfs_remove(cgrp->kn);','percpu_ref_kill(&cgrp->self.refcnt);') and ordered(cp(fn(DD,'kernfs_drain')),'mutex_unlock(&kernfs_mutex);','wait_event(root->deactivate_waitq,atomic_read(&kn->active)==KN_DEACTIVATED_BIAS);','kernfs_drain_open_files(kn);','mutex_lock(&kernfs_mutex);'))
check('actual-91-pressure-active-path-and-90-queue-marker-unchanged',fn(src,'cgroup_pressure_write')==fn(old,'cgroup_pressure_write') and 'cgrp=of_css(of)->cgroup;' in cp(fn(src,'cgroup_pressure_write')) and 'cgroup_kn_lock_live(' not in fn(src,'cgroup_pressure_write') and fn(src,'cgroup_add_file')==fn(old,'cgroup_add_file') and 'if(cft->poll==cgroup_pressure_poll)kn=__kernfs_create_file_poll(' in cp(fn(src,'cgroup_add_file')) and fn(src,'cgroup_pressure_release')==fn(old,'cgroup_pressure_release'))
for n in ('cgroup_kn_lock_live','cgroup_kn_unlock','__cgroup_procs_write','cgroup_subtree_control_write','cgroup_release_agent_write','cgroup_file_open','cgroup_file_write','cgroup_file_poll','cgroup_seqfile_show','cgroup_add_file','cgroup_addrm_files','cgroup_rm_file','cgroup_destroy_locked','cgroup_create','cgroup_mkdir','css_free_work_fn'):
 check('unchanged:'+n,fn(src,n)==fn(old,n) and bool(fn(src,n)))
for p,h in (('fs/kernfs/file.c','77aa2897ac6b5ca7f10ecb29aa8b436189bd8b75'),('fs/kernfs/dir.c','f9f84834e306a21927e4536b96f6b361f830baab'),('include/linux/kernfs.h','d3062a048b9c49c8681256e435ae5f8e27d7c2f6'),('include/linux/cgroup.h','d6df75c1d82093d69ad0f2f2129d29332375d203'),('include/linux/cgroup-defs.h','8d1b35c472c5a3a783d714829f5805540d140583'),('kernel/sched/psi.c','e74eef935a6c679f0a52640dab00bad86ebbb9c3'),('fs/select.c','6b14dc7df3a46df3293da538abc2d65b3b67f94f'),('fs/eventpoll.c','88177ca18e9a4b17c907effdb987f334ba643312'),('fs/file_table.c','ff3177707493d045e70b0fa67e5fe41da362f167')):
 check('unchanged:'+p,read(p)==blob(h))

# Inspect exact genuine cftype initializers in the actual tracked source,
# not file names or invented callbacks. Read sparse-unmaterialized files
# from the authorized local public Git tree; current cgroup.c from worktree.
files=git('grep','-l','struct cftype','HEAD','--','block','kernel','drivers','mm','net','security','include').splitlines()
paths=[f.removeprefix('HEAD:') for f in files]
wantpaths='''block/bfq-cgroup.c block/blk-cgroup.c block/blk-cgroup.h block/blk-throttle.c block/cfq-iosched.c drivers/md/bcache/request.c include/linux/cgroup-defs.h include/linux/cgroup.h include/linux/hugetlb.h kernel/cgroup.c kernel/cgroup_freezer.c kernel/cgroup_pids.c kernel/cpuset.c kernel/sched/core.c kernel/sched/cpuacct.c mm/hugetlb_cgroup.c mm/memcontrol.c net/core/netclassid_cgroup.c net/core/netprio_cgroup.c net/ipv4/tcp_memcontrol.c net/sched/cls_cgroup.c security/device_cgroup.c'''.split()
check('all-actual-cftype-source-files-inventory',paths==wantpaths)
arrays=0; releases=[]; dynamic=[]; inits=[]
for p in paths:
 s=src if p==C else git('show','HEAD:'+p)
 arrays_here=list(re.finditer(r'^[ \t]*(?:static[ \t]+)?(?:const[ \t]+)?struct cftype[ \t]+(\w+)[ \t]*\[[^]\n]*\][ \t]*=[ \t]*\{\n(.*?)^\};',s,re.M|re.S))
 # The anchored declaration excludes function payloads: count exact arrays
 # from their own declaration, then inspect only initializer text.
 arrays+=len(arrays_here)
 for m in arrays_here:
  for cb in re.findall(r'\.release\s*=\s*(\w+)\s*,',m.group(2)):
   releases.append((p,m.group(1),cb))
 for m in re.finditer(r'->release\s*=(?!=)',s): dynamic.append((p,m.start()))
 inits.extend((p,re.sub(r'\s+','',line)) for line in s.splitlines() if re.search(r'\.release\s*=',line))
expect=[(C,'cgroup_dfl_base_files','cgroup_pressure_release')]*3
check('actual-twenty-cftype-arrays-only-three-genuine-pressure-releases',arrays==20 and releases==expect and not dynamic)
# All other .release lines are original generic ops or unrelated file_ops.
expect_inits=[(C,'.release=cgroup_file_release,')]*2+[(C,'.release=cgroup_pressure_release,')]*3+[(C,'.release=single_release,'),('kernel/sched/core.c','.release=single_release,')]
check('no-other-live-cft-release-mutation-or-callback-fields',inits==expect_inits)
print(f'Actual tracked cftype sources: {len(paths)}, static arrays {arrays}, genuine cft release callbacks {len(releases)}, dynamic release assignments {len(dynamic)}')

# Preserve all #86-91 strict assertions via exact narrow inverse routing.
base='tools/testing/selftests/talkman-disposable/'
prev='psi-cgroup-active-lock-source.py'; invold='psi_cgroup_active_lock_projection.py'
imp='from cgroup_noop_release_projection import normalize_noop_release_read\n'
prevraw=blob('c172b6f342c499dbd96985bb287b84b00c07781b')
prevexpect=sub(sub(prevraw,'from pathlib import Path\n','from pathlib import Path\n'+imp),'def read(p): return (ROOT/p).read_text()\n','def read(p): return normalize_noop_release_read(p,(ROOT/p).read_text())\n')
check('prior-91-exact-assertions-preserved',read(base+prev)==prevexpect)
helper=blob('d1ea0b264e333aa68ee3d3a673c563c0f57b7559')
helperexpect=sub(sub(helper,'def normalize_active_lock_read(path,src):\n',imp+'\ndef normalize_active_lock_read(path,src):\n'),'def normalize_active_lock_read(path,src):\n','def normalize_active_lock_read(path,src):\n    src=normalize_noop_release_read(path,src)\n')
check('prior-91-inverse-only-exact-new-normalization-line',read(base+invold)==helperexpect)
for name,h in (('psi-global-lifecycle-source.py','e890585ca67854fcff841be7e0cf31b66b666378'),('psi-new-trigger-baseline-source.py','7de599061da28c0067e915538737aa158c605775'),('psi-window-arithmetic-source.py','08743de098d356194a30310d7a990ffc3439fcbc'),('cgroup-psi-prepub-source.py','c511d361cf76a31b331cf4f153f142dd21d4ca6c'),('psi-kernfs-waitqueue-source.py','a3099a97b8809b339e97c5e0050e426bb1e97ef7'),('psi_kernfs_waitqueue_projection.py','1bf156fd4d88b5da92768ed4722f114899f9e50c')):
 check('prior-86-to-90-raw-byte-identical:'+name,read(base+name)==blob(h))
try:
 from cgroup_noop_release_projection import normalize_noop_release_read
 inv=normalize_noop_release_read(C,expected)==old and normalize_noop_release_read(C,old)==old and normalize_noop_release_read(C,expected+'\n/* unrelated */\n')==old+'\n/* unrelated */\n'
 rejected=False
 try: normalize_noop_release_read(C,expected.replace('&cgroup_kf_ops_no_release;','&cgroup_kf_ops;',1))
 except AssertionError: rejected=True
except ImportError:
 inv=rejected=False
check('recognized-exact-only-inverse-with-unrelated-text-preserved',inv)
check('inverse-rejects-weakened-real-release-selection',rejected)

# Pure static operation variants and custom length ownership. No actual
# alloc/free, file or cftype operations. Labels only.
actual=exact and baseops and variantsok and selection and ownership
cases=wrong=copies=failures=0
variants_labels=tuple(itertools.product((0,1),(0,1),(0,4096,123)))
for typed in itertools.product(variants_labels,repeat=3):
 for fail in (None,0,1,2):
  if fail is not None and typed[fail][2] in (0,4096): continue
  copied=[]; chosen=[]; stopped=False
  for i,(seq,release,length) in enumerate(typed):
   custom=length not in (0,4096)
   if i==fail:
    assert custom; stopped=True; failures+=1
    break
   effective=bool(release) if actual else True
   chosen.append((seq,effective,length or 4096))
   wrong+=effective!=bool(release)
   if custom: copied.append(i); copies+=1
  if stopped: assert fail is not None
  # Only original custom allocations (successes before error) are owned.
  # Each constructed custom copy freed once; static variants never freed.
  expect=[i for i,(_,_,l) in enumerate(typed) if l not in (0,4096) and (fail is None or i<fail)]
  assert copied==expect and len(copied)==len(set(copied))
  for i,(seq,effective,length) in enumerate(chosen):
   assert seq==typed[i][0] and length==(typed[i][2] or 4096)
  cases+=1
print(f'Abstract variant/length/unwind cases {cases}, custom copies {copies}, genuine custom-copy failure cases {failures}, incorrect advertised release {wrong}')
check('all-single-nonsingle-release-custom-length-ownership',cases>0 and copies>0 and failures>0 and wrong==0)

# Abstract same-file real lock graph: W ordinary generic writer holds O,
# breaks A, then needs C. R holds C, waits A, then O only with advertised
# mmap/release. Pressure already fixed in #91 keeps A through write.
def explore(retain_active,advertise,real_callback):
 start=(0,0,'-','-',0,1,0,0,0)
 # W/R step, O/C owner, A count, visible, dead, created, released.
 todo=deque([(start,())]); seen={start}; terminal=Counter(); stuck=[]; edges=0
 while todo:
  s,trace=todo.popleft(); w,r,O,C,A,visible,dead,created,released=s
  def put(label,**kw):
   nonlocal edges
   names=('w','r','O','C','A','visible','dead','created','released')
   d=dict(zip(names,s)); d.update(kw); t=tuple(d[n] for n in names)
   assert t[4]>=0 and t[8]<=1
   edges+=1
   if t not in seen: seen.add(t); todo.append((t,trace+(label,)))
   return True
  if w==7 and r==7:
   assert A==0 and O==C=='-' and released<=int(real_callback)
   if real_callback: assert released==1
   terminal[(created,released)]+=1; continue
  moved=False
  if w==0 and O=='-': moved|=put('W: of_mutex',w=1,O='W')
  elif w==1:
   if not visible: moved|=put('W: get_active fails',w=7,O='-')
   else: moved|=put('W: active',w=2,A=A+1)
  elif w==2:
   if retain_active: moved|=put('W: pressure retains active',w=5)
   else: moved|=put('W: break active',w=3,A=A-1)
  elif w==3 and C=='-': moved|=put('W: acquire C',w=4,C='W')
  elif w==4: moved|=put('W: release C and balance active',w=5,C='-',A=A+1)
  elif w==5:
   # Only actual pressure can publish genuine trigger; if dead it may
   # fail, if live it can succeed. R cannot release while A held.
   if real_callback and retain_active and not dead: assert not released
   moved|=put('W: finish operation and put active',w=6,A=A-1,created=int(real_callback and retain_active and not dead))
  elif w==6: moved|=put('W: unlock O',w=7,O='-')
  if r==0 and C=='-': moved|=put('R: C',r=1,C='R')
  elif r==1: moved|=put('R: mark dead',r=2,dead=1)
  elif r==2: moved|=put('R: deactivate',r=3,visible=0)
  elif r==3 and A==0: moved|=put('R: active drain complete',r=4 if advertise else 6)
  elif r==4 and O=='-': moved|=put('R: take O for advertised release',r=5,O='R')
  elif r==5: moved|=put('R: actual callback or old no-op, unlock O',r=6,O='-',released=int(real_callback))
  elif r==6: moved|=put('R: unlock C',r=7,C='-')
  if not moved: stuck.append((s,trace))
 return len(seen),edges,terminal,stuck
results={}
for label,retain,ads,real in (('old-generic-null-release',False,True,False),('candidate-generic-null-release',False,not actual,False),('actual-91-pressure-real-release',True,True,True),('unqualified-future-true-release-old-M-path',False,True,True)):
 n,e,t,st=explore(retain,ads,real)
 print(label,'states',n,'edges',e,'completed',sum(t.values()),'terminal states',dict(t),'stuck',len(st))
 if st:
  assert all(x[0][0]==3 and x[0][1]==4 and x[0][2]=='W' and x[0][3]=='R' and x[0][4]==0 for x in st)
  print('  first exact symbolic wait cycle:', ' | '.join(st[0][1]))
 results[label]=(n,e,t,len(st))
check('old-noop-release-cycle-witness-and-candidate-eliminated',results['old-generic-null-release'][3]==1 and results['candidate-generic-null-release'][3]==0)
check('real-PSI-callback-retirement-preserved-with-91-retained-active',results['actual-91-pressure-real-release'][3]==0 and all(k[1]==1 for k in results['actual-91-pressure-real-release'][2]))
check('unqualified-future-release-graph-not-claimed-fixed',results['unqualified-future-true-release-old-M-path'][3]==1)
print(f'Source and neutral ownership invariants: {checks-fails}/{checks}')
raise SystemExit(bool(fails or wrong))
