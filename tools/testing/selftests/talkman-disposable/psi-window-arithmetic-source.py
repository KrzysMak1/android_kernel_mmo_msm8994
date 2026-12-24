#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Exact source and neutral wide-integer oracle, no actual PSI/task operations."""
from pathlib import Path
from psi_kernfs_waitqueue_projection import normalize_waitqueue_read
from psi_window_arithmetic_projection import normalize_arithmetic_source
import itertools,random,re,subprocess,sys
ROOT=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
def read(p): return normalize_waitqueue_read(p,(ROOT/p).read_text())
def blob(sha): return subprocess.check_output(['git','-C',str(ROOT),'cat-file','blob',sha],text=True)
def fn(s,n):
 m=re.search(r'^[A-Za-z_][\w \t*]*?\b'+n+r'\([^;{}]*\)\s*\n\{',s,re.M)
 return '' if not m else s[m.start():s.index('\n}',m.end())+2]
def cp(s): return re.sub(r'\s+','',re.sub(r'/\*.*?\*/','',s,flags=re.S))
src=read('kernel/sched/psi.c'); old=blob('b9d9f141c4a768ff2960bd2e5aab5c01ac4f975a')
hdr=read('include/linux/psi_types.h'); oldhdr=blob('bff6009d21c715eaf1337822187d96f894281353')
# Independent raw forward projection from exact public preimage. Intentionally
# do not construct expected source using the older fixtures' inverse helper.
helper='''/* Exact floor(prev_growth * remaining / size) for windows up to 10s. */
static u64 window_interpolate(u64 prev_growth, u64 remaining, u64 size)
{
	u64 whole, rem, high, frac_rem;

	if (!prev_growth || !remaining)
		return 0;
	if (remaining == size)
		return prev_growth;
	if (prev_growth <= U32_MAX && remaining <= U32_MAX)
		return div64_u64(prev_growth * remaining, size);

	/*
	 * Divide first, then split the remainder product into radix-65536
	 * limbs. Both partial products fit u64 for size <= 10s in ns.
	 */
	whole = div64_u64_rem(prev_growth, size, &rem);
	high = div64_u64_rem(rem * (remaining >> 16), size, &frac_rem);
	return whole * remaining + (high << 16) +
		div64_u64((frac_rem << 16) + rem * (remaining & 0xffff), size);
}

'''
oldfn=fn(old,'window_update')
newfn=oldfn.replace('static u64 window_update(struct psi_window *win, u64 now, u64 value)',
                    'static bool window_update(struct psi_window *win, u64 now, u64 value,\n\t\t\t  u64 threshold)',1)
newfn=newfn.replace('\tu64 growth;\n','\tu64 growth;\n\tu64 remaining;\n',1)
oldtail='''	if (elapsed > win->size)
		window_reset(win, now, value, growth);
	else {
		u32 remaining;

		remaining = win->size - elapsed;
		growth += div64_u64(win->prev_growth * remaining, win->size);
	}

	return growth;
}'''
newtail='''	if (elapsed > win->size) {
		window_reset(win, now, value, growth);
		return growth >= threshold;
	}

	/* Compare the estimated sum without overflowing the addition. */
	remaining = win->size - elapsed;
	if (growth >= threshold)
		return true;
	return window_interpolate(win->prev_growth, remaining, win->size) >=
		threshold - growth;
}'''
assert newfn.count(oldtail)==1
newfn=newfn.replace(oldtail,newtail,1)
oldloop=fn(old,'update_triggers')
newloop=oldloop.replace('\t\tu64 growth;\n\n','',1).replace('\t\tgrowth = window_update(&t->win, now, total[t->state]);\n\t\tif (growth < t->threshold)\n','\t\tif (!window_update(&t->win, now, total[t->state], t->threshold))\n',1)
assert newloop!=oldloop
anchor='/*\n * PSI growth tracking window update and growth calculation routine.'
assert old.count(anchor)==old.count(oldfn)==old.count(oldloop)==1
expected=old.replace(anchor,helper+anchor,1).replace(oldfn,newfn,1).replace(oldloop,newloop,1)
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
H=cp(fn(src,'window_interpolate')); W=cp(fn(src,'window_update')); U=cp(fn(src,'update_triggers')); C=cp(fn(src,'psi_trigger_create'))
Exact=src==expected
Helper=H==cp(helper[helper.index('static u64'):].strip()) and ordered(H,'if(!prev_growth||!remaining)return0;','if(remaining==size)returnprev_growth;','if(prev_growth<=U32_MAX&&remaining<=U32_MAX)returndiv64_u64(prev_growth*remaining,size);','whole=div64_u64_rem(prev_growth,size,&rem);','high=div64_u64_rem(rem*(remaining>>16),size,&frac_rem);','returnwhole*remaining+(high<<16)+div64_u64((frac_rem<<16)+rem*(remaining&0xffff),size);')
Decision=W==cp(newfn) and ordered(W,'u64remaining;','elapsed=now-win->start_time;','growth=value-win->start_value;','if(elapsed>win->size){window_reset(win,now,value,growth);returngrowth>=threshold;}','remaining=win->size-elapsed;','if(growth>=threshold)returntrue;','returnwindow_interpolate(win->prev_growth,remaining,win->size)>=threshold-growth;')
Caller=U==cp(newloop) and src.count('window_update(')==2 and ordered(U,'if(group->polling_total[t->state]==total[t->state])continue;','new_stall=true;','if(!window_update(&t->win,now,total[t->state],t->threshold))continue;','if(now<t->last_event_time+t->win.size)continue;','if(cmpxchg(&t->event,0,1)==0)wake_up_interruptible(&t->event_wait);','t->last_event_time=now;','if(new_stall)memcpy(group->polling_total,total,sizeof(group->polling_total));','returnnow+group->poll_min_period;')
check('exact-raw-production-forward-projection',Exact)
check('unchanged-private-layout-header',hdr==oldhdr)
check('true-exact-interpolation-bound-and-fast-path',Helper)
check('private-exact-threshold-comparison-with-original-modular-reset',Decision)
check('sole-caller-threshold-only-original-group-and-event-flow',Caller)
check('actual-existing-positive-bounded-window-threshold',ordered(C,'if(window_us<WINDOW_MIN_US||window_us>WINDOW_MAX_US)returnERR_PTR(-EINVAL);','if(threshold_us==0||threshold_us>window_us)returnERR_PTR(-EINVAL);','t->threshold=threshold_us*NSEC_PER_USEC;','t->win.size=window_us*NSEC_PER_USEC;') and '#define WINDOW_MIN_US 500000' in src and '#define WINDOW_MAX_US 10000000' in src)
check('real-existing-64-bit-division-helper',read('include/linux/math64.h')==blob('69ed5f5e9f6e4a83f8c9226cb92d6ba7eafa17bd') and 'div64_u64_rem(u64 dividend, u64 divisor, u64 *remainder)' in read('include/linux/math64.h'))
for n in ('window_reset','init_triggers','init_pending_triggers','psi_poll_work','get_recent_times','collect_percpu_times','psi_schedule_poll_work','psi_task_change','psi_memstall_tick','psi_memstall_enter','psi_memstall_leave','psi_trigger_create','psi_trigger_destroy','psi_trigger_poll','psi_write','group_init','psi_cgroup_alloc','psi_cgroup_free'):
 check('unchanged:'+n,fn(src,n)==fn(old,n))
# Previous fixtures retain all original assertions. Their new import and
# narrow inverse projection lines are exact; #87 adds only a corresponding
# prior-fixture projection for #86, other old assertions remain untouched.
IMPORT='from psi_window_arithmetic_projection import normalize_arithmetic_source\n'
PROJECT='src=normalize_arithmetic_source(src)\n'
LEGACY='''# The arithmetic follow-up adds only these exact import/projection lines.
for arithmetic_line in ('from psi_window_arithmetic_projection import normalize_arithmetic_source\\n',
                        'src=normalize_arithmetic_source(src)\\n'):
 assert legacy.count(arithmetic_line)==1
 legacy=legacy.replace(arithmetic_line,'',1)
'''
for name,sha in (('psi-global-lifecycle-source.py','797c4ae982801d85f19e96936ba98325fcf24b81'),('psi-new-trigger-baseline-source.py','2aa8cc87376aa0beba891bdb4905dd332cf2b07a')):
 prior=blob(sha)
 oldanchor=next(l for l in prior.splitlines(keepends=True) if l.startswith("src=read('kernel/sched/psi.c'); old=blob("))
 nexttest=prior.replace('from pathlib import Path\n','from pathlib import Path\n'+IMPORT,1).replace(oldanchor,oldanchor+PROJECT,1)
 if name=='psi-new-trigger-baseline-source.py':
  a="legacy=read('tools/testing/selftests/talkman-disposable/psi-global-lifecycle-source.py')\n"
  nexttest=nexttest.replace(a,a+LEGACY,1)
 check('unchanged-prior-assertions-exact-projection:'+name,read('tools/testing/selftests/talkman-disposable/'+name)==nexttest)
check('exact-recognized-inverse-of-arithmetic-only',normalize_arithmetic_source(expected)==old and normalize_arithmetic_source(old)==old and normalize_arithmetic_source(expected+'\n/* unrelated */\n')==old+'\n/* unrelated */\n')
try:
 normalize_arithmetic_source(expected.replace('rem * (remaining >> 16)','rem * (remaining >> 15)',1))
 rejected=False
except AssertionError: rejected=True
check('inverse-rejects-unapproved-arithmetic-change',rejected)
actual=Exact and Helper and Decision and Caller
# Pure scalar integer algorithm against independent arbitrary-width floor
# oracle. No real kernel code or monitoring/pressure/time/process operations.
M=(1<<64)-1; U32=(1<<32)-1; B=1<<16
fast=slow=zero=equal=0
def interp(x,b,d):
 global fast,slow,zero,equal
 assert 0<=x<=M and 0<=b<=d and 0<d<=10_000_000_000
 if not actual: return ((x*(b&U32))&M)//d
 if not x or not b: zero+=1; return 0
 if b==d: equal+=1; return x
 if x<=U32 and b<=U32:
  fast+=1; p=x*b; assert p<=M; return p//d
 slow+=1
 q,r=divmod(x,d); whole=q*b; assert whole<=x
 H,L=b>>16,b&(B-1); t=r*H; assert t<1_525_870_000_000_000
 hq,hr=divmod(t,d); tail=(hr<<16)+r*L; assert tail<1_310_710_000_000_000
 frac=(hq<<16)+tail//d; result=whole+frac
 assert frac<=r and result<=x
 return result
windows=(500_000_000,500_001_000,999_999_000,1_000_000_000,1_000_001_000,4_294_967_000,4_294_967_295,4_294_967_296,4_294_967_297,4_294_968_000,9_999_999_000,10_000_000_000)
cases=errors=old_mismatch=wide_mismatch=0
for d in windows:
 for b in sorted({0,1,2,min(65535,d),min(65536,d),min(65537,d),min(U32-1,d),min(U32,d),min(U32+1,d),d//100,d//2,d-1,d}):
  lim=M//max(b,1)
  for x in sorted({0,1,2,65535,65536,65537,U32-1,U32,U32+1,d-1,d,d+1,lim-1,lim,min(M,lim+1),M-1,M}):
   want=x*b//d; errors+=interp(x,b,d)!=want
   old_mismatch+=((x*(b&U32))&M)//d!=want; wide_mismatch+=((x*b)&M)//d!=want; cases+=1
rng=random.Random(0x505349)
for i in range(100000):
 d=rng.randrange(500000,10000001)*1000; b=rng.randrange(d+1)
 x=(rng.randrange(U32+1) if i%4==0 else rng.randrange(M+1))
 errors+=interp(x,b,d)!=x*b//d; cases+=1
print(f'Interpolation oracle: {cases} cases, {errors} errors; original boundary mismatch {old_mismatch}, widen-only {wide_mismatch}; zero/equal/fast/fallback {zero}/{equal}/{fast}/{slow}')
check('exact-wide-floor-all-paths',cases==102078 and errors==0 and old_mismatch>0 and wide_mismatch>0 and min(zero,equal,fast,slow)>0)
# Existing modular time/value differences and unchanged reset state. The
# oracle computes mathematical wide sum, not overflowed u64 intermediate.
def candidate(now,start,value,start_value,prev,d,threshold):
 elapsed=(now-start)&M; growth=(value-start_value)&M
 if elapsed>d: return growth>=threshold,(now,value,growth)
 if not actual: return ((growth+interp(prev,d-elapsed,d))&M)>=threshold,(start,start_value,prev)
 if growth>=threshold: return True,(start,start_value,prev)
 return interp(prev,d-elapsed,d)>=threshold-growth,(start,start_value,prev)
def oracle(now,start,value,start_value,prev,d,threshold):
 elapsed=(now-start)&M; growth=(value-start_value)&M
 if elapsed>d: return growth>=threshold,(now,value,growth)
 return growth+prev*(d-elapsed)//d>=threshold,(start,start_value,prev)
count=wrong=wrap=overflow_sum=reset=0
for d in windows:
 for elapsed,delta,prev in itertools.product((0,1,d//2,d-1,d,d+1,d*5,M),(0,1,999,1000,70_000_000,d,M-1,M),(0,1,d,50_000_000_000,M)):
  for start,start_value in ((1000,10),(M-100,M-100)):
   now=(start+elapsed)&M; value=(start_value+delta)&M
   wrap+=now<start or value<start_value; reset+=elapsed>d
   if elapsed<=d: overflow_sum+=delta+prev*(d-elapsed)//d>M
   for threshold in (1000,min(d,70_000_000),min(d,700_000_000),d):
    wrong+=candidate(now,start,value,start_value,prev,d,threshold)!=oracle(now,start,value,start_value,prev,d,threshold); count+=1
for i in range(100000):
 d=rng.randrange(500000,10000001)*1000; start=rng.randrange(M+1); start_value=rng.randrange(M+1)
 elapsed=rng.randrange(3*d+1) if i%2 else rng.randrange(M+1); delta=rng.randrange(M+1); prev=rng.randrange(M+1)
 now=(start+elapsed)&M; value=(start_value+delta)&M; threshold=rng.randrange(1,d//1000+1)*1000
 wrong+=candidate(now,start,value,start_value,prev,d,threshold)!=oracle(now,start,value,start_value,prev,d,threshold); count+=1
print(f'Threshold/reset oracle: {count} cases, {wrong} mismatches; boundary wraps {wrap}, resets {reset}, nonrepresentable mathematical sums {overflow_sum}')
check('exact-threshold-and-original-modular-reset',count==130720 and wrong==0 and min(wrap,reset,overflow_sum)>0)
print(f'Source and neutral arithmetic invariants: {checks-fails}/{checks}')
raise SystemExit(bool(fails or errors or wrong))
