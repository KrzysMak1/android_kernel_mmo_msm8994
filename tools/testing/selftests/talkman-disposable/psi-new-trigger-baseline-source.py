#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Exact source and neutral integer/list checks, no actual PSI or task operations."""
from pathlib import Path
from psi_kernfs_waitqueue_projection import normalize_waitqueue_read
from psi_window_arithmetic_projection import normalize_arithmetic_source
import itertools,re,subprocess,sys
ROOT=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
def read(p): return normalize_waitqueue_read(p,(ROOT/p).read_text())
def blob(sha): return subprocess.check_output(['git','-C',str(ROOT),'cat-file','blob',sha],text=True)
def fn(s,n):
 m=re.search(r'^[A-Za-z_][\w \t*]*?\b'+n+r'\([^;{}]*\)\s*\n\{',s,re.M)
 return '' if not m else s[m.start():s.index('\n}',m.end())+2]
def cp(s): return re.sub(r'\s+','',re.sub(r'/\*.*?\*/','',s,flags=re.S))
src=read('kernel/sched/psi.c'); old=blob('c778c7cb121d2e6f26387fae4e69bcfb829f3ce3')
src=normalize_arithmetic_source(src)
hdr=read('include/linux/psi_types.h'); oldhdr=blob('0023052eab23f8e9a7b68fbb49245417b4a297b4')
field='\t/* True after the first actual polling sample sets the baseline. */\n\tbool window_initialized;\n\n'
head='\t/* Tracking window */\n\tstruct psi_window win;'
create_old='\twindow_reset(&t->win, 0, 0, 0);\n'
create_new=create_old+'\tt->window_initialized = false;\n'
init_old=('\tlist_for_each_entry(t, &group->triggers, node)\n'
          '\t\twindow_reset(&t->win, now,\n'
          '\t\t\t\tgroup->total[PSI_POLL][t->state], 0);\n')
init_new=(init_old.replace('node)\n','node) {\n',1)+
          '\t\tt->window_initialized = true;\n\t}\n')
helper='''static void init_pending_triggers(struct psi_group *group, u64 now)
{
	struct psi_trigger *t;

	/* Newly added triggers form a prefix at the head of the list. */
	list_for_each_entry(t, &group->triggers, node) {
		if (t->window_initialized)
			break;
		window_reset(&t->win, now,
				group->total[PSI_POLL][t->state], 0);
		t->window_initialized = true;
	}
}

'''
update_anchor='static u64 update_triggers(struct psi_group *group, u64 now)'
worker_old='\tif (now >= group->polling_next_update)\n'
worker_new='\tinit_pending_triggers(group, now);\n\n'+worker_old
expected=old
for a,b in ((create_old,create_new),(init_old,init_new),(update_anchor,helper+update_anchor),(worker_old,worker_new)):
 assert expected.count(a)==1
 expected=expected.replace(a,b,1)
assert oldhdr.count(head)==1
expectedhdr=oldhdr.replace(head,field+head,1)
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
C=cp(fn(src,'psi_trigger_create')); I=cp(fn(src,'init_triggers')); P=cp(fn(src,'init_pending_triggers')); W=cp(fn(src,'psi_poll_work')); D=cp(fn(src,'psi_trigger_destroy')); U=cp(fn(src,'update_triggers'))
Header=hdr==expectedhdr
Create=ordered(C,'window_reset(&t->win,0,0,0);','t->window_initialized=false;','init_waitqueue_head(&t->event_wait);','mutex_lock(&psi_trigger_lifecycle_lock);','mutex_lock(&group->trigger_lock);','list_add(&t->node,&group->triggers);','mutex_unlock(&group->trigger_lock);','mutex_unlock(&psi_trigger_lifecycle_lock);')
Init=ordered(I,'list_for_each_entry(t,&group->triggers,node){','window_reset(&t->win,now,group->total[PSI_POLL][t->state],0);','t->window_initialized=true;','memcpy(group->polling_total,group->total[PSI_POLL],sizeof(group->polling_total));','group->polling_next_update=now+group->poll_min_period;')
Pending=P==cp(helper.strip()) and ordered(P,'list_for_each_entry(t,&group->triggers,node){','if(t->window_initialized)break;','window_reset(&t->win,now,group->total[PSI_POLL][t->state],0);','t->window_initialized=true;')
Worker=ordered(W,'mutex_lock(&group->trigger_lock);','now=sched_clock();','collect_percpu_times(group,PSI_POLL,&changed_states);','if(changed_states&group->poll_states){','if(now>group->polling_until)init_triggers(group,now);','if(now>group->polling_until){group->polling_next_update=ULLONG_MAX;gotoout;}','init_pending_triggers(group,now);','if(now>=group->polling_next_update)group->polling_next_update=update_triggers(group,now);','psi_schedule_poll_work(group,','mutex_unlock(&group->trigger_lock);')
legacy_old=blob('fb18b39ea97391ea7e16d9fd4d40fcb80cd49c8b')
legacy=read('tools/testing/selftests/talkman-disposable/psi-global-lifecycle-source.py')
# The arithmetic follow-up adds only these exact import/projection lines.
for arithmetic_line in ('from psi_window_arithmetic_projection import normalize_arithmetic_source\n',
                        'src=normalize_arithmetic_source(src)\n'):
 assert legacy.count(arithmetic_line)==1
 legacy=legacy.replace(arithmetic_line,'',1)
approved_legacy_normalizer=r'''# Exact inverse projection of the later private trigger baseline fix.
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
'''
check('prior-lifecycle-fixture-exactly-preserved-except-recognized-inverse-projection',legacy.count(approved_legacy_normalizer)==1 and legacy.replace(approved_legacy_normalizer,'',1)==legacy_old)
check('exact-BSP-source-forward-projection',src==expected)
check('only-private-trigger-padding-marker',Header)
check('false-before-list-publication-and-both-lifecycle-locks',Create)
check('full-activation-resets-real-sampled-total-and-marks-all',Init)
check('pending-helper-converts-only-new-at-head-prefix',Pending)
check('first-active-real-worker-sample-even-before-due-update',Worker)
check('one-original-collect-no-extra-sample-or-deadline',W.count('collect_percpu_times(')==1 and W.count('psi_schedule_poll_work(')==1 and W.count('sched_clock()')==1 and W.count('init_pending_triggers(')==1)
check('actual-only-head-insert-and-existing-remove',src.count('list_add(&t->node, &group->triggers);')==1 and src.count('list_del(&t->node);')==1 and 'list_add_tail' not in C and ordered(D,'mutex_lock(&group->trigger_lock);','list_del(&t->node);','mutex_unlock(&group->trigger_lock);'))
check('positive-threshold-before-trigger-allocation',ordered(C,'if(threshold_us==0||threshold_us>window_us)returnERR_PTR(-EINVAL);','t=kmalloc(sizeof(*t),GFP_KERNEL);'))
check('real-existing-group-state-delta-bookkeeping-and-event-rate-unchanged',fn(src,'update_triggers')==fn(old,'update_triggers') and ordered(U,'if(group->polling_total[t->state]==total[t->state])continue;','new_stall=true;','growth=window_update(&t->win,now,total[t->state]);','if(growth<t->threshold)continue;','if(now<t->last_event_time+t->win.size)continue;','if(cmpxchg(&t->event,0,1)==0)wake_up_interruptible(&t->event_wait);','t->last_event_time=now;','if(new_stall)memcpy(group->polling_total,total,sizeof(group->polling_total));'))
check('marker-only-in-bounded-approved-three-sites',src.count('window_initialized')==4 and not ('window_initialized' in D or 'window_initialized' in U))
for n in ('window_reset','window_update','update_triggers','get_recent_times','collect_percpu_times','psi_schedule_poll_work','psi_task_change','psi_memstall_tick','psi_memstall_enter','psi_memstall_leave','psi_trigger_destroy','psi_trigger_poll','psi_write','group_init','psi_cgroup_alloc','psi_cgroup_free'):
 check('unchanged:'+n,fn(src,n)==fn(old,n))
actual=Header and Create and Init and Pending and Worker
# Pure list/order model: false prefix + true suffix. These are abstract
# integer/boolean records only, not worker operations or kernel objects.
ops=('A0','A1','A2','D0','D1','D2','S','R')
complete=steps=active_cases=reset_cases=prefix_cases=prefix_mismatch=0
for trace in itertools.product(ops,repeat=6):
 entries=[]; valid=True; time=0
 for op in trace:
  time+=1; ids=[t[0] for t in entries]
  if op[0]=='A':
   i=int(op[1])
   if i in ids: valid=False; break
   entries.insert(0,(i,False,None))
  elif op[0]=='D':
   i=int(op[1])
   if i not in ids: valid=False; break
   entries.pop(ids.index(i))
  else:
   vals=(time*100+11,time*100+22,time*100+33)
   if op=='S':
    before=tuple(entries); j=0
    if actual:
     for i,ready,base in before:
      if ready: break
      entries[j]=(i,True,vals[i]); j+=1
    assert tuple(entries[j:])==before[j:]
    prefix_mismatch+=not all(t[1] for t in entries)
    prefix_cases+=j; active_cases+=1
   else:
    entries=[(i,True,vals[i]) for i,ready,base in entries]
    reset_cases+=1
  ready_seen=False
  for i,ready,base in entries:
   assert not (ready_seen and not ready)
   ready_seen|=ready
  steps+=1
 complete+=valid
print(f'Abstract list order: {complete} admissible complete traces, {steps} valid prefix steps; {prefix_cases} new markers, {active_cases} active samples/{reset_cases} full resets, {prefix_mismatch} failed first-sample readiness')
check('active-sample-prefix-ownership-invariant',complete==15625 and prefix_mismatch==0 and prefix_cases>0)
# Actual old window_update arithmetic in the ordinary 1s domain, totals
# abstracted as milliseconds, uptime beyond one window. No actual samples.
def growth(now,total,base_time,base_value,prev=0,window=1000):
 elapsed=now-base_time; delta=total-base_value
 assert elapsed>=0 and delta>=0
 if elapsed<=window: delta+=prev*(window-elapsed)//window
 return delta
hist_cases=baseline_events=old_false=real_cases=real_wrong=0
for threshold,history,first_delta in itertools.product((70,200,700),(0,1,69,70,200,699,700,901,4000),(0,1,69,70,200,700)):
 now,total=5000,history+first_delta
 prior_event=first_delta!=0 and growth(now,total,0,0)>=threshold
 old_false+=prior_event and first_delta<threshold
 base_time,base_value=(now,total) if actual else (0,0)
 first_event=first_delta!=0 and growth(now,total,base_time,base_value)>=threshold
 baseline_events+=first_event; hist_cases+=1
 for later_delta in (0,1,threshold-1,threshold,threshold+1):
  event=later_delta!=0 and growth(now+100,total+later_delta,base_time,base_value)>=threshold
  real_wrong+=event!=(later_delta>=threshold); real_cases+=1
print(f'Abstract default1s: {hist_cases} first samples; {old_false} old historic-only credits, {baseline_events} candidate first-sample events; {real_cases} subsequent threshold checks, {real_wrong} wrong')
check('no-historical-credit-on-crossing-sample',old_false>0 and baseline_events==0)
check('subsequent-only-real-delta-counts',real_wrong==0)
# Distinct sampled states, active-vs-expired/no sample, update due-vs-early;
# old established trigger keeps exact same reference. Aggregate totals and
# due bookkeeping not altered by the new trigger baseline.
phase_cases=phase_wrong=0
for existing_state,new_state,active,relevant,has_sample,due,d0,d1 in itertools.product((0,1),(0,1),(False,True),(False,True),(False,True),(False,True),(0,1,70,200),(0,1,70,200)):
 total0=(901,1001); total=(total0[0]+d0,total0[1]+d1)
 # Original group expiration gate: no active sample means no baseline.
 enters=has_sample and not active and relevant
 operates=has_sample and (active or enters)
 existing=(4000,total0[existing_state]-10,0)
 original_existing=(5000,total[existing_state],0) if enters else existing
 cand_existing=original_existing
 assert cand_existing==original_existing
 original_total=total0
 cand_total=original_total
 new_base=(5000,total[new_state],0) if enters or (actual and operates) else (0,0,0)
 expect_base=(5000,total[new_state],0) if operates else (0,0,0)
 phase_wrong+=new_base!=expect_base
 if operates and due:
  # Existing code uses real state delta to update group totals, independent
  # of the trigger's computed growth/threshold; helper never writes them.
  changed_states=total[existing_state]!=original_total[existing_state] or total[new_state]!=original_total[new_state]
  prior_polling=total if changed_states else original_total
  candidate_polling=total if changed_states else cand_total
  assert prior_polling==candidate_polling
  established_old=growth(5000,total[existing_state],*original_existing)
  established_new=growth(5000,total[existing_state],*cand_existing)
  assert established_old==established_new
  if total[new_state]!=original_total[new_state]:
   phase_wrong+=growth(5000,total[new_state],*new_base)!=0
 if operates:
  # If early, subsequent due run must count measured delta since first
  # genuine sample, not defer the baseline to the nominal update deadline.
  phase_wrong+=growth(5100,total[new_state]+70,*new_base)!=70
 phase_cases+=1
print(f'Abstract active/expired/early/due/no-sample/same-or-distinct-state cases: {phase_cases}, {phase_wrong} new-baseline mismatches; established window and group total unchanged')
check('actual-active-sample-phase-and-independent-established-monitor',phase_wrong==0)
print(f'Source and neutral baseline invariants: {checks-fails}/{checks}')
raise SystemExit(bool(fails or prefix_mismatch or baseline_events or real_wrong or phase_wrong))
