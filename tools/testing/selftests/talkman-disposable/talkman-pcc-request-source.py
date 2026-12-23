#!/usr/bin/env python3
"""Read-only actual source and scalar PCC request ledger; no display operations."""
from pathlib import Path
import re
import subprocess
import sys

root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[4]
base = root/'drivers/video/msm/mdss'
src = (base/'mdss_mdp_overlay.c').read_text()
hdr = (base/'mdss_mdp.h').read_text()
pp = (base/'mdss_mdp_pp.c').read_text()
# Exact common public parent source blobs; don't require a local commit ID.
def blob(sha):
    return subprocess.check_output(['git', '-C', str(root), 'cat-file', 'blob', sha], text=True)
old = blob('cf8a12f0ec318c93186fd938ff06c9ab203eb900')
oldhdr = blob('a4c191699c9bf47d4bdf38e4c7c89cbb9689e43d')
oldpp = blob('fc70cba2e07a07e1aaa36fd17bde0d24fef79901')

def section(s, signature):
    start = s.index(signature)
    return s[start:s.index('\n}', start) + 2]

def compact(s):
    return re.sub(r'\s+', '', re.sub(r'/\*.*?\*/', '', s, flags=re.S))

# Extract a whole function by name independent of the approved return type.
def function(s, name):
    match = re.search(r'^(?:static )?\w+ '+name+r'\([^;{}]*\)\n\{', s, re.M)
    assert match, name
    return compact(s[match.start():s.index('\n}', match.end()) + 2])

def original(name):
    return function(old, name)

flag = 'mdp5_data->talkman_pcc_full_frame'
set1 = 'atomic_xchg(&'+flag+',1);'
claim = 'boolpcc_full_frame=atomic_xchg(&'+flag+',0);'
init = 'atomic_set(&'+flag+',0);'
writer = function(src, 'talkman_pcc_apply')
initializer = function(src, 'mdss_mdp_overlay_init')
roi = function(src, '__validate_and_set_roi')
queue = function(src, '__overlay_queue_pipes')
cleanup = function(src, 'mdss_mdp_overlay_cleanup')
requeue = function(src, '__overlay_kickoff_requeue')
kickoff = function(src, 'mdss_mdp_overlay_kickoff')
config = function(pp, 'mdss_mdp_pcc_config')
new_writer = 'ret=mdss_mdp_pcc_config(&cfg,&copyback);if(!ret&&mdp5_data)'+set1
old_writer = 'if(mdp5_data)'+flag+'=true;ret=mdss_mdp_pcc_config(&cfg,&copyback);'
new_queue = 'ret=__overlay_queue_pipes(mfd,pcc_full_frame?&pcc_frame_failed:NULL);if(IS_ERR_VALUE(ret))pcc_frame_failed=true;'
new_cleanup_queue = 'if(IS_ERR_VALUE(mdss_mdp_pipe_queue_data(pipe,NULL)))pcc_frame_failed=true;'
new_wait = 'ret=mdss_mdp_display_wait4comp(mdp5_data->ctl);if(ret)pcc_frame_failed=true;'
new_cleanup = 'if(mdss_mdp_overlay_cleanup(mfd,&destroy_pipes))pcc_frame_failed=true;'
rearm = 'if(pcc_full_frame&&(pcc_frame_failed||IS_ERR_VALUE(ret)))'+set1
normalized_kickoff = (kickoff.replace('boolpcc_full_frame;boolpcc_frame_failed=false;', '', 1)
    .replace('pcc_full_frame=__validate_and_set_roi(mfd,data);', '__validate_and_set_roi(mfd,data);', 1)
    .replace(new_cleanup_queue, 'mdss_mdp_pipe_queue_data(pipe,NULL);', 1)
    .replace(new_queue, 'ret=__overlay_queue_pipes(mfd);', 1)
    .replace(new_wait, 'ret=mdss_mdp_display_wait4comp(mdp5_data->ctl);', 1)
    .replace(new_cleanup, 'mdss_mdp_overlay_cleanup(mfd,&destroy_pipes);', 1)
    .replace(rearm, '', 1))
checks = {
    'private-atomic-pending-request': 'atomic_ttalkman_pcc_full_frame;' in compact(hdr),
    'private-header-only-approved-type-and-include':
        compact(hdr).replace('#include<linux/atomic.h>', '', 1).replace('atomic_ttalkman_pcc_full_frame;', 'booltalkman_pcc_full_frame;', 1) == compact(oldhdr),
    'explicit-prepublication-initialization':
        init in initializer and initializer.index(init) < initializer.index('mfd->mdp.private1=mdp5_data;') and
        initializer.replace(init, '', 1) == original('mdss_mdp_overlay_init'),
    'publish-only-after-genuine-cache-success':
        new_writer in writer and writer.replace(new_writer, old_writer, 1) == original('talkman_pcc_apply'),
    'existing-cache-write-and-validation-not-modified':
        config == compact(section(oldpp, 'int mdss_mdp_pcc_config(')) and
        'mdss_pp_res->pcc_disp_cfg[disp_num]=*config;' in config and
        'mdss_pp_res->pp_disp_flags[disp_num]|=PP_FLAGS_DIRTY_PCC;' in config,
    'atomic-claim-once-and-return-local-ownership':
        claim in roi and 'if(pcc_full_frame){gotoset_roi;}' in roi and
        roi.endswith('mdss_mdp_set_roi(ctl,&l_roi,&r_roi);returnpcc_full_frame;}'),
    'unchanged-full-and-partial-roi-geometry':
        roi.replace('staticbool', 'staticvoid', 1).replace(claim, '', 1)
          .replace('if(pcc_full_frame){gotoset_roi;}', 'if('+flag+'){'+flag+'=false;gotoset_roi;}', 1)
          .replace('returnpcc_full_frame;', '', 1) == original('__validate_and_set_roi'),
    'explicit-inner-queue-error-reporting-only':
        'bool*queue_failed' in queue and 'if(IS_ERR_VALUE(ret)){if(queue_failed)*queue_failed=true;' in queue and
        queue.replace(',bool*queue_failed','',1).replace('if(queue_failed)*queue_failed=true;','',1) == original('__overlay_queue_pipes'),
    'early-queue-result-preserved-and-latched': new_queue in kickoff,
    'existing-recovery-requeue-does-not-change-flow':
        '__overlay_queue_pipes(mfd,NULL);' in requeue and
        requeue.replace('__overlay_queue_pipes(mfd,NULL);','__overlay_queue_pipes(mfd);',1) == original('__overlay_kickoff_requeue'),
    'precommit-cleanup-observes-original-pipe-error': new_cleanup_queue in kickoff,
    'wait-error-observed-without-changing-wait-or-return': new_wait in kickoff,
    'postcleanup-recovery-result-only':
        cleanup.endswith('mutex_unlock(&mdp5_data->list_lock);returnrecovery_mode;}') and
        cleanup.replace('staticbool','staticvoid',1).replace('returnrecovery_mode;','',1) == original('mdss_mdp_overlay_cleanup') and
        new_cleanup in kickoff,
    'rearm-only-claimed-explicit-failure-after-existing-cleanup':
        new_cleanup+rearm in kickoff.replace('ATRACE_END("overlay_cleanup");','',1),
    'exact-existing-kickoff-return-lock-secure-wb-notify-power-flow':
        normalized_kickoff == original('mdss_mdp_overlay_kickoff'),
    'no-other-clear-or-publication-site':
        src.count('talkman_pcc_full_frame') == 4 and
        src.count('atomic_xchg(&mdp5_data->talkman_pcc_full_frame, 0)') == 1,
    'existing-three-store-rollbacks-and-callback': all(function(src,n)==original(n) for n in (
        'talkman_rgb_store','talkman_pcc_matrix_store','talkman_pcc_format_store','mdss_mdp_commit_cb')),
}
for name, ok in checks.items():
    print('PASS' if ok else 'FAIL', name)
assert all(checks.values()), f'{sum(checks.values())}/{len(checks)} source contracts'

# Scalar bookkeeping only: no ACK of optical presentation, no actual threads,
# IOCTL, framebuffer, locks, driver calls or device activity.
from itertools import product

# A successful write creates an obligation only on its publication step (cache
# accepted earlier). Claimed tokens are tracked by each attempt, so a failed
# attempt must rearm them. A newer writer may coexist with an older attempt.
# Accepted attempt means NO EXPLICIT ERROR in the existing path, not display ACK.
failures = ('queue-exposed', 'queue-internal', 'cleanup-queue', 'commit',
            'wait', 'cleanup-recovery', 'final-return')
results = ('no-explicit-error', 'early-before-claim') + failures

# Generate interleavings of two serialized writers and two frame attempts.
# W1 cache+publish then W2 cache+publish; claim/finish of each independently.
def orderings(chains, prefix=()):
    if not any(chains):
        yield prefix
    for i, chain in enumerate(chains):
        if chain:
            rest=list(chains);rest[i]=chain[1:]
            yield from orderings(tuple(rest),prefix+(chain[0],))

orders=list(orderings((('W1-cache','W1-publish','W2-cache','W2-publish'),
                       ('F1-claim','F1-finish'),('F2-claim','F2-finish'))))
assert len(orders)==420
cases=0
witness={'later-writer-during-success':False,'later-writer-during-failure':False,
         'unclaimed-failure-no-request':False,'early-failure-preserves-request':False}
for writer_results, frame_results in product(product((False, True), repeat=2),product(results,repeat=2)):
    for order in orders:
        flag=0; pending=set(); published=set(); captured={}; accepted=set(); cache=set()
        for step in order:
            ident,op=step.split('-'); i=int(ident[1])-1
            prior_flag=flag; prior_pending=pending.copy()
            if ident[0]=='W':
                if op=='cache':
                    if writer_results[i]: cache.add(ident)
                else:
                    assert (ident in cache)==writer_results[i]
                    if writer_results[i]:
                        flag=1; pending.add(ident); published.add(ident)
                    else:
                        # Failure must neither set nor clear earlier requests.
                        assert flag==prior_flag and pending==prior_pending
            else:
                outcome=frame_results[i]
                if op=='claim':
                    if outcome=='early-before-claim':
                        captured[ident]=set()
                        if pending: witness['early-failure-preserves-request']=True
                    else:
                        # The actual exchange is a single abstract step.
                        claimed=flag; flag=0
                        captured[ident]=pending; pending=set()
                        assert bool(captured[ident])==bool(claimed)
                else:
                    held=captured.pop(ident)
                    if outcome in failures and held:
                        if pending: witness['later-writer-during-failure']=True
                        flag=1; pending|=held
                    elif outcome=='no-explicit-error':
                        if held and pending: witness['later-writer-during-success']=True
                        accepted|=held
                    elif not held and outcome in failures and not prior_pending:
                        witness['unclaimed-failure-no-request']=True
                    # No completion clears a new request. An early/no-claim
                    # error never manufactures a request; real claimed error
                    # retains its obligation until another attempt.
                    assert prior_pending<=pending
                    if not held: assert flag==prior_flag
            assert bool(flag)==bool(pending)
            in_flight=set().union(*captured.values())
            assert published==pending|in_flight|accepted
            assert not (pending&in_flight or pending&accepted or in_flight&accepted)
        assert not captured and published==pending|accepted
        assert published=={'W'+str(i+1) for i,r in enumerate(writer_results) if r}
        cases+=1
assert all(witness.values()),witness
print(f'PASS: {cases} pure scalar orders across 2 serialized writers and 2 attempts; '
      f'{len(orders)} label orders, 4 writer result pairs, {len(results)**2} attempt result pairs.')
print('PASS: new writer survives both successful/failed prior attempt; '
      'early failure never claims; unclaimed explicit error never creates request.')
print('No actual threads, display, memory/driver calls, operation or ACK/optical proof.')
