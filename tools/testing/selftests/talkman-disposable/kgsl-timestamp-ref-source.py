#!/usr/bin/env python3
"""Read-only actual source and scalar ownership ledger; no kernel/device calls."""
from pathlib import Path
import re
import subprocess
import sys

root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[4]
src = (root/'drivers/gpu/msm/kgsl.c').read_text()
events = (root/'drivers/gpu/msm/kgsl_events.c').read_text()
# This exact source blob is shared by the public #78 and the normal aggregate.
prior = subprocess.check_output(['git', '-C', str(root), 'cat-file', 'blob',
                                 '60e9bcc9110fb05a4adaa930fffd079107691432'], text=True)
old_events = subprocess.check_output(['git', '-C', str(root), 'cat-file', 'blob',
                                      '3b21986610f5aa8d396ff7116c00a35c426fe16e'], text=True)

def section(text, signature):
    start = text.index(signature)
    return text[start:text.index('\n}', start) + 2]

def compact(text):
    return re.sub(r'\s+', '', re.sub(r'/\*.*?\*/', '', text, flags=re.S))

destroy_sig = 'static void kgsl_cmdbatch_sync_event_destroy(struct kref *kref)'
cb_sig = 'static void kgsl_cmdbatch_sync_func(struct kgsl_device *device,'
add_sig = 'static int kgsl_cmdbatch_add_sync_timestamp(struct kgsl_device *device,'
dtor = compact(section(src, destroy_sig))
old_dtor = compact(section(prior, destroy_sig))
cb = compact(section(src, cb_sig))
old_cb = compact(section(prior, cb_sig))
add = compact(section(src, add_sig))
old_add = compact(section(prior, add_sig))
owned = 'event->device=device;'
context_release = 'if(event->type==KGSL_CMD_SYNCPOINT_TYPE_TIMESTAMP)kgsl_context_put(event->context);'
callback_old_release = 'kgsl_context_put(event->context);'
refs = 'kref_init(&event->refcount);kref_get(&event->refcount);kref_get(&event->refcount);'
link = 'spin_lock(&cmdbatch->lock);list_add(&event->node,&cmdbatch->synclist);spin_unlock(&cmdbatch->lock);'
register = 'ret=kgsl_add_event(device,&context->events,sync->timestamp,kgsl_cmdbatch_sync_func,event);'
puts = 'kgsl_cmdbatch_sync_event_put(event);'
errored = ('if(ret){spin_lock(&cmdbatch->lock);list_del(&event->node);'
           'spin_unlock(&cmdbatch->lock);' + puts * 3 + 'returnret;}')
traced = 'trace_syncpoint_timestamp(cmdbatch,context,sync->timestamp);' + puts + 'return0;'
pre_event_done = 'done:kgsl_context_put(context);returnret;}'
post_owned = add.split(owned, 1)[1]
register_tail = post_owned.split(register, 1)[1]
add_worker = compact(section(events, 'int kgsl_add_event(struct kgsl_device *device,'))
worker_published = add_worker.split('_kgsl_context_get(context);', 1)[1]
worker = compact(section(events, 'static void _kgsl_event_worker(struct work_struct *work)'))
cancel = compact(section(events, 'void kgsl_cancel_event(struct kgsl_device *device,'))

checks = {
    'timestamp-only-context-release-before-batch-release':
        context_release + 'kgsl_cmdbatch_put(event->cmdbatch);kfree(event);' in dtor and
        dtor.replace(context_release, '', 1) == old_dtor,
    'callback-retires-list-and-callback-ref-not-context':
        cb == old_cb.replace(callback_old_release, '', 1) and callback_old_release not in cb,
    'existing-context-lookup-validation-and-event-initialization':
        add.split(owned, 1)[0] == old_add.split(owned, 1)[0] and
        add.count('kref_get(&cmdbatch->refcount);') == 1,
    'registration-list-callback-three-refs-before-publication':
        post_owned.startswith(refs + link + register),
    'existing-locked-list-publication-and-real-event-registration':
        link + register in post_owned,
    'registration-error-unlinks-before-releasing-three-refs':
        register_tail.startswith(errored),
    'success-keeps-registration-ref-through-trace':
        errored + traced in register_tail,
    'only-pre-event-errors-release-original-local-context':
        add.count('gotodone;') == 2 and 'gotodone;' not in post_owned and
        register_tail.endswith(traced + pre_event_done),
    'no-direct-free-or-extra-batch-put-after-event-ownership':
        'kfree(event)' not in post_owned and 'kgsl_cmdbatch_put(' not in post_owned,
    'no-post-publication-registration-error-from-worker-api':
        section(events, 'int kgsl_add_event(struct kgsl_device *device,') ==
        section(old_events, 'int kgsl_add_event(struct kgsl_device *device,') and
        re.findall(r'return[^;]+;', worker_published) == ['return0;', 'return0;'] and
        'kthread_queue_work(' in worker_published and 'list_add_tail(' in worker_published,
    'independent-worker-context-ref-held-through-callback':
        section(events, 'static void _kgsl_event_worker(struct work_struct *work)') ==
        section(old_events, 'static void _kgsl_event_worker(struct work_struct *work)') and
        worker.index('event->func(') < worker.index('kgsl_context_put(event->context);') <
        worker.index('kmem_cache_free('),
    'existing-cancel-signals-present-event-outside-event-kref-release':
        section(events, 'void kgsl_cancel_event(struct kgsl_device *device,') ==
        section(old_events, 'void kgsl_cancel_event(struct kgsl_device *device,') and
        'signal_event(device,event,KGSL_EVENT_CANCELLED);' in cancel,
    'existing-list-transfer-expire-fence-and-scheduling': all(
        section(src, sig) == section(prior, sig) for sig in (
            'static inline void kgsl_cmdbatch_sync_event_put(',
            'void kgsl_cmdbatch_destroy_object(struct kref *kref)',
            'static void kgsl_cmdbatch_sync_expire(struct kgsl_device *device,',
            'void kgsl_cmdbatch_destroy(struct kgsl_cmdbatch *cmdbatch)',
            'static void kgsl_cmdbatch_sync_fence_func(void *priv)',
            'static int kgsl_cmdbatch_add_sync_fence(struct kgsl_device *device,',
            'int kgsl_cmdbatch_add_sync(struct kgsl_device *device,')),
}
for name, ok in checks.items():
    print('PASS' if ok else 'FAIL', name)
assert all(checks.values()), f'{sum(checks.values())}/{len(checks)} source contracts'

# The source contracts above bind the real lifetime boundaries to this
# deliberately scalar ledger, not a running GPU, kernel or callback fixture.
from dataclasses import dataclass, replace

@dataclass(frozen=True)
class State:
    registration: str = 'trace'
    callback: str = 'start'
    teardown: str = 'splice'
    list_owner: str = 'synclist'
    refs: frozenset = frozenset(('R', 'L', 'C'))
    context: int = 1  # T: event's timestamp-target ref
    batch: int = 1    # B: event's command-batch ref
    worker: int = 1   # W: separate context ref held by registered kgsl_event
    releases: int = 0

def put(s, reason):
    assert reason in s.refs, (s, reason)
    r = s.refs - {reason}
    if r:
        return replace(s, refs=r)
    assert s.context == s.batch == 1 and s.releases == 0
    return replace(s, refs=r, context=0, batch=0, releases=1)

def moves(s):
    if s.registration == 'trace':
        assert 'R' in s.refs and s.context == s.batch == 1
        yield 'trace', replace(s, registration='put')
    elif s.registration == 'put':
        yield 'R put', replace(put(s, 'R'), registration='done')
    if s.callback == 'start':
        assert 'C' in s.refs and s.worker == 1 and s.context == 1
        yield 'callback trace', replace(s, callback='check')
    elif s.callback == 'check':
        if s.list_owner == 'synclist':
            yield 'callback unlinks', replace(s, callback='listput', list_owner='callback')
        else:
            assert s.list_owner in ('cancel', 'none')
            yield 'callback sees already unlinked', replace(s, callback='put')
    elif s.callback == 'listput':
        assert s.list_owner == 'callback'
        yield 'callback L put', replace(put(s,'L'), callback='put', list_owner='none')
    elif s.callback == 'put':
        assert s.worker == 1
        yield 'C put', replace(put(s, 'C'), callback='workerput')
    elif s.callback == 'workerput':
        assert s.worker == 1
        yield 'W put', replace(s, callback='done', worker=0)
    # This command batch is not submitted/published before registration returns.
    if s.teardown == 'splice' and s.registration == 'done':
        if s.list_owner == 'synclist':
            yield 'destroy splices', replace(s, teardown='cancel', list_owner='cancel')
        else:
            assert s.list_owner in ('callback', 'none')
            yield 'destroy sees empty', replace(s, teardown='done')
    elif s.teardown == 'cancel':
        assert s.list_owner == 'cancel' and 'L' in s.refs and s.context == s.batch == 1
        yield 'cancel call', replace(s, teardown='return')
    elif s.teardown == 'return':
        assert 'L' in s.refs and s.context == s.batch == 1
        yield 'cancel return', replace(s, teardown='put')
    elif s.teardown == 'put':
        yield 'destroy L put', replace(put(s, 'L'), teardown='done', list_owner='none')

complete = 0
traces = set()
def walk(s, seq=()):
    global complete
    if s.registration == s.callback == s.teardown == 'done':
        assert s.refs == frozenset() and s.context == s.batch == s.worker == 0
        assert s.releases == 1
        assert s.list_owner == 'none'
        complete += 1
        traces.add(seq)
        return
    nexts = list(moves(s))
    assert nexts, (s, seq)
    for event, st in nexts:
        if st.refs:
            assert st.context == st.batch == 1 and st.releases == 0
        else:
            assert st.context == st.batch == 0 and st.releases == 1
        walk(st, seq+(event,))
walk(State())
assert complete == len(traces)
# Registration failures: existing real kgsl_add_event errors before worker publication.
s = State(callback='done',teardown='done',worker=0,list_owner='none')
for ref in ('L','C','R'):
    s = put(s, ref)
assert not s.refs and s.context == s.batch == 0 and s.releases == 1 and s.worker == 0
# Early failures before event allocation leave only the local acquired context ref.
for early in ('future-own-timestamp', 'event-metadata-ENOMEM'):
    local_ctx_ref = 1
    local_ctx_ref -= 1
    assert local_ctx_ref == 0, early
print(f'PASS: {complete} scalar event/list/registration/worker ownership sequences; '
      '1 no-worker registration failure and 2 pre-event failure labels. '
      'No actual operations or concurrency.')
# Representative orders for audit, no actual thread execution.
for conditions in (
    lambda q: q.index('C put') < q.index('trace'),
    lambda q: 'destroy splices' in q and q.index('W put') < q.index('cancel call'),
    lambda q: 'destroy splices' in q and q.index('destroy L put') < q.index('callback trace'),
):
    row = next(q for q in sorted(traces) if conditions(q))
    print(' -> '.join(row))
