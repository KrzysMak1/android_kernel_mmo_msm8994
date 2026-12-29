#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Owner exact source delta and unchanged historical source/neutral tests.

No mount, cgroup, scheduler, signal, freezer or kernel operation is made.
Historical results qualify the explicit inverse projection, not owner runtime.
"""
import argparse
import hashlib
from pathlib import Path
import re
import runpy
import subprocess
import sys

BASE = '661287340927de0b0063c9440070f89b229c1ac6'
OWNER = 'dce19c6e494a80ff8dc3f4f1202c44fe2e1924eb'
FIXTURES = 'tools/testing/selftests/talkman-disposable'
PATCHES = {
    'kernel/cgroup.c': (17, '501b9019f38e505d061c731928a654bea2e3f8ac3c8f690f966cab4161b265bb'),
    'include/linux/cgroup.h': (1, 'bf3135802db9f614fe441dfc15a5e305f9d64ed19b2e0317dad0f716809e5890'),
    'include/linux/cgroup-defs.h': (3, '299108d28a3cc4a23b850016045ec4ca087e55d02db9f182d9d407e58487f4d7'),
    'kernel/fork.c': (2, '4d0cc0d3c4054430b178c8652f9efe1781cacc4140f57e6f2cbf89b68e10a40f'),
    'fs/kernfs/file.c': (1, 'f47e30b4635d29474a1e160000ff0eca6c0c9d8eabcf588a772394559a2e2681'),
    'kernel/sched/psi.c': (3, 'b1706d81dbfd42962475a8823f7e6807cfc607a7f1b606786bae9f29458a077c'),
}
TESTS = [s + '-source.py' for s in (
    'cgroup-descendant-count', 'cgroup-task-accounting', 'cgroup-noop-release',
    'cgroup-psi-prepub', 'psi-cgroup-active-lock', 'psi-global-lifecycle',
    'psi-kernfs-waitqueue', 'psi-new-trigger-baseline', 'psi-window-arithmetic',
)]
HELPERS = [s + '_projection.py' for s in (
    'cgroup_noop_release', 'psi_cgroup_active_lock', 'psi_kernfs_waitqueue',
    'psi_window_arithmetic',
)]

def require(ok, label):
    if not ok:
        raise AssertionError(label)

def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args])

def parse_patch(patch):
    hunks = []
    for line in patch.splitlines(keepends=True):
        match = re.match(rb'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@', line)
        if match:
            hunks.append([int(match[1]), int(match[2] or 1), int(match[3]), int(match[4] or 1), [], []])
        elif hunks:
            require(line[:1] in (b'-', b'+'), 'unexpected patch body')
            hunks[-1][4 if line[:1] == b'-' else 5].append(line[1:])
    return hunks

def apply(src, hunks, reverse=False):
    lines = src.splitlines(keepends=True)
    out, pos = [], 0
    for a, n, b, m, x, y in hunks:
        require(len(x) == n and len(y) == m, 'patch hunk count')
        if reverse:
            a, n, b, m, x, y = b, m, a, n, y, x
        i, j = (a-1 if n else a), (b-1 if m else b)
        require(pos <= i and len(out) + i - pos == j and lines[i:i+n] == x, 'patch exact range/preimage')
        out.extend(lines[pos:i]); out.extend(y); pos = i+n
    return b''.join(out + lines[pos:])

def projection(root, verbose=False):
    mapped = {}
    for path, (count, digest) in PATCHES.items():
        old = git(root, 'show', BASE + ':' + path)
        owner = git(root, 'show', OWNER + ':' + path)
        actual = (root/path).read_bytes()
        require(actual == owner, 'unexpected owner source: ' + path)
        # Exact full object IDs keep the pinned diff independent of repository growth.
        patch = git(root, 'diff', '--no-ext-diff', '--no-renames', '--full-index',
                    '--no-color', '--no-textconv', '--diff-algorithm=myers',
                    '--indent-heuristic', '--inter-hunk-context=0',
                    '--src-prefix=a/', '--dst-prefix=b/',
                    '--unified=0', BASE, OWNER, '--', path)
        require(hashlib.sha256(patch).hexdigest() == digest, 'unexpected historical patch: ' + path)
        hunks = parse_patch(patch)
        require(len(hunks) == count, 'unexpected number of hunks: ' + path)
        require(apply(old, hunks) == actual, 'raw forward mismatch: ' + path)
        inverse = apply(actual, hunks, True)
        require(inverse == old, 'raw inverse mismatch: ' + path)
        mapped[(root/path).resolve()] = inverse.decode('utf-8')
        if verbose:
            print('PASS raw forward+inverse:', path, flush=True)
    for f in TESTS + HELPERS:
        name = FIXTURES + '/' + f
        require((root/name).read_bytes() == git(root, 'show', BASE + ':' + name), 'changed historical fixture: ' + f)
    return mapped

def fn(t,n):
    m=re.search(r'^[A-Za-z_][\w \t*]*?\b'+n+r'\([^;{}]*\)\s*(?:__releases\([^\n]*\)\s*)?\n\{',t,re.M)
    require(m, 'missing function: '+n)
    return t[m.start():t.index('\n}',m.end())+2]

def cp(s):
    return re.sub(r'\s+','',re.sub(r'/\*.*?\*/','',s,flags=re.S))

def order(t,*a):
    p=-1
    for s in a:
        p=t.find(s,p+1)
        if p<0:return False
    return True

def exact_kconfig_variants(owner):
    before = b'\t  disabled the new flag returns -EOPNOTSUPP. Leave this disabled\n\t  until the selected mapping paths have been runtime-qualified.'
    after = (b'\t  disabled the flag is ignored (ordinary mmap semantics); it cannot\n'
             b'\t  guarantee the requested address or prevent an explicit MAP_FIXED\n'
             b'\t  replacement. Leave this disabled until the selected mapping paths\n'
             b'\t  have been runtime-qualified.')
    def git_blob(data):
        return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
    require(git_blob(owner)=='a9b22cdae8c0a6c1c1504fed85775fe746e3a9b1', 'unexpected owner Kconfig identity')
    require(owner.count(before)==1, 'unexpected owner Kconfig help preimage')
    alternate=owner.replace(before,after,1)
    require(git_blob(alternate)=='b264843a394f8db3b720bac44b135ce75d8f1ca9', 'unexpected MAP_FIXED documentation identity')
    return owner, alternate

def raw_checks(root):
    c=(root/'kernel/cgroup.c').read_text(); p=(root/'kernel/sched/psi.c').read_text()
    k=(root/'fs/kernfs/file.c').read_text(); f=(root/'kernel/cgroup_v2_freezer.c').read_text()
    u=(root/'include/linux/mutex.h').read_text(); h=(root/'include/linux/cgroup.h').read_text()
    # The following auxiliary owner inputs are not projected. Unknown changes fail closed too.
    for path in ('kernel/cgroup_v2_freezer.c','include/linux/mutex.h','kernel/sched/sched.h','init/Kconfig','arch/arm64/configs/mmo_defconfig','kernel/signal.c'):
        owner = git(root,'show',OWNER+':'+path)
        variants = exact_kconfig_variants(owner) if path=='init/Kconfig' else (owner,)
        actual = (root/path).read_bytes()
        require(actual in variants, 'unexpected raw semantic input: '+path)
        if path=='init/Kconfig':
            print('PASS exact Kconfig variant:', 'owner' if actual==owner else 'MAP_FIXED docs only',flush=True)
    checks={}
    checks['task-delta-guard']=cp(fn(c,'css_set_count_task'))=='staticvoidcss_set_count_task(structcss_set*cset,intdelta){#ifdefCONFIG_TALKMAN_CGROUP_V2_FREEZERcset->dfl_cgrp->freezer.nr_tasks+=delta;#endif}'
    checks['task-delta-after-membership']=order(cp(fn(c,'css_set_move_task')),'lockdep_assert_held(&css_set_lock);','list_del_init(&task->cg_list);','css_set_count_task(from_cset,-1);','cgroup_move_task(task,to_cset);','list_add_tail(&task->cg_list,use_mg_tasks?&to_cset->mg_tasks:&to_cset->tasks);','css_set_count_task(to_cset,1);')
    checks['bootstrap-delta']=order(cp(fn(c,'cgroup_enable_task_cg_lists')),'spin_lock_irq(&css_set_lock);','if(!(p->flags&PF_EXITING))','list_add_tail(&p->cg_list,&cset->tasks);','css_set_count_task(cset,1);','get_css_set(cset);','cset->nr_tasks++;')
    checks['migration-only-dfl-change']=order(cp(fn(c,'cgroup_taskset_migrate')),'spin_lock_irq(&css_set_lock);','css_set_move_task(task,from_cset,to_cset,true);','#ifdefCONFIG_TALKMAN_CGROUP_V2_FREEZERif(from_cset->dfl_cgrp!=to_cset->dfl_cgrp)cgroup_freezer_migrate_task(task,from_cset->dfl_cgrp,to_cset->dfl_cgrp);#endif','put_css_set_locked(from_cset);','from_cset->nr_tasks--;')
    checks['exit-counter-before-freeze-update']=order(cp(fn(c,'cgroup_exit')),'spin_lock_irq(&css_set_lock);','if(WARN_ON_ONCE(tsk->cgroup_frozen)){tsk->cgroup_frozen=false;cset->dfl_cgrp->freezer.nr_frozen_tasks--;}','css_set_move_task(tsk,cset,NULL,false);','cset->nr_tasks--;','if(test_bit(CGRP_FREEZE,&cset->dfl_cgrp->flags))cgroup_update_frozen(cset->dfl_cgrp);','spin_unlock_irq(&css_set_lock);')
    checks['actual-frozen-predicate']=cp(fn(f,'cgroup_frozen_state')).endswith('returntest_bit(CGRP_FREEZE,&cgrp->flags)&&cgrp->freezer.nr_frozen_descendants==cgrp->freezer.nr_descendants&&cgrp->freezer.nr_frozen_tasks==cgrp->freezer.nr_tasks;}')
    checks['actual-freeze-notifies-change']=order(cp(fn(f,'cgroup_update_frozen_flag')),'if(test_bit(CGRP_FROZEN,&cgrp->flags)==frozen)returnfalse;','if(frozen)set_bit(CGRP_FROZEN,&cgrp->flags);elseclear_bit(CGRP_FROZEN,&cgrp->flags);','cgroup_file_notify(&cgrp->events_file);','returntrue;')
    checks['real-pressure-move-lock']=order(cp(fn(p,'cgroup_move_task')),'if(static_branch_likely(&psi_disabled)){rcu_assign_pointer(task->cgroups,to);return;}','rq=task_rq_lock(task,&flags);','psi_task_change(task,task_flags,0);','rcu_assign_pointer(task->cgroups,to);','psi_task_change(task,0,task_flags);','task_rq_unlock(rq,task,&flags);')
    checks['kernfs-three-lockdep-classes']='if(has_mmap)mutex_init(&of->mutex);elseif(kn->flags&KERNFS_HAS_RELEASE)mutex_init(&of->mutex);elsemutex_init(&of->mutex);' in cp(fn(k,'kernfs_fop_open')) and 'static struct lock_class_key __key;' in u
    checks['actual-freeze-flag-death-gate']='return(current->jobctl&JOBCTL_TRAP_FREEZE)&&!__fatal_signal_pending(current);' in cp(h)
    checks['owner-default-off']='config TALKMAN_CGROUP_V2_FREEZER\n\tbool "Talkman cgroup v2 freezer and cgroup.kill"\n\tdefault n' in (root/'init/Kconfig').read_text() and 'CONFIG_TALKMAN_CGROUP_V2_FREEZER=y' not in (root/'arch/arm64/configs/mmo_defconfig').read_text()
    for key,v in checks.items():
        require(v,key); print('PASS raw owner structural:',key,flush=True)
    print('Raw owner structural invariants:',len(checks),'/',len(checks),flush=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('--worker',choices=TESTS,help=argparse.SUPPRESS)
    args=parser.parse_args(); root=args.root.resolve()
    mapped=projection(root,verbose=not args.worker)
    if args.worker:
        # Only exact six source reads use the computed inverse. All other reads,
        # Git queries, fixture bytes, execution and return codes remain genuine.
        original=Path.read_text
        def read_text(self,*a,**kw):
            return mapped[self.resolve()] if self.resolve() in mapped else original(self,*a,**kw)
        Path.read_text=read_text
        test=root/FIXTURES/args.worker
        sys.path.insert(0,str(test.parent)); sys.argv=[str(test)]
        runpy.run_path(str(test),run_name='__main__')
        return
    raw_checks(root)
    print('BEGIN unchanged historical fixtures against explicitly verified inverse (not runtime)',flush=True)
    good=0
    for test in TESTS:
        print('PROJECTED:',test,flush=True)
        rc=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),str(root),'--worker',test]).returncode
        print('PROJECTED exit',rc,test,flush=True)
        good += rc==0
    print('Historical projection fixtures:',good,'/',len(TESTS),flush=True)
    require(good==len(TESTS),'historical projection fixture failure')

if __name__=='__main__':main()
