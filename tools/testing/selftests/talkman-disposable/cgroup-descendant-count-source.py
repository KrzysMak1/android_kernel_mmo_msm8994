#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Neutral source/host test of cgroup descendant-count bookkeeping.

Extract only the ancestor arithmetic loops from the actual source into a host
fixture backed by ordinary in-memory tree records. Neither cgroup syscalls,
mounts, task membership, process handling nor freezer are used. The fixture
checks field arithmetic, not kernel lifecycle or lock concurrency. Source
invariants pin the integration into existing lifecycle and lock scopes.
"""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[4]
CORE = (ROOT / 'kernel/cgroup.c').read_text(encoding='utf-8')
HEADER = (ROOT / 'include/linux/cgroup-defs.h').read_text(encoding='utf-8')


def balanced_block(source, brace):
    depth = 1
    end = brace + 1
    while depth and end < len(source):
        if source[end] == '{': depth += 1
        elif source[end] == '}': depth -= 1
        end += 1
    if depth:
        raise AssertionError('unbalanced source block')
    return source[brace:end]


def definition(name):
    pattern = r'^static[^;{\n]*\b' + re.escape(name) + r'\('
    for match in re.finditer(pattern, CORE, flags=re.M):
        brace = CORE.find('{', match.start())
        semi = CORE.find(';', match.start())
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # forward declaration
        return CORE[match.start():brace] + balanced_block(CORE, brace)
    raise AssertionError('missing source definition: '+name)


def ancestor_loop(name):
    fn = definition(name)
    pattern = (r'for\s*\(tcgrp\s*=\s*(?:cgrp|cgroup_parent\(cgrp\))\s*;'
               r'\s*tcgrp\s*;\s*tcgrp\s*=\s*cgroup_parent\(tcgrp\)\s*\)\s*')
    m = re.search(pattern, fn)
    if not m:
        raise AssertionError('missing ancestor accounting loop: '+name)
    if fn[m.end()] == '{':
        return fn[m.start():m.end()] + balanced_block(fn, m.end())
    return fn[m.start():fn.index(';', m.end())+1]


def compact(s):
    return re.sub(r'\s+', '', s)


FIXTURE = r'''
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
struct cgroup {
    struct cgroup *parent;
    int level, id;
    int ancestor_ids[8];
    int nr_descendants, nr_dying_descendants;
    int state;
};
static struct cgroup *cgroup_parent(struct cgroup *record) { return record->parent; }
'''


def wrapper(label, actual):
    return ('static void '+label+'(struct cgroup *cgrp) {\n'
            '    struct cgroup *tcgrp;\n'+actual+'\n}\n')


def run_c_fixture(code):
    with tempfile.TemporaryDirectory(prefix='talkman-descendants-') as td:
        src = Path(td)/'fixture.c'
        exe = Path(td)/'fixture'
        src.write_text(code, encoding='utf-8')
        subprocess.run([os.environ.get('HOST_CC', 'gcc'), '-std=gnu99', '-O2',
                        '-Wall', '-Wextra', '-Werror', '-fsanitize=undefined',
                        str(src), '-o', str(exe)], check=True)
        result = subprocess.run([str(exe)], capture_output=True, text=True)
        if result.returncode:
            raise AssertionError(result.stderr or 'fixture exited '+str(result.returncode))
        return result.stdout


class DescendantAccounting(unittest.TestCase):
    def test_existing_lifetime_and_no_reparent(self):
        create = compact(definition('cgroup_create'))
        mkdir = compact(definition('cgroup_mkdir'))
        rmdir = compact(definition('cgroup_rmdir'))
        release = compact(definition('css_release_work_fn'))
        final = compact(definition('css_free_work_fn'))
        rename = compact(definition('cgroup_rename'))
        self.assertIn('cgrp->self.parent=&parent->self;', create)
        self.assertIn('cgroup_get(parent);', create)
        self.assertIn('parent=cgroup_kn_lock_live(parent_kn,false);', mkdir)
        self.assertIn('out_destroy:cgroup_destroy_locked(cgrp);', mkdir)
        self.assertIn('cgrp=cgroup_kn_lock_live(kn,false);', rmdir)
        self.assertIn('ret=cgroup_destroy_locked(cgrp);', rmdir)
        self.assertIn('mutex_lock(&cgroup_mutex);', release)
        self.assertIn('cgroup_put(cgroup_parent(cgrp));', final)
        self.assertIn('if(kn->parent!=new_parent)return-EIO;', rename)
        self.assertIn('if(cgroup_on_dfl(cgrp))return-EPERM;', rename)

    def test_source_has_internal_fields_and_dual_lock_protocol(self):
        body = HEADER.split('struct cgroup {',1)[1].split('\n};',1)[0]
        for name in ('nr_descendants', 'nr_dying_descendants'):
            self.assertRegex(body, r'(?m)^\s*int\s+'+name+r'\s*;')
        self.assertIn('nr_descendants and nr_dying_descendants are protected', body)
        self.assertIn('by cgroup_mutex and css_set_lock', body)

    def test_create_scope_and_ancestor_update(self):
        fn = compact(definition('cgroup_create'))
        loop = compact(ancestor_loop('cgroup_create'))
        self.assertIn('spin_lock_irq(&css_set_lock);'+loop+'spin_unlock_irq(&css_set_lock);', fn)
        self.assertIn('if(tcgrp!=cgrp)tcgrp->nr_descendants++;', loop)
        self.assertLess(fn.index('ret=cgroup_bpf_inherit(cgrp);'), fn.index(loop))
        self.assertLess(fn.index(loop), fn.index('list_add_tail_rcu(&cgrp->self.sibling,'))

    def test_destroy_and_release_scope(self):
        d = compact(definition('cgroup_destroy_locked'))
        r = compact(definition('css_release_work_fn'))
        dloop = compact(ancestor_loop('cgroup_destroy_locked'))
        rloop = compact(ancestor_loop('css_release_work_fn'))
        for fn, loop in ((d,dloop),(r,rloop)):
            self.assertIn('spin_lock_irq(&css_set_lock);'+loop+'spin_unlock_irq(&css_set_lock);',fn)
        self.assertIn('tcgrp->nr_descendants--;tcgrp->nr_dying_descendants++;',dloop)
        self.assertIn('tcgrp->nr_dying_descendants--;',rloop)
        self.assertIn('lockdep_assert_held(&cgroup_mutex);',d)
        self.assertLess(d.index('kernfs_remove(cgrp->kn);'),d.index(dloop))
        self.assertLess(d.index(dloop),d.index('percpu_ref_kill(&cgrp->self.refcnt);'))
        self.assertLess(r.index('mutex_lock(&cgroup_mutex);'),r.index(rloop))
        self.assertLess(r.index('trace_cgroup_release(cgrp);'),r.index(rloop))
        self.assertLess(r.index(rloop),r.index('cgroup_idr_remove(&cgrp->root->cgroup_idr,cgrp->id);'))
        self.assertEqual(len(re.findall(r'->nr_descendants\+\+',CORE)),1)
        self.assertEqual(len(re.findall(r'->nr_descendants--',CORE)),1)
        self.assertEqual(len(re.findall(r'->nr_dying_descendants\+\+',CORE)),1)
        self.assertEqual(len(re.findall(r'->nr_dying_descendants--',CORE)),1)

    def test_actual_create_loop_arithmetic(self):
        code = FIXTURE+wrapper('mark_live',ancestor_loop('cgroup_create'))+r'''
int main(void) {
    struct cgroup root = {.id=1};
    struct cgroup child = {.parent=&root,.level=1,.id=2};
    mark_live(&child);
    if (root.nr_descendants != 1) {
        fprintf(stderr,"expected 1 live ancestor count, got %d\n",root.nr_descendants);
        return 1;
    }
    assert(child.nr_descendants==0);
    assert(child.ancestor_ids[0]==1 && child.ancestor_ids[1]==2);
    assert(root.nr_dying_descendants==0);
    puts("actual create loop: 4 neutral assertions");
    return 0;
}
'''
        self.assertIn('4 neutral assertions',run_c_fixture(code))

    def test_actual_loops_nested_delayed_release(self):
        code = FIXTURE
        for label,name in (('mark_live','cgroup_create'),('mark_dying','cgroup_destroy_locked'),('mark_released','css_release_work_fn')):
            code += wrapper(label,ancestor_loop(name))
        code += r'''
enum { ABSENT, LIVE, DYING, RELEASED };
static int checks;
static void check(struct cgroup *records, size_t count) {
    for (size_t i=0; i<count; ++i) {
        int live=0, dying=0;
        for (size_t j=0; j<count; ++j) {
            struct cgroup *ancestor=records[j].parent;
            while (ancestor && ancestor!=&records[i]) ancestor=ancestor->parent;
            if (ancestor) {
                live += (records[j].state==LIVE);
                dying += (records[j].state==DYING);
            }
        }
        assert(records[i].nr_descendants==live);
        assert(records[i].nr_dying_descendants==dying);
        ++checks;
    }
}
static void link_record(struct cgroup *node) {
    assert(node->state==ABSENT && node->parent->state==LIVE);
    mark_live(node); node->state=LIVE;
}
static void remove_record(struct cgroup *node) {
    assert(node->state==LIVE && node->nr_descendants==0);
    mark_dying(node); node->state=DYING;
}
static void release_record(struct cgroup *node) {
    assert(node->state==DYING && node->nr_descendants==0 && node->nr_dying_descendants==0);
    mark_released(node); node->state=RELEASED;
}
int main(void) {
    struct cgroup r[7]={0};
    r[0]=(struct cgroup){.id=1,.state=LIVE};
    r[1]=(struct cgroup){.id=2,.level=1,.parent=&r[0]};
    r[2]=(struct cgroup){.id=3,.level=1,.parent=&r[0]};
    r[3]=(struct cgroup){.id=4,.level=2,.parent=&r[1]};
    r[4]=(struct cgroup){.id=5,.level=3,.parent=&r[3]};
    r[5]=(struct cgroup){.id=6,.level=2,.parent=&r[1]};
    r[6]=(struct cgroup){.id=7,.level=2,.parent=&r[2]};
#define CHECK() check(r,7)
    CHECK();                       /* empty hierarchy / pre-commit absence */
    link_record(&r[1]); CHECK();
    link_record(&r[2]); CHECK();
    link_record(&r[3]); CHECK();
    link_record(&r[4]); CHECK();
    CHECK();                       /* denied remove of a live ancestor: no hook */
    remove_record(&r[4]); CHECK(); /* delayed child release */
    remove_record(&r[3]); CHECK(); /* parent of a dying child may enter dying */
    link_record(&r[5]); CHECK();   /* distinct replacement under same parent */
    link_record(&r[6]); CHECK();   /* post-commit rollback */
    remove_record(&r[6]); CHECK();
    release_record(&r[6]); CHECK();
    remove_record(&r[5]); CHECK();
    remove_record(&r[1]); CHECK();
    release_record(&r[4]); CHECK();
    release_record(&r[3]); CHECK();
    release_record(&r[5]); CHECK();
    release_record(&r[1]); CHECK();
    remove_record(&r[2]); CHECK();
    release_record(&r[2]); CHECK();
    assert(r[0].nr_descendants==0 && r[0].nr_dying_descendants==0);
    mark_released(&r[0]); CHECK(); /* root has no ancestors */
    printf("%d neutral record checks\n",checks);
    return 0;
}
'''
        self.assertIn('147 neutral record checks',run_c_fixture(code))


if __name__ == '__main__':
    unittest.main(verbosity=2)
