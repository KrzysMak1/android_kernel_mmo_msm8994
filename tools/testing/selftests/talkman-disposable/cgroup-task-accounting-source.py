#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Source/neutral host fixtures for exact css_set membership accounting.

No Linux cgroup mounts, running task state, namespaces, signals, freezer, or
process-control interfaces are accessed. Host fixture checks only the actual
counting function against in-memory records, not kernel locking or lifecycle
execution. Source tests pin the accounting integration sites separately.
"""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from itertools import product

ROOT = Path(__file__).resolve().parents[4]
CORE = (ROOT / 'kernel/cgroup.c').read_text(encoding='utf-8')
HEADER = (ROOT / 'include/linux/cgroup-defs.h').read_text(encoding='utf-8')


def definition(name):
    start = re.search(r'^\s*(?:static\s+)?(?:int|void|bool)\s+' +
                      re.escape(name) + r'\(', CORE, re.M)
    if start is None:
        raise AssertionError('missing definition: ' + name)
    brace = CORE.index('{', start.start())
    depth = 1
    end = brace + 1
    while depth and end < len(CORE):
        if CORE[end] == '{':
            depth += 1
        elif CORE[end] == '}':
            depth -= 1
        end += 1
    if depth:
        raise AssertionError('unbalanced source: ' + name)
    return CORE[start.start():end].strip()


def compact(s):
    return re.sub(r'\s+', '', s)


class SourceAccounting(unittest.TestCase):
    def test_exact_count_ignores_nonmembership_references(self):
        # Compile the real wrapper, plus the real helper when present, with
        # tiny local records. The fake integer lock is not a concurrency test.
        has_helper = bool(re.search(r'^int __cgroup_task_count\(', CORE, re.M))
        routines = ((definition('__cgroup_task_count') + '\n') if has_helper else '')
        routines += definition('cgroup_task_count')
        fixture = '#define HAS_LOCKED_HELPER %d\n' % has_helper + r'''
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
struct css_set { int refcount; int nr_tasks; };
struct cgrp_cset_link { struct css_set *cset; };
struct link_array { struct cgrp_cset_link *data; size_t len; };
struct cgroup { struct link_array cset_links; };
static int css_set_lock, takes, releases, lock_checks;
#define spin_lock_irq(x) do { assert(*(x)==0); *(x)=1; ++takes; } while (0)
#define spin_unlock_irq(x) do { assert(*(x)==1); *(x)=0; ++releases; } while (0)
#define lockdep_assert_held(x) do { assert(*(x)==1); ++lock_checks; } while (0)
#define atomic_read(x) (*(x))
#define list_for_each_entry(it, h, field) \
    for (it = (h)->data; it < (h)->data + (h)->len; ++it)
''' + routines + r'''
int main(void) {
    struct css_set sets[] = {{9, 2}, {7, 0}, {4, 3}};
    struct cgrp_cset_link links[] = {{&sets[0]}, {&sets[1]}, {&sets[2]}};
    struct cgroup group = {{links, 3}};
    struct cgroup empty = {{links, 0}};
    int got = cgroup_task_count(&group);
    if (got != 5) { fprintf(stderr, "membership expected 5, got %d\n", got); return 1; }
    sets[0].refcount += 21;
    assert(cgroup_task_count(&group) == 5);
    assert(cgroup_task_count(&empty) == 0);
    group.cset_links.len = 1;
    assert(cgroup_task_count(&group) == 2);
    sets[0].nr_tasks = 0;
    assert(cgroup_task_count(&group) == 0);
    assert(css_set_lock==0 && takes==5 && releases==5);
    puts("5 neutral actual-count assertions passed");
#if HAS_LOCKED_HELPER
    assert(lock_checks==5);
    sets[0].nr_tasks=2;
    group.cset_links.len=3;
    spin_lock_irq(&css_set_lock);
    assert(__cgroup_task_count(&group)==5);
    assert(__cgroup_task_count(&empty)==0);
    assert(css_set_lock==1 && takes==6 && releases==5 && lock_checks==7);
    spin_unlock_irq(&css_set_lock);
    assert(css_set_lock==0 && takes==6 && releases==6);
    puts("locked helper neutral arithmetic and integer lock contract passed");
#else
    assert(lock_checks==0);
#endif
    return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix='talkman-count-') as td:
            src = Path(td) / 'fixture.c'
            exe = Path(td) / 'fixture'
            src.write_text(fixture, encoding='utf-8')
            cc = os.environ.get('HOST_CC', 'gcc')
            subprocess.run([cc, '-std=gnu99', '-O2', '-Wall', '-Wextra',
                            '-Werror', '-fsanitize=undefined', str(src),
                            '-o', str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('5 neutral actual-count assertions passed', result.stdout)
            if has_helper:
                self.assertIn('locked helper neutral arithmetic and integer lock contract passed', result.stdout)

    def test_locked_helper_internal_scope(self):
        internal = ROOT / 'kernel/cgroup/cgroup-internal.h'
        self.assertTrue(internal.is_file(), 'missing internal locked count helper header')
        self.assertIn('int __cgroup_task_count(const struct cgroup *cgrp);', internal.read_text(encoding='utf-8'))
        self.assertIn('#include "cgroup/cgroup-internal.h"', CORE)
        helper = compact(definition('__cgroup_task_count'))
        wrapper = compact(definition('cgroup_task_count'))
        self.assertIn('lockdep_assert_held(&css_set_lock);', helper)
        self.assertIn('count+=link->cset->nr_tasks;', helper)
        self.assertNotIn('spin_lock', helper)
        self.assertNotIn('spin_unlock', helper)
        self.assertIn('spin_lock_irq(&css_set_lock);count=__cgroup_task_count(cgrp);spin_unlock_irq(&css_set_lock);returncount;', wrapper)
        self.assertTrue(wrapper.startswith('staticintcgroup_task_count('))
        self.assertEqual(len(re.findall(r'\b__cgroup_task_count\(', CORE)), 2)
        self.assertNotRegex(CORE, r'EXPORT_SYMBOL(?:_GPL)?\s*\(\s*__cgroup_task_count\s*\)')

    def test_internal_field_and_existing_list_predicate(self):
        css = HEADER.split('struct css_set {', 1)[1].split('\n};', 1)[0]
        self.assertRegex(css, r'(?m)^\s*int\s+nr_tasks\s*;')
        populated = compact(definition('css_set_populated'))
        self.assertIn('return!list_empty(&cset->tasks)||!list_empty(&cset->mg_tasks);', populated)

    def test_first_link_accounted_only_after_membership_added(self):
        first = compact(definition('cgroup_enable_task_cg_lists'))
        self.assertIn('list_add_tail(&p->cg_list,&cset->tasks);get_css_set(cset);cset->nr_tasks++;', first)
        self.assertIn('if(!(p->flags&PF_EXITING))', first)
        self.assertIn('spin_lock_irq(&css_set_lock);', first)

    def test_committed_transfer_accounts_both_sets(self):
        migrate = compact(definition('cgroup_taskset_migrate'))
        self.assertIn('get_css_set(to_cset);to_cset->nr_tasks++;css_set_move_task(task,from_cset,to_cset,true);put_css_set_locked(from_cset);from_cset->nr_tasks--;', migrate)
        self.assertLess(migrate.index('gotoout_cancel_attach;'), migrate.index('to_cset->nr_tasks++;'))
        self.assertNotIn('nr_tasks', migrate.split('out_cancel_attach:')[1])
        self.assertNotIn('nr_tasks', definition('cgroup_taskset_add'))
        self.assertNotIn('nr_tasks', definition('cgroup_migrate_prepare_dst'))

    def test_new_and_departing_members_count_once(self):
        fork = compact(definition('cgroup_post_fork'))
        self.assertIn('if(list_empty(&child->cg_list)){get_css_set(cset);cset->nr_tasks++;css_set_move_task(child,NULL,cset,false);}', fork)
        depart = compact(definition('cgroup_exit'))
        self.assertIn('if(!list_empty(&tsk->cg_list)){spin_lock_irq(&css_set_lock);css_set_move_task(tsk,cset,NULL,false);cset->nr_tasks--;spin_unlock_irq(&css_set_lock);}else{get_css_set(cset);}', depart)
        self.assertNotIn('nr_tasks', definition('cgroup_free'))
        self.assertEqual(len(re.findall(r'->nr_tasks\+\+', CORE)), 3)
        self.assertEqual(len(re.findall(r'->nr_tasks--', CORE)), 2)

    def test_abstract_membership_invariant(self):
        # Neutral record membership; no PID, task, cgroup, or device operation.
        # Exhaustively cover 3 records each absent or in one of 2 buckets.
        checked = 0
        for state in product((-1, 0, 1), repeat=3):
            expected = [state.count(0), state.count(1)]
            for i, old in enumerate(state):
                for new in (-1, 0, 1):
                    for commit in (False, True):
                        positions = list(state)
                        counts = list(expected)
                        if commit and old != new:
                            if new != -1:
                                counts[new] += 1
                            if old != -1:
                                counts[old] -= 1
                            positions[i] = new
                        self.assertEqual(counts, [positions.count(0), positions.count(1)])
                        self.assertTrue(all(c >= 0 for c in counts))
                        checked += 1
        self.assertEqual(checked, 486)


if __name__ == '__main__':
    unittest.main(verbosity=2)
