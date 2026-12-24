# SPDX-License-Identifier: GPL-2.0
"""Exact inverse of the pressure-file waitqueue change for prior fixtures.

Older assertions retain their original scope; the independent raw fixture
checks the entire new source and the exact two-line change to each old test.
No unrelated source or assertions are filtered.
"""
from psi_cgroup_active_lock_projection import normalize_active_lock_read

def replace_exact(src, new, old, count=1):
    assert src.count(new)==count,(new,src.count(new),count)
    return src.replace(new,old)

def normalize_waitqueue_read(path,src):
    src=normalize_active_lock_read(path,src)
    if path == 'kernel/sched/psi.c':
        if 't->poll_wait' not in src and 'wait_queue_head_t *poll_wait)' not in src:
            return src
        src=replace_exact(src,'wake_up_interruptible(t->poll_wait);',
                          'wake_up_interruptible(&t->event_wait);',2)
        src=replace_exact(src,'enum psi_res res,\n\t\t\twait_queue_head_t *poll_wait)',
                          'enum psi_res res)')
        src=replace_exact(src,'\tt->poll_wait = poll_wait ?: &t->event_wait;\n','')
        src=replace_exact(src,'poll_wait(file, t->poll_wait, wait);','poll_wait(file, &t->event_wait, wait);')
        return replace_exact(src,'psi_trigger_create(&psi_system, buf, nbytes, res, NULL);',
                             'psi_trigger_create(&psi_system, buf, nbytes, res);')
    if path == 'include/linux/psi.h':
        if 'wait_queue_head_t *poll_wait)' not in src:
            return src
        return replace_exact(src,'enum psi_res res,\n\t\t\twait_queue_head_t *poll_wait);','enum psi_res res);')
    if path == 'include/linux/psi_types.h':
        if 'wait_queue_head_t *poll_wait;' not in src:
            return src
        return replace_exact(src,'\n\t/* Borrowed per-open queue, or the embedded queue for proc files. */\n\twait_queue_head_t *poll_wait;\n','')
    if path == 'kernel/cgroup.c':
        if 'kernfs_file_poll_wait' not in src and '__kernfs_create_file_poll' not in src:
            return src
        src=replace_exact(src,'''	wait_queue_head_t *poll_wait;

	poll_wait = kernfs_file_poll_wait(of);
	if (!poll_wait)
		return -EINVAL;
''','')
        src=replace_exact(src,'psi_trigger_create(&cgrp->psi, buf, nbytes, res, poll_wait);',
                          'psi_trigger_create(&cgrp->psi, buf, nbytes, res);')
        src=replace_exact(src,'''	struct psi_trigger *t = of->priv;

	/* Release may run during drain, before the final file reference. */
	smp_store_release(&of->priv, NULL);
	psi_trigger_destroy(t);
''','\tpsi_trigger_destroy(of->priv);\n')
        return replace_exact(src,'''#ifdef CONFIG_PSI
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
				NULL, false, key);''','''	kn = __kernfs_create_file(cgrp->kn, cgroup_file_name(cgrp, cft, name),
				  cgroup_file_mode(cft), 0, cft->kf_ops, cft,
				  NULL, false, key);''')
    if path in tuple('tools/testing/selftests/talkman-disposable/'+n for n in (
            'psi-global-lifecycle-source.py','psi-new-trigger-baseline-source.py',
            'psi-window-arithmetic-source.py','cgroup-psi-prepub-source.py')):
        imp='from psi_kernfs_waitqueue_projection import normalize_waitqueue_read\n'
        if imp not in src and 'return normalize_waitqueue_read(p,' not in src:
            return src
        src=replace_exact(src,imp,'')
        return replace_exact(src,'def read(p): return normalize_waitqueue_read(p,(ROOT/p).read_text())\n',
                             'def read(p): return (ROOT/p).read_text()\n')
    return src
