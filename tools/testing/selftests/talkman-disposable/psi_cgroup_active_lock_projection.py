# SPDX-License-Identifier: GPL-2.0
"""Exact inverse of the pressure-write active ownership fix for prior tests.

The independent raw fixture checks the new source and pins all old tests.
Only the recognized new edge is projected; no unrelated source is filtered.
"""
from cgroup_noop_release_projection import normalize_noop_release_read

def normalize_active_lock_read(path,src):
    src=normalize_noop_release_read(path,src)
    if path != 'kernel/cgroup.c':
        return src
    if 'cgrp = of_css(of)->cgroup;' not in src and 'Keep the active reference held by kernfs_fop_write().' not in src:
        return src
    new='''	/*
	 * Keep the active reference held by kernfs_fop_write(). Breaking
	 * it and taking cgroup_mutex under of->mutex can deadlock with
	 * kernfs drain. A writer already active may race marking the
	 * cgroup dead; drain waits for it before releasing any trigger.
	 */
	cgrp = of_css(of)->cgroup;
	if (!cgroup_tryget(cgrp))
		return -ENODEV;

	if (!(READ_ONCE(cgrp->self.flags) & CSS_ONLINE)) {
		cgroup_put(cgrp);
		return -ENODEV;
	}
'''
    old='''	cgrp = cgroup_kn_lock_live(of->kn, false);
	if (!cgrp)
		return -ENODEV;

	cgroup_get(cgrp);
	cgroup_kn_unlock(of->kn);
'''
    assert src.count(new)==1
    return src.replace(new,old,1)
