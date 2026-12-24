# SPDX-License-Identifier: GPL-2.0
"""Exact inverse of release-op selection for older source fixtures.

The independent raw fixture pins every new production line and each old
assertion. Do not mask an unrecognized change.
"""
def normalize_noop_release_read(path,src):
    if path != 'kernel/cgroup.c':
        return src
    if 'cgroup_kf_ops_no_release' not in src and 'cgroup_kf_single_ops_no_release' not in src:
        return src
    variants='''
/*
 * Do not advertise a release callback for cftypes without one. A no-op
 * release can make kernfs drain wait on a writer's of->mutex while that
 * writer is waiting on cgroup_mutex.
 */
static struct kernfs_ops cgroup_kf_single_ops_no_release = {
	.atomic_write_len	= PAGE_SIZE,
	.open			= cgroup_file_open,
	.write			= cgroup_file_write,
	.poll			= cgroup_file_poll,
	.seq_show		= cgroup_seqfile_show,
};

static struct kernfs_ops cgroup_kf_ops_no_release = {
	.atomic_write_len	= PAGE_SIZE,
	.open			= cgroup_file_open,
	.write			= cgroup_file_write,
	.poll			= cgroup_file_poll,
	.seq_start		= cgroup_seqfile_start,
	.seq_next		= cgroup_seqfile_next,
	.seq_stop		= cgroup_seqfile_stop,
	.seq_show		= cgroup_seqfile_show,
};
'''
    new='''		if (cft->seq_start)
			kf_ops = cft->release ? &cgroup_kf_ops :
					      &cgroup_kf_ops_no_release;
		else
			kf_ops = cft->release ? &cgroup_kf_single_ops :
					      &cgroup_kf_single_ops_no_release;
'''
    old='''		if (cft->seq_start)
			kf_ops = &cgroup_kf_ops;
		else
			kf_ops = &cgroup_kf_single_ops;
'''
    assert src.count(variants)==src.count(new)==1
    return src.replace(variants,'',1).replace(new,old,1)
