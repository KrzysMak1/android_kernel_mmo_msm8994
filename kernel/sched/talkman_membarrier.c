// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2010-2017 Mathieu Desnoyers <mathieu.desnoyers@efficios.com>
 *
 * Experimental internal membarrier registration for Talkman ARM64.
 * Adapted from Linux's scheduler membarrier state synchronization:
 * 227a4aadc75b, fc0d77387cb5 and ce29ddc47b91.
 */
#include <linux/cpu.h>
#include <linux/cpumask.h>
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/smp.h>

#include "sched.h"

/* Registration state only. No command or architecture capability is exposed. */
enum {
	TALKMAN_MEMBARRIER_PRIVATE_READY		= (1U << 0),
	TALKMAN_MEMBARRIER_PRIVATE		= (1U << 1),
	TALKMAN_MEMBARRIER_SYNC_CORE_READY	= (1U << 4),
	TALKMAN_MEMBARRIER_SYNC_CORE		= (1U << 5),
};

static DEFINE_MUTEX(talkman_membarrier_ipi_mutex);

/* The old ARM64 atomic API has cmpxchg, but not atomic_or. */
static void talkman_membarrier_state_or(atomic_t *state, int bits)
{
	int old = atomic_read(state);

	while ((old & bits) != bits) {
		int seen = atomic_cmpxchg(state, old, old | bits);

		if (seen == old)
			return;
		old = seen;
	}
}

static void talkman_membarrier_ipi_sync_rq_state(void *info)
{
	struct mm_struct *mm = info;

	/* The caller holds an mm_users reference until every IPI returns. */
	if (ACCESS_ONCE(current->mm) != mm)
		return;

	/* Runs on the selected CPU with IRQs off; local state only. */
	ACCESS_ONCE(this_rq()->talkman_membarrier_state) =
		atomic_read(&mm->talkman_membarrier_state);
	smp_mb();
}

static void talkman_membarrier_sync_runqueues(struct mm_struct *mm,
					     struct cpumask *mask)
{
	int cpu;

	/*
	 * Unlike recent kernels, this tree has distinct RCU and RCU-sched
	 * flavors. All scheduler and current-mm cache updates execute
	 * with preemption disabled. Wait for those old critical sections
	 * after setting the mm's intent bits.
	 */
	synchronize_sched();

	/*
	 * Keep the online set stable through the scan and synchronous
	 * calls. The task lifetime is covered by the separate scheduler
	 * RCU reference. Compare the mm pointer; never dereference another
	 * task's possibly disappearing mm.
	 */
	get_online_cpus();
	rcu_read_lock();
	for_each_online_cpu(cpu) {
		struct task_struct *p = rcu_dereference(cpu_rq(cpu)->curr);

		if (p && ACCESS_ONCE(p->mm) == mm)
			cpumask_set_cpu(cpu, mask);
	}
	rcu_read_unlock();

	/* Include the local CPU, even for one online CPU or one mm user. */
	on_each_cpu_mask(mask, talkman_membarrier_ipi_sync_rq_state, mm, true);
	put_online_cpus();

	/*
	 * A CPU which changed tasks after the scan updates its logical-mm
	 * cache in the scheduler. The matching IPI callbacks are complete
	 * before the caller can publish READY.
	 */
	smp_mb();
}

/*
 * Internal prerequisite. Call only in ordinary IRQ-enabled process
 * context for current's own userspace mm. SYNC_CORE_READY denotes
 * completed registration, not proof of a supported core-sync command.
 */
int talkman_membarrier_register_private(bool sync_core)
{
	int ready_state = TALKMAN_MEMBARRIER_PRIVATE_READY;
	int set_state = TALKMAN_MEMBARRIER_PRIVATE;
	struct mm_struct *mm;
	cpumask_var_t mask;
	int ret = 0;

	/* Explicit self-mm lifetime through allocation, GP, scan and IPIs. */
	mm = get_task_mm(current);
	if (!mm)
		return -EINVAL;

	if (sync_core) {
		ready_state = TALKMAN_MEMBARRIER_SYNC_CORE_READY;
		set_state |= TALKMAN_MEMBARRIER_SYNC_CORE;
	}

	mutex_lock(&talkman_membarrier_ipi_mutex);

	/* Registration of one command must not imply READY for the other. */
	if ((atomic_read(&mm->talkman_membarrier_state) & ready_state) ==
	    ready_state)
		goto unlock;

	/* No SET or READY is published on a mask allocation failure. */
	if (!zalloc_cpumask_var(&mask, GFP_KERNEL)) {
		ret = -ENOMEM;
		goto unlock;
	}

	talkman_membarrier_state_or(&mm->talkman_membarrier_state, set_state);
	smp_mb();
	talkman_membarrier_sync_runqueues(mm, mask);
	free_cpumask_var(mask);
	talkman_membarrier_state_or(&mm->talkman_membarrier_state,
				   ready_state);

unlock:
	mutex_unlock(&talkman_membarrier_ipi_mutex);
	mmput(mm);
	return ret;
}
