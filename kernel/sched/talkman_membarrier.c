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
#ifdef CONFIG_TALKMAN_MEMBARRIER_ABI
#include <linux/syscalls.h>
#include <uapi/linux/membarrier.h>
#endif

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

#ifdef CONFIG_TALKMAN_MEMBARRIER_EXECUTION
static void talkman_membarrier_ipi_mb(void *unused)
{
	/* Pair with the caller's full barriers, even after a task switch. */
	smp_mb();
}

/*
 * Internal prerequisite. Only current's own userspace mm in ordinary
 * IRQ-enabled process context is supported. A future SYNC_CORE entry
 * point must return to EL0 through ARM64 exception return.
 */
int talkman_membarrier_private_expedited(bool sync_core)
{
	int ready_state = sync_core ? TALKMAN_MEMBARRIER_SYNC_CORE_READY :
				     TALKMAN_MEMBARRIER_PRIVATE_READY;
	struct mm_struct *mm;
	cpumask_var_t mask;
	int cpu, ret = 0;

	mm = get_task_mm(current);
	if (!mm)
		return -EINVAL;

	mutex_lock(&talkman_membarrier_ipi_mutex);
	if ((atomic_read(&mm->talkman_membarrier_state) & ready_state) !=
	    ready_state) {
		ret = -EPERM;
		goto unlock;
	}

	if (!zalloc_cpumask_var(&mask, GFP_KERNEL)) {
		ret = -ENOMEM;
		goto unlock;
	}

	/* System call entry is not a full memory barrier. */
	smp_mb();
	get_online_cpus();
	rcu_read_lock();
	for_each_online_cpu(cpu) {
		struct task_struct *p = rcu_dereference(cpu_rq(cpu)->curr);

		/* No dereference of an unowned task mm. */
		if (p && ACCESS_ONCE(p->mm) == mm)
			cpumask_set_cpu(cpu, mask);
	}
	rcu_read_unlock();

	preempt_disable();
	if (sync_core) {
		/*
		 * Unlike plain expedited, SYNC_CORE cannot skip the
		 * calling CPU, even for one mm user or one online CPU.
		 * Include it after any migration between scan and send.
		 * ARM64 uses ERET context synchronization on remote
		 * IRQ return and on both native and compat EL0 return.
		 * The callback provides the full memory barrier; the
		 * architecture's exception return supplies core sync.
		 */
		cpumask_set_cpu(smp_processor_id(), mask);
		on_each_cpu_mask(mask, talkman_membarrier_ipi_mb, NULL, true);
	} else {
		/* The caller and scheduler supply the local ordering. */
		smp_call_function_many(mask, talkman_membarrier_ipi_mb, NULL, true);
	}
	preempt_enable();
	put_online_cpus();
	free_cpumask_var(mask);

	/* Waited for the last callback; syscall exit is not a full mb. */
	smp_mb();

unlock:
	mutex_unlock(&talkman_membarrier_ipi_mutex);
	mmput(mm);
	return ret;
}
#endif

#ifdef CONFIG_TALKMAN_MEMBARRIER_ABI
/*
 * The supported subset has no CPU-targeted command. With flags zero,
 * cpu_id is ignored just like the upstream syscall, including callers
 * using the original two-argument ABI.
 */
SYSCALL_DEFINE3(membarrier, int, cmd, unsigned int, flags, int, cpu_id)
{
	(void)cpu_id;
	if (flags)
		return -EINVAL;

	switch (cmd) {
	case MEMBARRIER_CMD_QUERY:
		return MEMBARRIER_CMD_PRIVATE_EXPEDITED |
		       MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED |
		       MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE |
		       MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE;
	case MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED:
		return talkman_membarrier_register_private(false);
	case MEMBARRIER_CMD_PRIVATE_EXPEDITED:
		return talkman_membarrier_private_expedited(false);
	case MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE:
		return talkman_membarrier_register_private(true);
	case MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE:
		return talkman_membarrier_private_expedited(true);
	default:
		return -EINVAL;
	}
}
#endif
