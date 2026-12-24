/*
 * cgroup v2 freezer, after kernel/cgroup/freezer.c from Linux (Roman Gushchin).
 *
 * A task of a freezing cgroup gets JOBCTL_TRAP_FREEZE and a fake signal and
 * sleeps in get_signal_to_deliver(), where SIGKILL and ptrace still reach it.
 * It does not touch the cgroup v1 freezer.
 */
#include <linux/cgroup.h>
#include <linux/freezer.h>
#include <linux/sched.h>
#include <linux/spinlock.h>

extern spinlock_t css_set_lock;

static bool cgroup_update_frozen_flag(struct cgroup *cgrp, bool frozen)
{
	if (test_bit(CGRP_FROZEN, &cgrp->flags) == frozen)
		return false;

	if (frozen)
		set_bit(CGRP_FROZEN, &cgrp->flags);
	else
		clear_bit(CGRP_FROZEN, &cgrp->flags);

	cgroup_file_notify(&cgrp->events_file);
	return true;
}

/*
 * A cgroup is frozen when it has to be, all of its own tasks are frozen or
 * stopped and all of its descendants are frozen.
 */
static bool cgroup_frozen_state(struct cgroup *cgrp)
{
	return test_bit(CGRP_FREEZE, &cgrp->flags) &&
	       cgrp->freezer.nr_frozen_descendants ==
		       cgrp->freezer.nr_descendants &&
	       cgrp->freezer.nr_frozen_tasks == cgrp->freezer.nr_tasks;
}

/* Revisit the frozen state of @cgrp and pass a change on to its ancestors. */
void cgroup_update_frozen(struct cgroup *cgrp)
{
	int delta = 0;

	lockdep_assert_held(&css_set_lock);

	do {
		bool frozen;

		cgrp->freezer.nr_frozen_descendants += delta;
		frozen = cgroup_frozen_state(cgrp);
		if (cgroup_update_frozen_flag(cgrp, frozen))
			delta += frozen ? 1 : -1;
	} while (delta && (cgrp = cgroup_parent(cgrp)));
}

/*
 * current is about to sleep in a state in which it counts as frozen: the
 * freeze trap, a group stop, a ptrace stop or a vfork wait.
 */
void cgroup_enter_frozen(void)
{
	struct cgroup *cgrp;

	/* Kernel threads are not frozen, exiting tasks are off the lists. */
	if (current->cgroup_frozen ||
	    (current->flags & (PF_KTHREAD | PF_EXITING)))
		return;

	spin_lock_irq(&css_set_lock);
	current->cgroup_frozen = true;
	cgrp = task_dfl_cgroup(current);
	cgrp->freezer.nr_frozen_tasks++;
	cgroup_update_frozen(cgrp);
	spin_unlock_irq(&css_set_lock);
}

/*
 * Without @always_leave a task stays counted while its cgroup is freezing and
 * is sent to the freeze trap, so that the cgroup does not look thawed for a
 * moment.
 */
void cgroup_leave_frozen(bool always_leave)
{
	struct cgroup *cgrp;

	if (!current->cgroup_frozen)
		return;

	spin_lock_irq(&css_set_lock);
	cgrp = task_dfl_cgroup(current);
	if (always_leave || !test_bit(CGRP_FREEZE, &cgrp->flags)) {
		cgrp->freezer.nr_frozen_tasks--;
		WARN_ON_ONCE(cgrp->freezer.nr_frozen_tasks < 0);
		cgroup_update_frozen(cgrp);
		current->cgroup_frozen = false;
	} else {
		/*
		 * cgroup_freeze_task() sets the bit before TIF_SIGPENDING,
		 * test it under siglock: a vfork parent returns to user space
		 * right after this.
		 */
		spin_lock(&current->sighand->siglock);
		if (!(current->jobctl & JOBCTL_TRAP_FREEZE)) {
			current->jobctl |= JOBCTL_TRAP_FREEZE;
			set_thread_flag(TIF_SIGPENDING);
		}
		spin_unlock(&current->sighand->siglock);
	}
	spin_unlock_irq(&css_set_lock);
}

static void cgroup_freeze_task(struct task_struct *task, bool freeze)
{
	unsigned long flags;

	if (!lock_task_sighand(task, &flags))
		return;

	if (!freeze) {
		task->jobctl &= ~JOBCTL_TRAP_FREEZE;
		/*
		 * The freeze trap sleeps interruptibly. Leave tasks in other
		 * sleeps alone, they may not expect a stray wakeup.
		 */
		wake_up_state(task, TASK_INTERRUPTIBLE);
	} else if (!(task->flags & (PF_EXITING | PF_DUMPCORE)) &&
		   !(task->signal->flags & SIGNAL_GROUP_COREDUMP)) {
		/* Those never reach the trap, do not disturb their waits. */
		task->jobctl |= JOBCTL_TRAP_FREEZE;
		signal_wake_up(task, 0);
	}

	unlock_task_sighand(task, &flags);
}

static void cgroup_do_freeze(struct cgroup *cgrp, bool freeze)
{
	struct css_task_iter it;
	struct task_struct *task;

	spin_lock_irq(&css_set_lock);
	if (freeze)
		set_bit(CGRP_FREEZE, &cgrp->flags);
	else
		clear_bit(CGRP_FREEZE, &cgrp->flags);
	spin_unlock_irq(&css_set_lock);

	css_task_iter_start(&cgrp->self, &it);
	while ((task = css_task_iter_next(&it))) {
		if (task->flags & PF_KTHREAD)
			continue;
		cgroup_freeze_task(task, freeze);
	}
	css_task_iter_end(&it);

	/* Covers cgroups without tasks and tasks already where they belong. */
	spin_lock_irq(&css_set_lock);
	cgroup_update_frozen(cgrp);
	spin_unlock_irq(&css_set_lock);
}

/* @task moved on the default hierarchy. */
void cgroup_freezer_migrate_task(struct task_struct *task,
				 struct cgroup *src, struct cgroup *dst)
{
	lockdep_assert_held(&css_set_lock);

	if (task->flags & PF_KTHREAD)
		return;

	if (!test_bit(CGRP_FREEZE, &src->flags) &&
	    !test_bit(CGRP_FREEZE, &dst->flags) &&
	    !task->cgroup_frozen)
		return;

	if (task->cgroup_frozen) {
		dst->freezer.nr_frozen_tasks++;
		src->freezer.nr_frozen_tasks--;
	}
	cgroup_update_frozen(dst);
	cgroup_update_frozen(src);

	cgroup_freeze_task(task, test_bit(CGRP_FREEZE, &dst->flags));
}

/* cgroup.freeze was written, cgroup_mutex is held. */
void cgroup_freeze(struct cgroup *cgrp, bool freeze)
{
	struct cgroup_subsys_state *css;
	bool applied = false;

	if (cgrp->freezer.freeze == freeze)
		return;

	cgrp->freezer.freeze = freeze;

	css_for_each_descendant_pre(css, &cgrp->self) {
		struct cgroup *dsct = css->cgroup;
		bool old_e;

		if (!(css->flags & CSS_ONLINE))
			continue;

		old_e = dsct->freezer.e_freeze;
		dsct->freezer.e_freeze = dsct->freezer.freeze ||
					 cgroup_parent(dsct)->freezer.e_freeze;
		if (dsct->freezer.e_freeze == old_e) {
			/* Nothing changes further down either. */
			css = css_rightmost_descendant(css);
			continue;
		}

		cgroup_do_freeze(dsct, freeze);
		applied = true;
	}

	/* An ancestor decides: tell a waiter that nothing will change. */
	if (!applied)
		cgroup_file_notify(&cgrp->events_file);
}
