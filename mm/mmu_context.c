/* Copyright (C) 2009 Red Hat, Inc.
 *
 * See ../COPYING for licensing terms.
 */

#include <linux/mm.h>
#include <linux/mmu_context.h>
#include <linux/export.h>
#include <linux/sched.h>

#include <asm/mmu_context.h>

/*
 * use_mm
 *	Makes the calling kernel thread take on the specified
 *	mm context.
 *	(Note: this routine is intended to be called only
 *	from a kernel thread context)
 */
void use_mm(struct mm_struct *mm)
{
	struct mm_struct *active_mm;
	struct task_struct *tsk = current;
#ifdef CONFIG_TALKMAN_MEMBARRIER_MM_STATE
	unsigned long flags;
#endif

	task_lock(tsk);
#ifdef CONFIG_TALKMAN_MEMBARRIER_MM_STATE
	local_irq_save(flags);
#endif
	active_mm = tsk->active_mm;
	if (active_mm != mm) {
		atomic_inc(&mm->mm_count);
		tsk->active_mm = mm;
	}
	tsk->mm = mm;
#ifdef CONFIG_TALKMAN_MEMBARRIER_MM_STATE
	talkman_membarrier_update_current_mm(mm);
	local_irq_restore(flags);
#endif
	switch_mm(active_mm, mm, tsk);
	task_unlock(tsk);

	if (active_mm != mm)
		mmdrop(active_mm);
#ifdef CONFIG_TALKMAN_MEMBARRIER_MM_STATE
	/* A borrower of an already active mm still needs a barrier. */
	smp_mb();
#endif
}
EXPORT_SYMBOL_GPL(use_mm);

/*
 * unuse_mm
 *	Reverses the effect of use_mm, i.e. releases the
 *	specified mm context which was earlier taken on
 *	by the calling kernel thread
 *	(Note: this routine is intended to be called only
 *	from a kernel thread context)
 */
void unuse_mm(struct mm_struct *mm)
{
	struct task_struct *tsk = current;
#ifdef CONFIG_TALKMAN_MEMBARRIER_MM_STATE
	unsigned long flags;
#endif

	task_lock(tsk);
	sync_mm_rss(mm);
#ifdef CONFIG_TALKMAN_MEMBARRIER_MM_STATE
	/* Order the borrower's accesses before clearing its logical mm. */
	smp_mb();
	local_irq_save(flags);
#endif
	tsk->mm = NULL;
#ifdef CONFIG_TALKMAN_MEMBARRIER_MM_STATE
	talkman_membarrier_update_current_mm(NULL);
	local_irq_restore(flags);
#endif
	/* active_mm is still 'mm' */
	enter_lazy_tlb(mm, tsk);
	task_unlock(tsk);
}
EXPORT_SYMBOL_GPL(unuse_mm);
