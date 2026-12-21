/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PSI_MEMORY_H
#define _LINUX_PSI_MEMORY_H

#include <linux/types.h>

struct task_struct;

#ifdef CONFIG_TALKMAN_PSI_MEMORY
void psi_memory_init(void);
void psi_memory_set_task(struct task_struct *task, int cpu,
			 bool runnable, bool sleeping);
void psi_memory_tick(struct task_struct *task, int cpu);
void psi_memstall_enter(unsigned long *saved);
void psi_memstall_leave(unsigned long *saved);
#else
static inline void psi_memory_init(void) {}
static inline void psi_memory_set_task(struct task_struct *task, int cpu,
				      bool runnable, bool sleeping) {}
static inline void psi_memory_tick(struct task_struct *task, int cpu) {}
static inline void psi_memstall_enter(unsigned long *saved) {}
static inline void psi_memstall_leave(unsigned long *saved) {}
#endif

#endif
