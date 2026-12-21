/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_TALKMAN_PIDFD_H
#define _LINUX_TALKMAN_PIDFD_H

#include <linux/stddef.h>

struct pid;
struct task_struct;

#ifdef CONFIG_TALKMAN_PIDFD
struct pid *talkman_pidfd_hold_exit(struct task_struct *task);
void talkman_pidfd_notify(struct pid *pid);
#else
static inline struct pid *talkman_pidfd_hold_exit(struct task_struct *task)
{
	return NULL;
}

static inline void talkman_pidfd_notify(struct pid *pid)
{
}
#endif

#endif
