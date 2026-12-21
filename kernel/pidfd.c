/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Basic Linux process handles for the opt-in Talkman 3.10 kernel.
 * Adapted from pidfd_open, poll, and pidfd_send_signal in Linux v5.4
 * (219d54332a09e8d8741c1e1982f5eae56099de85), including Christian
 * Brauner's original pidfd_open change 32fcb426ec001cb6d5a4a195091a8486ea77e2df.
 */
#include <linux/anon_inodes.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/pid.h>
#include <linux/poll.h>
#include <linux/sched.h>
#include <linux/signal.h>
#include <linux/syscalls.h>
#include <linux/talkman_pidfd.h>
#include <linux/user_namespace.h>

static int pidfd_release(struct inode *inode, struct file *file)
{
	put_pid(file->private_data);
	return 0;
}

static unsigned int pidfd_poll(struct file *file, poll_table *wait)
{
	struct pid *pid = file->private_data;
	struct task_struct *task;
	unsigned int ready = 0;

	poll_wait(file, &pid->wait_pidfd, wait);

	/* In this tree PIDTYPE_PID is also the leader lookup. Serialize
	 * against de_thread() assigning the same identity to a new leader
	 * and against the final thread leaving the group.
	 */
	read_lock(&tasklist_lock);
	task = pid_task(pid, PIDTYPE_PID);
	if (!task || (task->exit_state && thread_group_empty(task)))
		ready = POLLIN | POLLRDNORM;
	read_unlock(&tasklist_lock);

	return ready;
}

static const struct file_operations talkman_pidfd_fops = {
	.release = pidfd_release,
	.poll = pidfd_poll,
	.llseek = no_llseek,
};

SYSCALL_DEFINE2(pidfd_open, pid_t, nr, unsigned int, flags)
{
	struct task_struct *task;
	struct pid *pid;
	int fd;

	if (nr <= 0 || flags)
		return -EINVAL;

	pid = find_get_pid(nr);
	if (!pid)
		return -ESRCH;

	read_lock(&tasklist_lock);
	task = pid_task(pid, PIDTYPE_PID);
	fd = !task ? -ESRCH : !thread_group_leader(task) ? -EINVAL : 0;
	read_unlock(&tasklist_lock);

	/* On success the anonymous file owns the single reference. */
	if (!fd)
		fd = anon_inode_getfd("[pidfd]", &talkman_pidfd_fops,
				      pid, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		put_pid(pid);

	return fd;
}

SYSCALL_DEFINE4(pidfd_send_signal, int, fd, int, sig,
		siginfo_t __user *, uinfo, unsigned int, flags)
{
	struct fd rf;
	struct pid *pid;
	struct siginfo info = {};
	int ret;

	if (flags)
		return -EINVAL;

	/* lmkd uses ordinary SI_USER delivery. Custom siginfo (including
	 * compat translation), signal groups, and flags are a later ABI.
	 */
	if (uinfo)
		return -EOPNOTSUPP;

	rf = fdget(fd);
	if (!rf.file)
		return -EBADF;
	ret = -EBADF;
	if (rf.file->f_op != &talkman_pidfd_fops)
		goto out;

	pid = rf.file->private_data;

	/* An fd may have crossed a namespace after open via SCM_RIGHTS.
	 * Check visibility again, without looking up a task by numeric PID.
	 */
	ret = -EINVAL;
	if (!pid_vnr(pid))
		goto out;

	info.si_signo = sig;
	info.si_code = SI_USER;
	info.si_pid = task_tgid_vnr(current);
	info.si_uid = from_kuid_munged(current_user_ns(), current_uid());

	/* Same permission checks as kill(2), including security_task_kill. */
	ret = kill_pid_info(sig, &info, pid);
out:
	fdput(rf);
	return ret;
}

/* Called with tasklist_lock write held, after the exit state is published. */
struct pid *talkman_pidfd_hold_exit(struct task_struct *task)
{
	if (!task->exit_state || !thread_group_leader(task) ||
	    !thread_group_empty(task))
		return NULL;
	return get_pid(task_pid(task));
}

/* The caller has dropped tasklist_lock before notifications can run. */
void talkman_pidfd_notify(struct pid *pid)
{
	if (pid) {
		wake_up_all(&pid->wait_pidfd);
		put_pid(pid);
	}
}
