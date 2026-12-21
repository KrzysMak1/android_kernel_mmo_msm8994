/* SPDX-License-Identifier: GPL-2.0 */
/* Initramfs-only process handle smoke test. All targets are our own children. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif

static void finish(int ok)
{
	puts(ok ? "VMPIDFD RESULT PASS" : "VMPIDFD RESULT FAIL");
	fflush(NULL);
	sync();
	reboot(RB_POWER_OFF);
	reboot(RB_HALT_SYSTEM);
	for (;;)
		pause();
}

static void require(int ok, const char *why)
{
	if (!ok) {
		perror(why);
		finish(0);
	}
}

static void init_output(void)
{
	int fd;

	if (fcntl(STDOUT_FILENO, F_GETFD) != -1)
		return;
	fd = open("/dev/kmsg", O_WRONLY);
	if (fd < 0)
		return;
	if (dup2(fd, STDOUT_FILENO) >= 0)
		dup2(fd, STDERR_FILENO);
	if (fd > STDERR_FILENO)
		close(fd);
}

static int open_pidfd(pid_t pid, unsigned int flags)
{
	return syscall(SYS_pidfd_open, pid, flags);
}

static int send_pidfd(int fd, int sig, siginfo_t *info, unsigned flags)
{
	return syscall(SYS_pidfd_send_signal, fd, sig, info, flags);
}

static void token(int fd)
{
	char c = 0;

	require(read(fd, &c, 1) == 1 && c == '+', "child readiness marker");
}

static void zap_owned_child(int fd, pid_t pid)
{
	int status;

	require(send_pidfd(fd, SIGTERM, NULL, 0) == 0, "signal own child");
	require(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) &&
		WTERMSIG(status) == SIGTERM, "owned child received signal");
}

static int own_epoll(int pidfd)
{
	struct epoll_event event = { .events = EPOLLIN, .data.u32 = 61 };
	int ep = epoll_create1(EPOLL_CLOEXEC);

	require(ep >= 0, "create pidfd epoll fd");
	require(epoll_ctl(ep, EPOLL_CTL_ADD, pidfd, &event) == 0,
		"register EPOLLIN for own child");
	return ep;
}

static void exit_event(int ep)
{
	struct epoll_event event;

	require(epoll_wait(ep, &event, 1, 2000) == 1 && event.data.u32 == 61 &&
		(event.events & EPOLLIN), "process exit EPOLLIN");
}

static void no_event(int ep)
{
	struct epoll_event event;
	require(epoll_wait(ep, &event, 1, 100) == 0, "live process must not be ready");
}

static pid_t own_sleeper(void)
{
	pid_t child = fork();

	require(child >= 0, "create private sleeper");
	if (!child)
		for (;;)
			pause();
	return child;
}

static void permission_check(int fd, pid_t target)
{
	struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct caps[2] = {};
	int status;
	pid_t child = fork();

	require(child >= 0, "fork credential check");
	if (!child) {
		if (setgroups(0, NULL) || setgid(65534) || setuid(65534) ||
		    syscall(SYS_capget, &h, caps) || caps[0].effective || caps[1].effective)
			_exit(21);
		if (kill(target, 0) != -1 || errno != EPERM)
			_exit(22);
		if (send_pidfd(fd, 0, NULL, 0) != -1 || errno != EPERM)
			_exit(23);
		_exit(0);
	}
	require(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
		WEXITSTATUS(status) == 0, "pidfd preserves kill(2) denial");
	puts("VMPIDFD cross-UID signal 0 denied with no effective capabilities");
}

static int namespaced(void *opaque)
{
	int fd = *(int *)opaque;
	int own;

	if (getpid() != 1)
		return 31;
	if (send_pidfd(fd, 0, NULL, 0) != -1 || errno != EINVAL)
		return 32;
	own = open_pidfd(1, 0);
	if (own < 0 || send_pidfd(own, 0, NULL, 0) < 0)
		return 33;
	close(own);
	return 0;
}

static void namespace_check(int fd)
{
	char stack[64 * 1024] __attribute__((aligned(16)));
	int status;
	pid_t child = clone(namespaced, stack + sizeof(stack),
			    CLONE_NEWPID | SIGCHLD, &fd);

	require(child >= 0, "clone process in disposable PID namespace");
	require(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
		WEXITSTATUS(status) == 0, "inherited FD does not widen PID namespace");
	puts("VMPIDFD inherited outer namespace handle denied; inner self works");
}

static void reuse_check(pid_t old, int stale)
{
	char buf[32];
	int last = open("/ns-proc/sys/kernel/ns_last_pid", O_WRONLY | O_CLOEXEC);
	int own, n;
	pid_t child;

	if (last < 0 && errno == ENOENT) {
		puts("VMPIDFD SKIP forced numerical reuse requires CHECKPOINT_RESTORE");
		return;
	}
	require(last >= 0, "open guest-only PID allocator control");
	n = snprintf(buf, sizeof(buf), "%ld\n", (long)old - 1);
	require(n > 0 && n < (int)sizeof(buf), "PID control value");
	require(write(last, buf, n) == n && close(last) == 0, "seed guest-only next PID");
	child = own_sleeper();
	require(child == old, "confirm numeric PID reused in disposable guest");
	own = open_pidfd(child, 0);
	require(own >= 0 && send_pidfd(own, 0, NULL, 0) == 0,
		"new descriptor refers to the replacement");
	require(send_pidfd(stale, 0, NULL, 0) == -1 && errno == ESRCH,
		"stale descriptor never resolves the replacement");
	zap_owned_child(own, child);
	require(close(own) == 0, "close replacement pidfd");
	puts("VMPIDFD safe object identity across verified numerical PID reuse");
}

static int recycle_in_namespace(void *unused)
{
	pid_t old;
	int stale;

	(void)unused;
	require(getpid() == 1, "PID reuse test has its own init");
	require(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0,
		"private test mount namespace");
	require(mount("proc", "/ns-proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC,
		      NULL) == 0, "mount only the inner PID namespace proc");
	old = own_sleeper();
	stale = open_pidfd(old, 0);
	require(stale >= 0, "open inner namespace process pidfd");
	zap_owned_child(stale, old);
	reuse_check(old, stale);
	require(close(stale) == 0, "close inner namespace stale handle");
	return 0;
}

static void reuse_namespace(void)
{
	char stack[64 * 1024] __attribute__((aligned(16)));
	int status;
	pid_t child;

	child = clone(recycle_in_namespace, stack + sizeof(stack),
		      CLONE_NEWPID | CLONE_NEWNS | SIGCHLD, NULL);
	require(child > 0, "isolate deterministic reuse from guest init PID namespace");
	require(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
		WEXITSTATUS(status) == 0, "isolated PID-reuse result");
}

struct sibling_args {
	int report;
	int proceed;
	int exec_after;
};

static void *sibling(void *arg)
{
	struct sibling_args args = *(struct sibling_args *)arg;
	struct sibling_args *a = &args;
	pid_t tid = syscall(SYS_gettid);

	free(arg);
	if (write(a->report, &tid, sizeof(tid)) != sizeof(tid))
		_exit(41);
	token(a->proceed);
	if (a->exec_after) {
		char fd[20];

		snprintf(fd, sizeof(fd), "%d", a->report);
		execl("/init", "init", "--exec-sibling", fd, (char *)NULL);
		_exit(42);
	}
	return NULL;
}

static void threaded_case(int exec_after)
{
	int report[2], lead[2], proceed[2], fd, ep, status;
	pid_t child, tid;

	require(pipe(report) == 0 && pipe(lead) == 0 && pipe(proceed) == 0,
		"create task synchronization pipes");
	child = fork();
	require(child >= 0, "create threaded child");
	if (!child) {
		struct sibling_args *a = malloc(sizeof(*a));
		pthread_t thread;

		if (!a)
			_exit(40);
		*a = (struct sibling_args){ report[1], proceed[0], exec_after };
		close(report[0]);
		close(lead[1]);
		close(proceed[1]);
		if (pthread_create(&thread, NULL, sibling, a))
			_exit(43);
		token(lead[0]);
		if (exec_after)
			for (;;)
				pause();
		/* Do not leave a pointer to a soon-exiting thread's stack. */
		pthread_exit(NULL);
	}

	close(report[1]);
	close(lead[0]);
	close(proceed[0]);
	require(read(report[0], &tid, sizeof(tid)) == sizeof(tid) && tid > 0 &&
		tid != child, "secondary thread is live");
	require(open_pidfd(tid, 0) == -1 && errno == EINVAL, "reject nonleader TID");
	fd = open_pidfd(child, 0);
	require(fd >= 0, "open live threaded process");
	ep = own_epoll(fd);
	no_event(ep);
	require(write(lead[1], "+", 1) == 1 && close(lead[1]) == 0,
		"give leader control");
	if (exec_after) {
		require(write(proceed[1], "+", 1) == 1, "allow sibling exec");
		token(report[0]); /* From the new userspace image. */
		require(send_pidfd(fd, 0, NULL, 0) == 0,
			"original pidfd tracks the same process after nonleader exec");
		no_event(ep);
		require(send_pidfd(fd, SIGTERM, NULL, 0) == 0, "signal replaced image");
	} else {
		char path[80], stat[300], *state;
		int attempts = 30;

		snprintf(path, sizeof(path), "/proc/%ld/task/%ld/stat",
			 (long)child, (long)child);
		do {
			int pfd = open(path, O_RDONLY | O_CLOEXEC);
			ssize_t n;

			require(pfd >= 0, "observe leader state");
			n = read(pfd, stat, sizeof(stat) - 1);
			require(n > 0 && close(pfd) == 0, "read leader state");
			stat[n] = '\0';
			state = strrchr(stat, ')');
			require(state != NULL && state[1] == ' ', "parse leader state");
			if (state[2] == 'Z')
				break;
			usleep(10000);
		} while (--attempts);
		require(attempts > 0, "verify leader zombie while sibling waits");
		no_event(ep);
		require(write(proceed[1], "+", 1) == 1, "allow final sibling exit");
	}

	exit_event(ep);
	require(waitpid(child, &status, 0) == child, "reap threaded group");
	require(exec_after ? WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM :
			     WIFEXITED(status) && WEXITSTATUS(status) == 0,
		"threaded group final status");
	require(close(report[0]) == 0 && close(proceed[1]) == 0 &&
		close(ep) == 0 && close(fd) == 0, "close threaded test descriptors");
	puts(exec_after ? "VMPIDFD nonleader exec retains live process identity" :
			  "VMPIDFD exited leader stays quiet until final sibling exits");
}

static void compat_case(void)
{
	pid_t child;
	int status;

	if (access("/pidfd-arm32", X_OK)) {
		puts("VMPIDFD SKIP optional AArch32 helper not in initramfs");
		return;
	}
	child = fork();
	require(child >= 0, "fork AArch32 test");
	if (!child) {
		execl("/pidfd-arm32", "pidfd-arm32", "V", (char *)NULL);
		_exit(51);
	}
	require(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
		WEXITSTATUS(status) == 0, "AArch32 pidfd test");
}

int main(int argc, char **argv)
{
	struct utsname uts;
	struct pollfd terminal;
	char buf;
	siginfo_t info;
	pid_t child;
	int fd, dupfd, ep, status, i;
	const int holes[] = { 423, 425, 433 };

	if (uname(&uts) || strncmp(uts.release, "3.10.108-qemu-pidfd", 19))
		return 2;
	if (argc == 3 && !strcmp(argv[1], "--exec-sibling")) {
		if (write(atoi(argv[2]), "+", 1) != 1)
			return 3;
		for (;;)
			pause();
	}
	if (getpid() != 1)
		return 2;
	init_output();
	memset(&info, 0, sizeof(info));
	setvbuf(stdout, NULL, _IOLBF, 0);
	require(mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC,
		      NULL) == 0, "mount guest proc");
	require(mount("selinuxfs", "/selinux", "selinuxfs",
		      MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0,
		"mount guest SELinux filesystem");
	fd = open("/selinux/enforce", O_RDONLY);
	require(fd >= 0 && read(fd, &buf, 1) == 1 && buf == '1' && close(fd) == 0,
		"SELinux enforcing state");
	puts("VMPIDFD SELinux enforcing=1 (no Android sepolicy loaded)");
	for (i = 0; i < (int)(sizeof(holes) / sizeof(*holes)); i++)
		require(syscall(holes[i], 0, 0, 0, 0) == -1 && errno == ENOSYS,
			"unused syscall slot remains ENOSYS");
	require(open_pidfd(0, 0) == -1 && errno == EINVAL, "zero PID is invalid");
	require(open_pidfd(getpid(), 1) == -1 && errno == EINVAL, "unknown open flags");
	require(send_pidfd(-1, 0, NULL, 0) == -1 && errno == EBADF, "bad fd");
	child = own_sleeper();
	fd = open_pidfd(child, 0);
	require(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC, "real CLOEXEC process fd");
	require(read(fd, &buf, 1) == -1 && errno == EINVAL, "not an ordinary data FD");
	require(send_pidfd(fd, 0, &info, 0) == -1 && errno == EOPNOTSUPP,
		"unsupported custom siginfo rejected");
	require(send_pidfd(fd, 0, NULL, 1) == -1 && errno == EINVAL, "unknown signal flags");
	require(send_pidfd(fd, 0, NULL, 0) == 0, "signal 0 to a permitted owned child");
	permission_check(fd, child);
	namespace_check(fd);
	ep = own_epoll(fd);
	require(send_pidfd(ep, 0, NULL, 0) == -1 && errno == EBADF,
		"unrelated file descriptor is not a pidfd");
	dupfd = dup(fd);
	require(dupfd >= 0 && close(fd) == 0, "duplicate preserves handle");
	no_event(ep);
	require(send_pidfd(dupfd, SIGTERM, NULL, 0) == 0, "terminate only our guest child");
	exit_event(ep);
	terminal.fd = dupfd;
	terminal.events = POLLIN;
	require(poll(&terminal, 1, 0) == 1 && (terminal.revents & POLLIN),
		"level-triggered POLLIN on exited process");
	require(waitpid(child, &status, 0) == child && WIFSIGNALED(status) &&
		WTERMSIG(status) == SIGTERM, "reap exact exited child");
	require(send_pidfd(dupfd, 0, NULL, 0) == -1 && errno == ESRCH,
		"exited process handle does not signal");
	require(close(dupfd) == 0 && close(ep) == 0, "close retained monitoring state");
	reuse_namespace();
	puts("VMPIDFD valid FD, quiet while live, EPOLLIN on exit, syscall holes");
	threaded_case(0);
	threaded_case(1);
	compat_case();
	finish(1);
	return 0;
}
