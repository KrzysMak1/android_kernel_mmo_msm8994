/*
 * waitid(P_PIDFD) and PIDFD_NONBLOCK, using raw syscalls so that the arm32
 * build goes through the compat entry points.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define T_P_PIDFD 3
#define T_PIDFD_NONBLOCK O_NONBLOCK
#define T_CLONE_PIDFD 0x1000

static int failed;

#define CHECK(c, ...) do { \
	if (!(c)) { \
		failed++; \
		printf("FAIL line %d: ", __LINE__); \
		printf(__VA_ARGS__); \
		printf(" (errno %d %s)\n", errno, strerror(errno)); \
	} \
} while (0)

#define CHECK_ERR(expr, err) do { \
	errno = 0; \
	long r_ = (expr); \
	CHECK(r_ == -1 && errno == (err), "%s returned %ld, wanted %s", \
	      #expr, r_, #err); \
} while (0)

static int pidfd_open_(pid_t pid, unsigned int flags)
{
	return syscall(434, pid, flags);
}

static long waitid_(int which, int id, siginfo_t *si, int opt,
		    struct rusage *ru)
{
	return syscall(__NR_waitid, which, id, si, opt, ru);
}

static void dirty(siginfo_t *si)
{
	memset(si, 0x5a, sizeof(*si));
}

/* A child that lives until something is written to its pipe. */
static pid_t child_wait(int *wfd, int code)
{
	int p[2];
	char c;
	pid_t pid;

	if (pipe(p))
		return -1;
	pid = fork();
	if (!pid) {
		close(p[1]);
		if (read(p[0], &c, 1) != 1)
			_exit(1);
		_exit(code);
	}
	close(p[0]);
	*wfd = p[1];
	return pid;
}

static void release(int wfd)
{
	CHECK(write(wfd, "x", 1) == 1, "release child");
	close(wfd);
}

static void test_exit_and_nohang(void)
{
	struct rusage ru;
	siginfo_t si;
	int wfd, fd;
	pid_t pid = child_wait(&wfd, 7);

	fd = pidfd_open_(pid, 0);
	CHECK(fd >= 0, "pidfd_open");

	dirty(&si);
	CHECK(waitid_(T_P_PIDFD, fd, &si, WEXITED | WNOHANG, NULL) == 0,
	      "WNOHANG on a running child");
	CHECK(si.si_signo == 0 && si.si_pid == 0,
	      "WNOHANG left signo %d pid %d", si.si_signo, si.si_pid);
	CHECK_ERR(waitid_(T_P_PIDFD, fd, &si, 0, NULL), EINVAL);
	CHECK_ERR(waitid_(T_P_PIDFD, fd, &si, WEXITED | 0x10000000, NULL),
		  EINVAL);

	release(wfd);
	/* WNOWAIT reports the zombie and leaves it for the second call. */
	dirty(&si);
	CHECK(waitid_(T_P_PIDFD, fd, &si, WEXITED | WNOWAIT, NULL) == 0,
	      "WNOWAIT");
	CHECK(si.si_code == CLD_EXITED && si.si_status == 7 &&
	      si.si_pid == pid, "WNOWAIT code %d status %d", si.si_code,
	      si.si_status);
	dirty(&si);
	memset(&ru, 0xff, sizeof(ru));
	CHECK(waitid_(T_P_PIDFD, fd, &si, WEXITED, &ru) == 0, "reap");
	CHECK(si.si_signo == SIGCHLD && si.si_code == CLD_EXITED &&
	      si.si_status == 7 && si.si_pid == pid && si.si_uid == getuid(),
	      "reap signo %d code %d status %d pid %d", si.si_signo,
	      si.si_code, si.si_status, si.si_pid);
	CHECK(ru.ru_utime.tv_sec >= 0 && ru.ru_utime.tv_sec < 100,
	      "rusage not written");
	CHECK_ERR(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL), ECHILD);
	close(fd);
}

static void test_kill_stop_continue(void)
{
	siginfo_t si;
	int wfd, fd;
	pid_t pid = child_wait(&wfd, 0);

	fd = pidfd_open_(pid, 0);
	CHECK(syscall(424, fd, SIGSTOP, NULL, 0) == 0, "stop");
	dirty(&si);
	CHECK(waitid_(T_P_PIDFD, fd, &si, WSTOPPED, NULL) == 0, "WSTOPPED");
	CHECK(si.si_code == CLD_STOPPED && si.si_status == SIGSTOP &&
	      si.si_pid == pid, "stopped code %d status %d", si.si_code,
	      si.si_status);
	CHECK(syscall(424, fd, SIGCONT, NULL, 0) == 0, "cont");
	dirty(&si);
	CHECK(waitid_(T_P_PIDFD, fd, &si, WCONTINUED, NULL) == 0,
	      "WCONTINUED");
	CHECK(si.si_code == CLD_CONTINUED && si.si_status == SIGCONT,
	      "continued code %d status %d", si.si_code, si.si_status);
	CHECK(syscall(424, fd, SIGKILL, NULL, 0) == 0, "kill");
	dirty(&si);
	CHECK(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL) == 0, "killed");
	CHECK(si.si_code == CLD_KILLED && si.si_status == SIGKILL,
	      "killed code %d status %d", si.si_code, si.si_status);
	close(fd);
	close(wfd);
}

static void test_nonblock(void)
{
	siginfo_t si;
	int wfd, fd, fd2;
	pid_t pid = child_wait(&wfd, 3);

	CHECK_ERR(pidfd_open_(pid, 1), EINVAL);
	CHECK_ERR(pidfd_open_(pid, T_PIDFD_NONBLOCK | 1), EINVAL);
	fd = pidfd_open_(pid, T_PIDFD_NONBLOCK);
	CHECK(fd >= 0, "pidfd_open(PIDFD_NONBLOCK)");
	CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK, "O_NONBLOCK not set");
	CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC, "not close-on-exec");

	dirty(&si);
	CHECK_ERR(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL), EAGAIN);
	CHECK(si.si_signo == 0 && si.si_pid == 0,
	      "EAGAIN left signo %d pid %d", si.si_signo, si.si_pid);
	CHECK_ERR(waitid_(T_P_PIDFD, fd, NULL, WEXITED, NULL), EAGAIN);
	/* An explicit WNOHANG keeps the zero return. */
	CHECK(waitid_(T_P_PIDFD, fd, &si, WEXITED | WNOHANG, NULL) == 0,
	      "WNOHANG on a nonblocking pidfd");

	/* The file flag is what counts, not how the pidfd was made. */
	fd2 = pidfd_open_(pid, 0);
	CHECK(fcntl(fd2, F_SETFL, O_NONBLOCK) == 0, "F_SETFL");
	CHECK_ERR(waitid_(T_P_PIDFD, fd2, &si, WEXITED, NULL), EAGAIN);

	release(wfd);
	CHECK(waitid_(T_P_PIDFD, fd2, &si, WEXITED | WNOWAIT | WNOHANG,
		      NULL) == 0, "poll zombie");
	usleep(200000);
	dirty(&si);
	CHECK(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL) == 0,
	      "nonblocking reap");
	CHECK(si.si_status == 3, "status %d", si.si_status);
	CHECK_ERR(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL), ECHILD);
	close(fd);
	close(fd2);
}

static void test_bad_fds(void)
{
	siginfo_t si;
	int p[2], fd, wfd;
	char path[64];
	pid_t pid = child_wait(&wfd, 0);

	CHECK_ERR(waitid_(T_P_PIDFD, -1, &si, WEXITED, NULL), EINVAL);
	CHECK_ERR(waitid_(T_P_PIDFD, 1000, &si, WEXITED, NULL), EBADF);
	fd = open("/proc/self/status", O_RDONLY);
	CHECK_ERR(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL), EBADF);
	close(fd);
	CHECK(pipe(p) == 0, "pipe");
	CHECK_ERR(waitid_(T_P_PIDFD, p[0], &si, WEXITED, NULL), EBADF);
	close(p[0]);
	close(p[1]);
	/* A /proc/<pid> directory signals, but waitid() does not take it. */
	snprintf(path, sizeof(path), "/proc/%d", pid);
	fd = open(path, O_RDONLY | O_DIRECTORY);
	CHECK(fd >= 0, "open %s", path);
	CHECK_ERR(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL), EBADF);
	close(fd);
	/* O_PATH descriptors carry no file operations. */
	fd = open("/proc/self", O_PATH);
	CHECK_ERR(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL), EBADF);
	close(fd);
	release(wfd);
	CHECK(waitpid(pid, NULL, 0) == pid, "reap");
}

static void test_not_a_child(void)
{
	int p[2], wfd, fd;
	siginfo_t si;
	pid_t mid, grand;

	fd = pidfd_open_(getpid(), 0);
	CHECK_ERR(waitid_(T_P_PIDFD, fd, &si, WEXITED | WNOHANG, NULL),
		  ECHILD);
	close(fd);

	CHECK(pipe(p) == 0, "pipe");
	mid = fork();
	if (!mid) {
		pid_t g = child_wait(&wfd, 0);

		if (write(p[1], &g, sizeof(g)) != sizeof(g))
			_exit(1);
		usleep(500000);
		release(wfd);
		waitpid(g, NULL, 0);
		_exit(0);
	}
	CHECK(read(p[0], &grand, sizeof(grand)) == sizeof(grand), "grandchild");
	fd = pidfd_open_(grand, 0);
	CHECK(fd >= 0, "pidfd_open grandchild");
	CHECK_ERR(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL), ECHILD);
	close(fd);
	CHECK(waitpid(mid, NULL, 0) == mid, "reap middle");
	close(p[0]);
	close(p[1]);
}

static int tid_pipe[2], hold_pipe[2];

static void *thread_hold(void *arg)
{
	pid_t tid = syscall(__NR_gettid);
	char c;

	(void)arg;
	if (write(tid_pipe[1], &tid, sizeof(tid)) != sizeof(tid) ||
	    read(hold_pipe[0], &c, 1) != 1)
		syscall(__NR_exit_group, 1);
	syscall(__NR_exit_group, 11);
	return NULL;
}

static void *thread_waiter(void *arg)
{
	siginfo_t si;
	int fd = *(int *)arg;

	dirty(&si);
	CHECK(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL) == 0,
	      "wait from a second thread");
	CHECK(si.si_status == 11, "status %d", si.si_status);
	return NULL;
}

/* The group leader exits first; the pidfd is ready only when all are gone. */
static void test_threads(void)
{
	pthread_t waiter;
	siginfo_t si;
	pid_t pid, tid;
	int fd;

	CHECK(pipe(tid_pipe) == 0 && pipe(hold_pipe) == 0, "pipes");
	pid = fork();
	if (!pid) {
		pthread_t t;

		pthread_create(&t, NULL, thread_hold, NULL);
		syscall(__NR_exit, 0);
	}
	CHECK(read(tid_pipe[0], &tid, sizeof(tid)) == sizeof(tid), "tid");
	CHECK_ERR(pidfd_open_(tid, 0), EINVAL);
	fd = pidfd_open_(pid, 0);
	CHECK(fd >= 0, "pidfd_open leader");
	usleep(200000);
	dirty(&si);
	CHECK(waitid_(T_P_PIDFD, fd, &si, WEXITED | WNOHANG, NULL) == 0 &&
	      si.si_pid == 0, "leader alone must not be reported");
	pthread_create(&waiter, NULL, thread_waiter, &fd);
	usleep(200000);
	CHECK(write(hold_pipe[1], "x", 1) == 1, "release thread");
	pthread_join(waiter, NULL);
	close(fd);
}

static volatile sig_atomic_t alarms;

static void on_alarm(int sig)
{
	(void)sig;
	alarms++;
}

static void test_signals(void)
{
	struct itimerval it = { .it_value.tv_usec = 100000 };
	struct sigaction sa;
	siginfo_t si;
	int wfd, fd;
	pid_t pid = child_wait(&wfd, 5);

	fd = pidfd_open_(pid, 0);
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_alarm;
	sigaction(SIGALRM, &sa, NULL);
	setitimer(ITIMER_REAL, &it, NULL);
	CHECK_ERR(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL), EINTR);
	CHECK(alarms == 1, "alarms %d", (int)alarms);
	release(wfd);
	CHECK(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL) == 0 &&
	      si.si_status == 5, "after EINTR");
	close(fd);
}

/*
 * A child cloned without an exit signal is a "clone" child: it takes
 * __WALL or __WCLONE to wait for it.
 */
static void test_clone_pidfd(void)
{
	siginfo_t si;
	/* The kernel insists that the slot for the descriptor starts at 0. */
	int fd = 0;
	long pid;

	pid = syscall(__NR_clone, T_CLONE_PIDFD | SIGCHLD, NULL, &fd, NULL,
		      NULL);
	if (!pid)
		_exit(9);
	CHECK(pid > 0 && fd >= 0, "clone(CLONE_PIDFD)");
	dirty(&si);
	CHECK(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL) == 0 &&
	      si.si_status == 9 && si.si_pid == pid, "CLONE_PIDFD wait");
	close(fd);
	fd = 0;

	pid = syscall(__NR_clone, T_CLONE_PIDFD, NULL, &fd, NULL, NULL);
	if (!pid)
		_exit(10);
	CHECK(pid > 0 && fd >= 0, "clone(CLONE_PIDFD, no signal)");
	CHECK_ERR(waitid_(T_P_PIDFD, fd, &si, WEXITED, NULL), ECHILD);
	dirty(&si);
	CHECK(waitid_(T_P_PIDFD, fd, &si, WEXITED | __WCLONE | WNOWAIT,
		      NULL) == 0 && si.si_status == 10, "__WCLONE");
	CHECK(waitid_(T_P_PIDFD, fd, &si, WEXITED | __WNOTHREAD | __WALL,
		      NULL) == 0 && si.si_status == 10, "__WALL");
	close(fd);
}

/* The other id types must behave as before. */
static void test_old_types(void)
{
	siginfo_t si;
	int wfd;
	pid_t pid = child_wait(&wfd, 2);

	dirty(&si);
	CHECK(waitid_(P_PID, pid, &si, WEXITED | WNOHANG, NULL) == 0 &&
	      si.si_signo == 0 && si.si_pid == 0, "P_PID WNOHANG");
	CHECK_ERR(waitid_(P_PID, 0, &si, WEXITED, NULL), EINVAL);
	CHECK_ERR(waitid_(4, pid, &si, WEXITED, NULL), EINVAL);
	release(wfd);
	CHECK(waitid_(P_PGID, getpgrp(), &si, WEXITED, NULL) == 0 &&
	      si.si_pid == pid && si.si_status == 2, "P_PGID");
	CHECK_ERR(waitid_(P_ALL, 0, &si, WEXITED, NULL), ECHILD);
}

int main(void)
{
	alarm(30);
	signal(SIGALRM, SIG_DFL);
	test_old_types();
	test_exit_and_nohang();
	test_kill_stop_continue();
	test_nonblock();
	test_bad_fds();
	test_not_a_child();
	test_threads();
	test_clone_pidfd();
	alarm(0);
	test_signals();
	printf("%s: talkman-pidfd-wait, %d failures (%zu-bit)\n",
	       failed ? "FAIL" : "PASS", failed, sizeof(long) * 8);
	return !!failed;
}
