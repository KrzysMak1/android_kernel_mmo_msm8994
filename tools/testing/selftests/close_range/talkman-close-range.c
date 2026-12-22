/* SPDX-License-Identifier: GPL-2.0 */
/* Generic VM only. All descriptors belong to this isolated process/child. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__aarch64__)
#define ABI "ARM64"
#define SELF "/init"
#elif defined(__arm__)
#define ABI "ARM32"
#define SELF "/arm-client"
#else
#error ARM fixture
#endif
#define MARK  "CLOSERANGE " ABI " "
#define CR_UNSHARE (1U << 1)
#define CR_CLOEXEC (1U << 2)
#ifndef SYS_close_range
#define SYS_close_range 436
#endif

static int fail(const char *where)
{
	fprintf(stderr, "VMTEST RESULT FAIL " MARK "%s (%s)\n", where,
		errno ? strerror(errno) : "unexpected result");
	return 1;
}

static int cr(unsigned int first, unsigned int last, unsigned int flags)
{
	return (int)syscall(SYS_close_range, first, last, flags);
}

static int own_fds(void)
{
	int fd = open("/dev/null", O_RDONLY);
	if (fd < 0)
		return -1;
	if (dup2(fd, 30) != 30 || dup2(fd, 63) != 63 || dup2(fd, 65) != 65 ||
	    dup2(fd, 96) != 96) {
		close(fd);
		return -1;
	}
	if (fd != 30 && fd != 63 && fd != 65 && fd != 96)
		return close(fd);
	return 0;
}

static void clean_own_fds(void)
{
	close(30);
	close(63);
	close(65);
	close(96);
}

static int fd_is_closed(int fd)
{
	return fcntl(fd, F_GETFD) == -1 && errno == EBADF;
}

static int wait_result(pid_t p)
{
	int status;
	pid_t result;
	do {
		result = waitpid(p, &status, 0);
	} while (result == -1 && errno == EINTR);
	return result == p && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

static int exec_pattern(void)
{
	int witness[2];
	pid_t p;
	if (own_fds() != 0 || pipe(witness) != 0)
		return fail("exec fixture FDs");
	if (write(witness[1], "T", 1) != 1 || close(witness[1]) != 0 ||
	    dup2(witness[0], 65) != 65 || close(witness[0]) != 0)
		return fail("exec inherited owned pipe marker");
	p = fork();
	if (p == -1)
		return fail("exec fixture fork");
	if (p == 0) {
		/* Bionic spawn's intended FD behavior, not a Bionic runtime test. */
		if (cr(3, UINT_MAX, CR_CLOEXEC) != 0 ||
		    fcntl(30, F_GETFD) != FD_CLOEXEC ||
		    fcntl(63, F_GETFD) != FD_CLOEXEC ||
		    fcntl(65, F_GETFD) != FD_CLOEXEC ||
		    fcntl(96, F_GETFD) != FD_CLOEXEC)
			_exit(fail("mark through UINT_MAX before exec"));
		if (fcntl(65, F_SETFD, 0) != 0)
			_exit(fail("explicit keep-fd file action"));
		execl(SELF, SELF, "exec-child", (char *)NULL);
		_exit(fail("exec fixture child"));
	}
	if (wait_result(p) != 0 || fcntl(65, F_GETFD) != 0 ||
	    fcntl(63, F_GETFD) != 0)
		return fail("exec fixture exit/parent fd state");
	clean_own_fds();
	return 0;
}

/* The child initially has the parent's shared FD table, but its own stack. */
static int shared_child(void *arg)
{
	unsigned int mode = *(unsigned int *)arg;
	if (mode == 3) {
		if (cr(1000, 1000, CR_UNSHARE) != 0 || close(63) != 0)
			return fail("UNSHARE on an empty range still splits the table");
		return 0;
	}
	if (cr(63, mode == 2 || mode == 5 ? 65 : UINT_MAX,
	       CR_UNSHARE | (mode == 1 || mode == 5 ? 0 : CR_CLOEXEC)) != 0)
		return fail("shared table call");
	if (fcntl(30, F_GETFD) != 0)
		return fail("shared table lower descriptor preserved");
	if (mode == 1 || mode == 5) {
		if (!fd_is_closed(63) || !fd_is_closed(65) ||
		    (mode == 1 ? !fd_is_closed(96) : fcntl(96, F_GETFD) != 0))
			return fail("UNSHARE close child's sparse range only");
	} else if (fcntl(63, F_GETFD) != FD_CLOEXEC ||
		   fcntl(65, F_GETFD) != FD_CLOEXEC ||
		   fcntl(96, F_GETFD) != (mode == 4 ? FD_CLOEXEC : 0)) {
		return fail("UNSHARE CLOEXEC preserves child's descriptors");
	}
	return 0;
}

static int test_sharing(unsigned int mode)
{
	static unsigned char child_stack[128 * 1024] __attribute__((aligned(16)));
	pid_t p;
	if (own_fds() != 0)
		return fail("shared fixture FDs");
	p = clone(shared_child, child_stack + sizeof(child_stack),
		  SIGCHLD | CLONE_FILES, &mode);
	if (p == -1 || wait_result(p) != 0)
		return fail("shared fixture exit");
	if (fcntl(30, F_GETFD) != 0 || fcntl(63, F_GETFD) != 0 ||
	    fcntl(65, F_GETFD) != 0 || fcntl(96, F_GETFD) != 0)
		return fail("parent shared table unexpectedly altered");
	clean_own_fds();
	return 0;
}

static int reuse_child(void *arg)
{
	int fd;
	(void)arg;
	if (cr(64, UINT_MAX, CR_UNSHARE) != 0)
		return fail("word reuse unshare and close");
	fd = fcntl(30, F_DUPFD, 64);
	if (fd != 64)
		return fail("reopen first free descriptor across a word boundary");
	return close(fd) == 0 ? 0 : fail("close reused descriptor");
}

static int test_word_reuse(void)
{
	static unsigned char child_stack[128 * 1024] __attribute__((aligned(16)));
	pid_t p;
	int fd;
	if (own_fds() != 0)
		return fail("word reuse fixture FDs");
	for (fd = 64; fd < 128; fd++)
		if (dup2(30, fd) != fd)
			return fail("allocate one complete descriptor word");
	p = clone(reuse_child, child_stack + sizeof(child_stack),
		  SIGCHLD | CLONE_FILES, NULL);
	if (p == -1 || wait_result(p) != 0)
		return fail("word reuse fixture exit");
	for (fd = 64; fd < 128; fd++) {
		if (fcntl(fd, F_GETFD) != 0)
			return fail("word reuse parent retains its descriptors");
		close(fd);
	}
	clean_own_fds();
	return 0;
}

static int run(void)
{
	if (own_fds() != 0)
		return fail("ordinary FDs");
	if (cr(63, 65, 0) != 0) {
		if (errno == ENOSYS && fcntl(63, F_GETFD) == 0 &&
		    fcntl(65, F_GETFD) == 0) {
			clean_own_fds();
			puts(access("/expect-off", F_OK) == 0 ?
			     MARK "STOCK OFF PASS" : MARK "RED ENOSYS");
			return access("/expect-off", F_OK) == 0 ? 0 : 2;
		}
		return fail("ordinary inclusive close call");
	}
	if (access("/expect-off", F_OK) == 0 || !fd_is_closed(63) ||
	    !fd_is_closed(65) || fcntl(30, F_GETFD) != 0 || fcntl(96, F_GETFD) != 0)
		return fail("ordinary close exact range");
	puts(MARK "CLOSE PASS");
	clean_own_fds();
	if (exec_pattern() != 0)
		return 1;
	puts(MARK "CLOEXEC PASS");
	if (test_sharing(1) != 0 || test_sharing(2) != 0 ||
	    test_sharing(3) != 0 || test_sharing(4) != 0 || test_sharing(5) != 0)
		return 1;
	puts(MARK "UNSHARE AND COMBINED PASS");
	if (test_word_reuse() != 0)
		return 1;
	puts(MARK "WORD REUSE PASS");
	puts(MARK "GREEN PASS");
	return 0;
}

int main(int argc, char **argv)
{
	int n, c, fd;
	pid_t child;
	if (argc > 1 && strcmp(argv[1], "exec-child") == 0) {
		char marker;
		if (!fd_is_closed(30) || !fd_is_closed(63) || !fd_is_closed(96) ||
		    fcntl(65, F_GETFD) != 0 || read(65, &marker, 1) != 1 || marker != 'T')
			return fail("exec retained exactly the intended owned fd");
		return 0;
	}
	if (getpid() == 1 && fcntl(STDOUT_FILENO, F_GETFD) < 0) {
		fd = open("/dev/kmsg", O_WRONLY);
		if (fd >= 0) {
			dup2(fd, STDOUT_FILENO);
			dup2(fd, STDERR_FILENO);
			if (fd > STDERR_FILENO)
				close(fd);
		}
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	if (getpid() != 1)
		return run();
	if (setgid(65534) != 0 || setuid(65534) != 0) {
		fail("drop generic guest privileges");
		goto park;
	}
	n = run();
	if (n == 1)
		goto park;
	child = fork();
	if (child < 0) {
		fail("start compat binary");
		goto park;
	}
	if (!child) {
		execl("/arm-client", "arm-client", (char *)NULL);
		_exit(fail("exec compat binary"));
	}
	c = wait_result(child);
	if (n == c && c == 2)
		puts("CLOSERANGE ABI PAIR RED");
	else if (n == c && c == 0)
		puts(access("/expect-off", F_OK) == 0 ? "CLOSERANGE ABI PAIR STOCK OFF PASS" :
		     "CLOSERANGE ABI PAIR GREEN PASS");
	else
		fail("ABI pair mismatch");
park:
	for (;;)
		pause();
}
