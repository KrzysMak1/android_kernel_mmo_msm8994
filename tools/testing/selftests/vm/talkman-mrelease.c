/* SPDX-License-Identifier: GPL-2.0 */
/* process_mrelease() only accepts dying processes and frees their memory. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define NR_PIDFD_OPEN 434
#define NR_MRELEASE 448
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)

int main(void)
{
	int i, st, released = 0;

	CHECK(syscall(NR_MRELEASE, -1, 0) == -1 && errno == EBADF);
	for (i = 0; i < 40; i++) {
		size_t len = 32 << 20;
		int p[2], fd, ret;
		pid_t child;
		char c;

		CHECK(pipe(p) == 0);
		child = fork();
		CHECK(child >= 0);
		if (!child) {
			char *m = mmap(NULL, len, PROT_READ | PROT_WRITE,
				       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

			memset(m, 1, len);
			(void)!write(p[1], "r", 1);
			for (;;)
				pause();
		}
		CHECK(read(p[0], &c, 1) == 1);
		fd = syscall(NR_PIDFD_OPEN, child, 0);
		CHECK(fd >= 0);
		CHECK(syscall(NR_MRELEASE, fd, 1) == -1 && errno == EINVAL);
		CHECK(syscall(NR_MRELEASE, fd, 0) == -1 && errno == EINVAL);
		CHECK(kill(child, SIGKILL) == 0);
		ret = syscall(NR_MRELEASE, fd, 0);
		CHECK(ret == 0 || errno == ESRCH || errno == EAGAIN);
		released += ret == 0;
		CHECK(waitpid(child, &st, 0) == child);
		CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
		CHECK(syscall(NR_MRELEASE, fd, 0) == -1 && errno == ESRCH);
		close(fd);
		close(p[0]);
		close(p[1]);
	}
	printf("PASS: process_mrelease (%d of %d released early)\n", released, i);
	return 0;
}
