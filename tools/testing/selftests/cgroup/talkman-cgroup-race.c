/* SPDX-License-Identifier: GPL-2.0 */
/* Writes to cgroup files racing with rmdir must not hang, and PSI triggers
 * must survive polling while their cgroup goes away. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ROOT "/tmp/cgrace"
#define SECONDS 6
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s (%s)\n", \
	__LINE__, #x, strerror(errno)); exit(1); } } while (0)

static void hung(int sig)
{
	static const char msg[] = "FAIL: hung\n";

	(void)sig;
	(void)!write(1, msg, sizeof(msg) - 1);
	_exit(1);
}

/* Keep writing to a file of a cgroup that keeps vanishing. */
static void writer(const char *file, const char *text, time_t end)
{
	char path[96];
	long done = 0;
	int fd, root = open(ROOT "/cgroup.procs", O_WRONLY);

	CHECK(root >= 0);
	snprintf(path, sizeof(path), ROOT "/a/%s", file);
	while (time(NULL) < end) {
		fd = open(path, O_RDWR | O_NONBLOCK);
		if (fd < 0)
			continue;
		if (write(fd, text, strlen(text) + 1) > 0)
			done++;
		if (strstr(file, "pressure")) {
			struct epoll_event ev = { .events = EPOLLPRI };
			int ep = epoll_create1(0);

			epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
			epoll_wait(ep, &ev, 1, 1);
			if (done & 1) {
				close(fd);
				close(ep);
			} else {
				close(ep);
				close(fd);
			}
			continue;
		}
		close(fd);
		if (strstr(file, "procs"))	/* leave again */
			CHECK(write(root, "0", 1) == 1);
	}
	printf("INFO: %s: %ld writes\n", file, done);
	/* Without CONFIG_PSI there is no pressure file. */
	if (strstr(file, "pressure") && access("/proc/pressure/memory", F_OK))
		exit(0);
	CHECK(done > 10);
	exit(0);
}

int main(void)
{
	time_t end = time(NULL) + SECONDS;
	long removed = 0;
	pid_t kid[4];
	int i, st;

	setvbuf(stdout, NULL, _IOLBF, 0);
	mkdir(ROOT, 0755);
	CHECK(mount("none", ROOT, "cgroup2", 0, NULL) == 0);
	for (i = 0; i < 4; i++) {
		kid[i] = fork();
		CHECK(kid[i] >= 0);
		if (kid[i])
			continue;
		if (i == 0)
			writer("cgroup.procs", "0", end);
		if (i == 1)
			writer("cgroup.subtree_control", "", end);
		if (i == 2)
			writer("memory.pressure", "some 100000 1000000", end);
		writer("cpu.pressure", "some 100000 1000000", end);
	}
	signal(SIGALRM, hung);
	alarm(SECONDS + 15);
	while (time(NULL) < end) {
		if (mkdir(ROOT "/a", 0755) && errno != EEXIST)
			CHECK(!"mkdir");
		usleep(removed % 7 * 100);
		if (!rmdir(ROOT "/a"))
			removed++;
	}
	for (i = 0; i < 4; i++)
		CHECK(waitpid(kid[i], &st, 0) == kid[i] && st == 0);
	alarm(0);
	rmdir(ROOT "/a");
	printf("INFO: %ld cgroups removed\n", removed);
	CHECK(removed > 100);
	CHECK(umount(ROOT) == 0);
	puts("PASS: cgroup races");
	return 0;
}
