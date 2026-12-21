/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROOT "/v1"
#define PARENT ROOT "/parent"
#define LEAF PARENT "/leaf"
#define ROUNDS 12

static pid_t owned_child = -1;

static void stop(void)
{
	while (1)
		pause();
}

static int file_read(const char *path, char *out, size_t cap)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t ret;

	if (fd < 0)
		return -1;
	ret = read(fd, out, cap - 1);
	close(fd);
	if (ret < 0)
		return -1;
	out[ret] = '\0';
	return 0;
}

static int file_write(const char *path, const char *in)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t ret;
	int saved;

	if (fd < 0)
		return -1;
	ret = write(fd, in, strlen(in));
	saved = errno;
	close(fd);
	errno = saved;
	return ret == (ssize_t)strlen(in) ? 0 : -1;
}

static void check(int ok, const char *msg)
{
	int saved;

	if (ok)
		return;
	saved = errno;
	if (owned_child > 0) {
		(void)file_write(LEAF "/freezer.state", "THAWED\n");
		kill(owned_child, SIGTERM);
		(void)waitpid(owned_child, NULL, WNOHANG);
	}
	printf("VMCSS RESULT FAIL %s errno=%d\n", msg, saved);
	stop();
}

static void put(const char *path, const char *text)
{
	check(file_write(path, text) == 0, path);
}

static void await_value(const char *path, const char *expected)
{
	unsigned int i;
	char text[80];

	for (i = 0; i < 80; i++) {
		if (!file_read(path, text, sizeof(text)) && !strcmp(text, expected))
			return;
		usleep(15000);
	}
	errno = EPROTO;
	check(0, path);
}

static void membership(const char *path)
{
	unsigned int i;
	char proc[64], text[350], want[80], alternate[80];

	snprintf(proc, sizeof(proc), "/proc/%d/cgroup", owned_child);
	snprintf(want, sizeof(want), ":cpuset,freezer:%s\n", path);
	snprintf(alternate, sizeof(alternate), ":freezer,cpuset:%s\n", path);
	for (i = 0; i < 80; i++) {
		if (!file_read(proc, text, sizeof(text)) &&
		    (strstr(text, want) || strstr(text, alternate)))
			return;
		usleep(15000);
	}
	errno = EPROTO;
	check(0, want);
}

static void move(const char *path)
{
	char text[32];

	snprintf(text, sizeof(text), "%d\n", owned_child);
	put(path, text);
}

static void child_permissions(void)
{
	pid_t child = fork();
	int status;

	check(child >= 0, "fork privilege test");
	if (!child) {
		if (setgid(65534) || setuid(65534))
			_exit(2);
		if (!mkdir(ROOT "/denied", 0755) ||
		    (errno != EACCES && errno != EPERM))
			_exit(3);
		if (!file_write(LEAF "/cpuset.cpus", "0\n") ||
		    (errno != EACCES && errno != EPERM))
			_exit(4);
		if (!rmdir(LEAF) || (errno != EACCES && errno != EPERM))
			_exit(5);
		_exit(0);
	}

	check(waitpid(child, &status, 0) == child, "reap privilege test");
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "ordinary UID denied");
}

static void new_groups(const char *cpu)
{
	check(mkdir(PARENT, 0755) == 0, "mkdir parent");
	check(mkdir(LEAF, 0755) == 0, "mkdir leaf");
	put(PARENT "/cpuset.cpus", "0-1\n");
	put(PARENT "/cpuset.mems", "0\n");
	put(LEAF "/cpuset.cpus", cpu);
	put(LEAF "/cpuset.mems", "0\n");
	await_value(LEAF "/freezer.state", "THAWED\n");
}

static void round_test(unsigned int n)
{
	char data[32];
	int fd, status;
	struct stat old_dir, new_dir;

	new_groups("1\n");
	check(!stat(LEAF, &old_dir), "stat old leaf");
	fd = open(LEAF "/cpuset.cpus", O_RDWR | O_CLOEXEC);
	check(fd >= 0, "hold old cpuset control fd");
	check(pread(fd, data, sizeof(data), 0) == 2 && !memcmp(data, "1\n", 2),
	      "old control CPU request");
	check(rmdir(PARENT) == -1 && errno == EBUSY, "parent nonempty");

	if (!n)
		child_permissions();

	owned_child = fork();
	check(owned_child >= 0, "create private child");
	if (!owned_child)
		stop();
	move(LEAF "/cgroup.procs");
	membership("/parent/leaf");
	check(rmdir(LEAF) == -1 && errno == EBUSY, "leaf still populated");

	put(LEAF "/freezer.state", "FROZEN\n");
	await_value(LEAF "/freezer.state", "FROZEN\n");
	put(LEAF "/freezer.state", "THAWED\n");
	await_value(LEAF "/freezer.state", "THAWED\n");
	move(ROOT "/cgroup.procs");
	membership("/");
	check(kill(owned_child, SIGTERM) == 0 &&
	      waitpid(owned_child, &status, 0) == owned_child &&
	      WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM, "reap own child");
	owned_child = -1;

	/* Exercise freezer offline on an empty but explicitly frozen leaf. */
	put(LEAF "/freezer.state", "FROZEN\n");
	await_value(LEAF "/freezer.state", "FROZEN\n");
	check(!rmdir(LEAF), "remove empty leaf");
	check(access(LEAF, F_OK) == -1 && errno == ENOENT, "removed path gone");
	check(!rmdir(PARENT), "parent removable immediately");
	check(pread(fd, data, sizeof(data), 0) == -1 && errno == ENODEV,
	      "old descriptor no longer readable");
	check(pwrite(fd, "0\n", 2, 0) == -1 && errno == ENODEV,
	      "old descriptor no longer writable");

	new_groups("0\n");
	await_value(LEAF "/cpuset.cpus", "0\n");
	check(!stat(LEAF, &new_dir) && old_dir.st_ino != new_dir.st_ino,
	      "recreated leaf distinct inode");
	check(pread(fd, data, sizeof(data), 0) == -1 && errno == ENODEV,
	      "old descriptor cannot reach recreated name");
	check(!close(fd), "close old control fd");
	check(!rmdir(LEAF) && !rmdir(PARENT), "remove recreated hierarchy");
}

int main(void)
{
	int fd;
	unsigned int i;
	char reports[700];
	cpu_set_t cpus;

	if (fcntl(STDOUT_FILENO, F_GETFD) < 0) {
		fd = open("/dev/kmsg", O_WRONLY);
		if (fd >= 0) {
			dup2(fd, STDOUT_FILENO);
			if (fd > STDERR_FILENO)
				close(fd);
		}
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	check(mount("none", "/proc", "proc", MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL) == 0,
	      "proc mount");
	check(mount("none", ROOT, "cgroup", MS_NODEV | MS_NOEXEC | MS_NOSUID,
		    "cpuset,freezer") == 0, "actual cgroup v1 mount");
	check(file_read("/proc/filesystems", reports, sizeof(reports)) == 0 &&
	      strstr(reports, "\tcgroup\n") && !strstr(reports, "\tcgroup2\n"),
	      "no cgroup2 registered");
	CPU_ZERO(&cpus);
	check(sched_getaffinity(0, sizeof(cpus), &cpus) == 0 &&
	      CPU_ISSET(0, &cpus) && CPU_ISSET(1, &cpus), "two online CPUs");

	for (i = 0; i < ROUNDS; i++)
		round_test(i);

	check(!umount(ROOT), "normal cgroup v1 umount");
	printf("VMCSS %u rounds: cpuset+freezer, private migration, populated/parent EBUSY, immediate parent rmdir, stale fd ENODEV, distinct recreation, DAC denial and normal unmount\n",
	       ROUNDS);
	puts("VMCSS RESULT PASS");
	stop();
	return 0;
}
