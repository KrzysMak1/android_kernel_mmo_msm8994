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

static pid_t owned_child = -1;

static void use_early_console(void)
{
	int fd;

	if (fcntl(STDOUT_FILENO, F_GETFD) != -1)
		return;
	fd = open("/dev/kmsg", O_WRONLY);
	if (fd < 0)
		return;
	dup2(fd, STDOUT_FILENO);
	dup2(fd, STDERR_FILENO);
	if (fd > STDERR_FILENO)
		close(fd);
}

static void stop(void)
{
	while (1)
		pause();
}

static void fail(const char *msg)
{
	int saved = errno;
	if (owned_child > 0) {
		kill(owned_child, SIGTERM);
		waitpid(owned_child, NULL, 0);
	}
	printf("VMCPUSET RESULT FAIL %s: %s (%d)\n", msg, strerror(saved), saved);
	fflush(stdout);
	stop();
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

static void write_check(const char *path, const char *in)
{
	if (file_write(path, in) < 0)
		fail(path);
}

static void await_file(const char *path, const char *expected)
{
	unsigned int i;
	char data[500] = {0};
	for (i = 0; i < 80; i++) {
		if (!file_read(path, data, sizeof(data)) && !strcmp(data, expected))
			return;
		usleep(20000);
	}
	fprintf(stderr, "%s expected [%s] got [%s]\n", path, expected, data);
	errno = EPROTO;
	fail(path);
}

static void group_pid(pid_t pid, const char *path)
{
	char data[32];
	snprintf(data, sizeof(data), "%d\n", pid);
	write_check(path, data);
}

static void make_child(void)
{
	owned_child = fork();
	if (owned_child < 0)
		fail("fork");
	if (owned_child == 0)
		stop();
}

static void reap_child(void)
{
	int status;
	pid_t child = owned_child;
	if (kill(child, SIGTERM) || waitpid(child, &status, 0) != child ||
	    !WIFSIGNALED(status) || WTERMSIG(status) != SIGTERM)
		fail("own child reap");
	owned_child = -1;
}

static void await_cpu(unsigned int number)
{
	unsigned int i;
	for (i = 0; i < 80; i++) {
		cpu_set_t mask;
		CPU_ZERO(&mask);
		if (!sched_getaffinity(owned_child, sizeof(mask), &mask) &&
		    CPU_COUNT(&mask) == 1 && CPU_ISSET(number, &mask))
			return;
		usleep(20000);
	}
	errno = EPROTO;
	fail("affinity neither desired CPU nor exclusive");
}

static void await_membership(const char *path)
{
	unsigned int i;
	char filename[55], want[55], all[760];
	snprintf(filename, sizeof(filename), "/proc/%d/cgroup", owned_child);
	snprintf(want, sizeof(want), ":cpuset:%s\n", path);
	for (i = 0; i < 80; i++) {
		if (!file_read(filename, all, sizeof(all)) && strstr(all, want))
			return;
		usleep(20000);
	}
	errno = EPROTO;
	fail("cgroup membership");
}

static void simulate_offline(void)
{
	write_check("/sys/devices/system/cpu/cpu1/online", "0\n");
	await_file("/sys/devices/system/cpu/cpu1/online", "0\n");
}

static void simulate_online(void)
{
	write_check("/sys/devices/system/cpu/cpu1/online", "1\n");
	await_file("/sys/devices/system/cpu/cpu1/online", "1\n");
}

static void make_tree(void)
{
	if (mkdir("/cpuset/parent", 0755) || mkdir("/cpuset/parent/leaf", 0755))
		fail("cpuset mkdir");
	write_check("/cpuset/parent/cpus", "0-1\n");
	write_check("/cpuset/parent/mems", "0\n");
	write_check("/cpuset/parent/leaf/cpus", "1\n");
	write_check("/cpuset/parent/leaf/mems", "0\n");
}

static void privilege_test(void)
{
	int status;
	pid_t pid = fork();
	if (pid < 0)
		fail("fork permission");
	if (!pid) {
		if (setgid(65534) || setuid(65534))
			_exit(2);
		errno = 0;
		if (file_write("/cpuset/parent/leaf/cpus", "0\n") == 0 ||
		    (errno != EACCES && errno != EPERM))
			_exit(3);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status))
		fail("cpuset write denied to ordinary uid");
	await_file("/cpuset/parent/leaf/cpus", "1\n");
}

static void legacy(void)
{
	if (mount("none", "/cpuset", "cgroup", MS_NODEV | MS_NOEXEC | MS_NOSUID,
		  "cpuset,noprefix"))
		fail("legacy cpuset mount");
	make_tree();
	errno = 0;
	if (!access("/cpuset/parent/leaf/effective_cpus", F_OK) || errno != ENOENT)
		fail("legacy effective_cpus must be absent");
	make_child();
	group_pid(owned_child, "/cpuset/parent/leaf/cgroup.procs");
	await_cpu(1);
	await_membership("/parent/leaf");
	simulate_offline();
	await_cpu(0);
	await_membership("/parent");
	simulate_online();
	await_membership("/parent");
	reap_child();
	if (rmdir("/cpuset/parent/leaf") || rmdir("/cpuset/parent") || umount("/cpuset"))
		fail("legacy cleanup");
	puts("VMCPUSET legacy CPU1 offline transferred child to parent, online did not restore membership");
}

static void opted_in(void)
{
	cpu_set_t mask;
	int fd;

	if (mount("none", "/cpuset", "cgroup", MS_NODEV | MS_NOEXEC | MS_NOSUID,
		  "cpuset,noprefix,cpuset_v2_mode"))
		fail("mount cpuset,noprefix,cpuset_v2_mode");
	errno = 0;
	if (!mount("none", "/cpuset-other", "cgroup", MS_NODEV | MS_NOEXEC | MS_NOSUID,
		   "cpuset,noprefix") || errno != EINVAL)
		fail("reject inconsistent mount of an existing cpuset hierarchy");
	make_tree();
	await_file("/cpuset/parent/leaf/cpus", "1\n");
	await_file("/cpuset/parent/leaf/effective_cpus", "1\n");
	await_file("/cpuset/parent/leaf/mems", "0\n");
	await_file("/cpuset/parent/leaf/effective_mems", "0\n");
	fd = open("/cpuset/parent/leaf/effective_cpus", O_WRONLY);
	if (fd >= 0) {
		if (write(fd, "0\n", 2) >= 0)
			fail("effective mask must not be writable");
		close(fd);
	}
	errno = 0;
	if (!file_write("/cpuset/parent/leaf/cpus", "99999\n") || (errno != EINVAL && errno != ERANGE))
		fail("invalid CPU rejected");
	privilege_test();
	make_child();
	group_pid(owned_child, "/cpuset/parent/leaf/cgroup.procs");
	await_cpu(1);
	CPU_ZERO(&mask);
	CPU_SET(0, &mask);
	if (!sched_setaffinity(owned_child, sizeof(mask), &mask) || (errno != EINVAL && errno != ERANGE))
		fail("sched affinity outside cpuset");
	await_membership("/parent/leaf");
	simulate_offline();
	await_file("/cpuset/parent/leaf/cpus", "1\n");
	await_file("/cpuset/parent/leaf/effective_cpus", "0\n");
	await_membership("/parent/leaf");
	await_cpu(0);
	simulate_online();
	await_file("/cpuset/parent/leaf/effective_cpus", "1\n");
	await_membership("/parent/leaf");
	await_cpu(1);
	puts("VMCPUSET requested list unchanged, actual affinity 1->0->1, same leaf membership");
	errno = 0;
	if (!file_write("/cpuset/parent/cpus", "0\n") || errno != EBUSY)
		fail("parent must not invalidate an existing child request");
	errno = 0;
	if (!file_write("/cpuset/parent/leaf/cpus", "\n") || errno != ENOSPC)
		fail("do not clear populated nonempty requested CPU mask");
	reap_child();

	write_check("/cpuset/parent/leaf/cpus", "\n");
	write_check("/cpuset/parent/leaf/mems", "\n");
	await_file("/cpuset/parent/leaf/cpus", "\n");
	await_file("/cpuset/parent/leaf/mems", "\n");
	await_file("/cpuset/parent/leaf/effective_cpus", "0-1\n");
	await_file("/cpuset/parent/leaf/effective_mems", "0\n");
	make_child();
	group_pid(owned_child, "/cpuset/parent/leaf/cgroup.procs");
	await_membership("/parent/leaf");
	write_check("/cpuset/parent/cpus", "0\n");
	write_check("/cpuset/parent/leaf/cpus", "1\n");
	await_file("/cpuset/parent/leaf/effective_cpus", "0\n");
	await_file("/cpuset/parent/leaf/cpus", "1\n");
	await_cpu(0);
	write_check("/cpuset/parent/cpus", "0-1\n");
	await_file("/cpuset/parent/leaf/effective_cpus", "1\n");
	await_cpu(1);
	puts("VMCPUSET parent clamp, empty-request inheritance and DAC/affinity denial");
	reap_child();
	if (rmdir("/cpuset/parent/leaf") || rmdir("/cpuset/parent") || umount("/cpuset"))
		fail("opt-in cleanup");
}

int main(void)
{
	char s[12];
	use_early_console();
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (mount("none", "/proc", "proc", MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL) ||
	    mount("none", "/sys", "sysfs", MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL))
		fail("proc/sys mounts");
	if (!mount("none", "/selinux", "selinuxfs", MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL) &&
	    !file_read("/selinux/enforce", s, sizeof(s)))
		printf("VMCPUSET SELinux enforcing=%d (without Android sepolicy)\n", atoi(s));
	await_file("/sys/devices/system/cpu/cpu1/online", "1\n");
	if (getenv("CPUTEST_LEGACY"))
		legacy();
	else
		opted_in();
	puts("VMCPUSET RESULT PASS");
	stop();
	return 0;
}
