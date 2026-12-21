/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define ATTACH "/test-kernfs"
#define TYPE "talkman-kernfs-test"

static pid_t owned_child = -1;

static void stop(void)
{
	while (1)
		pause();
}

static void check(int ok, const char *label)
{
	int saved;

	if (ok)
		return;
	saved = errno;
	if (owned_child > 0) {
		kill(owned_child, SIGTERM);
		waitpid(owned_child, NULL, 0);
	}
	printf("VMKERNFS RESULT FAIL %s errno=%d\n", label, saved);
	stop();
}

static ssize_t text_at(const char *path, char *out, size_t cap)
{
	ssize_t ret;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return -1;
	ret = read(fd, out, cap - 1);
	close(fd);
	if (ret >= 0)
		out[ret] = '\0';
	return ret;
}

static void assert_value(const char *path, const char *expected)
{
	char text[48];

	check(text_at(path, text, sizeof(text)) >= 0 && !strcmp(text, expected),
	      path);
}

static int seen_entry(const char *path, const char *name)
{
	DIR *dir = opendir(path);
	struct dirent *entry;
	int seen = 0;

	check(dir != NULL, path);
	while ((entry = readdir(dir)))
		seen |= !strcmp(entry->d_name, name);
	check(closedir(dir) == 0, path);
	return seen;
}

static void put(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);

	check(fd >= 0, path);
	check(write(fd, text, strlen(text)) == (ssize_t)strlen(text), path);
	check(close(fd) == 0, path);
}

static void await_active(void)
{
	unsigned int i;
	char text[8];

	for (i = 0; i < 80; i++) {
		if (text_at(ATTACH "/active", text, sizeof(text)) >= 0 &&
		    !strcmp(text, "1\n"))
			return;
		usleep(5000);
	}
	errno = EPROTO;
	check(0, "observed actual in-progress reader");
}

static void user_denied(void)
{
	int status;
	pid_t child = fork();

	check(child >= 0, "fork DAC test");
	if (!child) {
		int fd;

		if (setgid(65534) || setuid(65534))
			_exit(2);
		fd = open(ATTACH "/moved/value", O_WRONLY | O_CLOEXEC);
		if (fd >= 0 || (errno != EACCES && errno != EPERM))
			_exit(3);
		if (!mkdir(ATTACH "/denied", 0755) ||
		    (errno != EACCES && errno != EPERM))
			_exit(4);
		if (!mount("none", "/second-kernfs", TYPE,
			   MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL) ||
		    (errno != EACCES && errno != EPERM))
			_exit(5);
		_exit(0);
	}
	check(waitpid(child, &status, 0) == child, "reap DAC test");
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "DAC and mount denial");
}

static void tests(void)
{
	char out[32];
	int fd, slow, status;
	struct stat st;
	struct pollfd poller;
	ssize_t nr;

	check(seen_entry(ATTACH "/reserved", ".") &&
	      !seen_entry(ATTACH "/reserved", "group"), "permanently empty directory");
	check(mkdir(ATTACH "/reserved/group", 0755) == -1, "reserved child rejected");
	check(chmod(ATTACH "/reserved", 0777) == -1 && errno == EPERM,
	      "reserved inode cannot be made mutable");
	check(mkdir(ATTACH "/group", 0750) == 0, "directory create");
	check(stat(ATTACH "/group", &st) == 0 && (st.st_mode & 0777) == 0750,
	      "requested live directory mode");
	assert_value(ATTACH "/group/value", "0\n");
	check(seen_entry(ATTACH "/group", "value-link"), "directory iterate sees link");
	assert_value(ATTACH "/group/value-link", "0\n");
	nr = readlink(ATTACH "/group/value-link", out, sizeof(out));
	check(nr >= 5 && !memcmp(out + nr - 5, "value", 5), "relative symlink target");
	fd = open(ATTACH "/group/value", O_RDONLY | O_CLOEXEC);
	check(fd >= 0, "hold value inode open");
	poller.fd = fd;
	poller.events = POLLPRI;
	poller.revents = 0;
	check(pread(fd, out, sizeof(out), 0) == 2, "baseline event read");
	check(poll(&poller, 1, 0) == 0, "poll quiet before write");
	put(ATTACH "/group/value", "1\n");
	check(poll(&poller, 1, 1000) == 1 && (poller.revents & POLLPRI),
	      "kernfs poll notification after write");
	check(pread(fd, out, sizeof(out), 0) == 2 && !memcmp(out, "1\n", 2),
	      "notified value through existing descriptor");
	check(poll(&poller, 1, 0) == 0, "read consumes poll generation");
	check(rename(ATTACH "/group", ATTACH "/moved") == 0, "directory rename");
	check(access(ATTACH "/group/value", F_OK) == -1 && errno == ENOENT,
	      "old directory lookup removed");
	assert_value(ATTACH "/moved/value", "1\n");
	check(pread(fd, out, sizeof(out), 0) == 2 && !memcmp(out, "1\n", 2),
	      "existing fd remains live after rename");
	check(chmod(ATTACH "/moved/value", 0600) == 0, "file chmod");
	check(stat(ATTACH "/moved/value", &st) == 0 && (st.st_mode & 0777) == 0600,
	      "read back inode mode");
	check(chown(ATTACH "/moved/value", 0, 1000) == 0, "file chown");
	check(stat(ATTACH "/moved/value", &st) == 0 && st.st_uid == 0 &&
	      st.st_gid == 1000, "read back inode ownership");
	check(chmod(ATTACH "/moved", 0755) == 0, "permit directory traversal for DAC test");
	user_denied();
	puts("VMKERNFS directory create/rename/iterate, file/symlink, notify, chmod/chown and DAC/mount denial");

	slow = open(ATTACH "/moved/slow", O_RDONLY | O_CLOEXEC);
	check(slow >= 0, "open bounded active reader");
	owned_child = fork();
	check(owned_child >= 0, "fork active reader");
	if (!owned_child) {
		nr = pread(slow, out, sizeof(out), 0);
		_exit(nr == 2 && !memcmp(out, "1\n", 2) ? 0 : 6);
	}
	await_active();
	check(rmdir(ATTACH "/moved") == 0, "remove while callback active");
	assert_value(ATTACH "/active", "0\n");
	check(waitpid(owned_child, &status, 0) == owned_child, "reap delayed reader");
	owned_child = -1;
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "in-flight read completed");
	check(access(ATTACH "/moved/value", F_OK) == -1 && errno == ENOENT,
	      "removed directory lookup fails");
	check(pread(fd, out, sizeof(out), 0) == -1 && errno == ENODEV,
	      "old descriptor no longer calls removed value callback");
	check(pread(slow, out, sizeof(out), 0) == -1 && errno == ENODEV,
	      "old active descriptor now deactivated");
	check(close(slow) == 0 && close(fd) == 0, "close retained descriptors");
	check(mkdir(ATTACH "/moved", 0750) == 0, "recreate removed name");
	assert_value(ATTACH "/moved/value", "0\n");
	check(rmdir(ATTACH "/moved") == 0, "remove recreated state");
	check(umount(ATTACH) == 0, "normal unmount");
	puts("VMKERNFS removal drained callback; deactivated old fds, closed, recreated and unmounted");
}

static void check_unrelated_filesystems(void)
{
	char text[1600];

	check(mount("none", "/proc", "proc", MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL) == 0,
	      "normal proc mount");
	check(mount("none", "/sys", "sysfs", MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL) == 0,
	      "unchanged legacy sysfs mount");
	check(text_at("/sys/devices/system/cpu/online", text, sizeof(text)) > 0,
	      "unchanged legacy sysfs CPU file");
	check(text_at("/proc/filesystems", text, sizeof(text)) > 0 &&
	      strstr(text, "\tcgroup\n") && !strstr(text, "\tcgroup2\n"),
	      "existing cgroup v1 and no registered cgroup2");
	puts("VMKERNFS legacy sysfs and cgroup v1 present; no cgroup2 registered");
}

int main(void)
{
	int console;
	char line[16];

	if (fcntl(STDOUT_FILENO, F_GETFD) < 0) {
		console = open("/dev/kmsg", O_WRONLY);
		if (console >= 0) {
			dup2(console, STDOUT_FILENO);
			dup2(console, STDERR_FILENO);
			if (console > STDERR_FILENO)
				close(console);
		}
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (!mount("none", "/selinux", "selinuxfs", MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL) &&
	    text_at("/selinux/enforce", line, sizeof(line)) >= 0)
		printf("VMKERNFS SELinux enforcing=%d (without Android sepolicy)\n", atoi(line));
	check_unrelated_filesystems();
	check(mount("none", ATTACH, TYPE, MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL) == 0,
	      "diagnostic mount");
	tests();
	puts("VMKERNFS RESULT PASS");
	stop();
	return 0;
}
