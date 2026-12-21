/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_renameat2
#if defined(__aarch64__)
#define __NR_renameat2 276
#elif defined(__arm__)
#define __NR_renameat2 382
#else
#error "need __NR_renameat2 for testing"
#endif
#endif

#ifndef __NR_bpf
#if defined(__aarch64__)
#define __NR_bpf 280
#elif defined(__arm__)
#define __NR_bpf 386
#else
#error "need __NR_bpf for testing"
#endif
#endif

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define EXPECT_ERR(x, e) CHECK((x) == -1 && errno == (e))
#define PTR(p) ((uint64_t)(uintptr_t)(p))

static char tmp[] = "/tmp/talkman-rename-XXXXXX";
static char first[128], second[128], from[160], to[160], moved[160];
static int clean_tmp, clean_first, clean_second, mount_first, mount_second;

static void cleanup(void)
{
	if (mount_second)
		umount(second);
	if (mount_first)
		umount(first);
	if (clean_second)
		rmdir(second);
	if (clean_first)
		rmdir(first);
	if (clean_tmp) {
		char file[160];

		snprintf(file, sizeof(file), "%s/old", tmp);
		unlink(file);
		snprintf(file, sizeof(file), "%s/new", tmp);
		unlink(file);
		rmdir(tmp);
	}
}

static int xrenameat2(int olddir, const char *old, int newdir, const char *new,
		      unsigned int flags)
{
	return syscall(__NR_renameat2, olddir, old, newdir, new, flags);
}

static int bpf_cmd(enum bpf_cmd cmd, union bpf_attr *a)
{
	return syscall(__NR_bpf, cmd, a, sizeof(*a));
}

static int bpffs_obj(enum bpf_cmd cmd, const char *name, int fd)
{
	union bpf_attr a = {};

	a.pathname = PTR(name);
	a.bpf_fd = fd;
	return bpf_cmd(cmd, &a);
}

static int pin_map(const char *name, uint32_t value)
{
	union bpf_attr a = {};
	uint32_t zero = 0;
	int fd;

	a.map_type = BPF_MAP_TYPE_ARRAY;
	a.key_size = sizeof(zero);
	a.value_size = sizeof(value);
	a.max_entries = 1;
	fd = bpf_cmd(BPF_MAP_CREATE, &a);
	CHECK(fd >= 0);
	memset(&a, 0, sizeof(a));
	a.map_fd = fd;
	a.key = PTR(&zero);
	a.value = PTR(&value);
	CHECK(bpf_cmd(BPF_MAP_UPDATE_ELEM, &a) == 0);
	CHECK(bpffs_obj(BPF_OBJ_PIN, name, fd) == 0);
	CHECK(close(fd) == 0);
	return bpffs_obj(BPF_OBJ_GET, name, 0);
}

static int value_is(int fd, uint32_t expected)
{
	union bpf_attr a = {};
	uint32_t zero = 0, value = 0;

	CHECK(fd >= 0);
	a.map_fd = fd;
	a.key = PTR(&zero);
	a.value = PTR(&value);
	CHECK(bpf_cmd(BPF_MAP_LOOKUP_ELEM, &a) == 0);
	CHECK(value == expected);
	return fd;
}

static void ordinary_fs(void)
{
	int dir, fd;
	struct stat source, target;

	dir = open(tmp, O_RDONLY | O_DIRECTORY);
	CHECK(dir >= 0);
	fd = openat(dir, "old", O_CREAT | O_WRONLY | O_EXCL, 0600);
	CHECK(fd >= 0 && close(fd) == 0);
	EXPECT_ERR(xrenameat2(dir, "old", dir, "new", RENAME_NOREPLACE), EINVAL);
	EXPECT_ERR(xrenameat2(dir, "old", dir, "new", 1U << 31), EINVAL);
	CHECK(fstatat(dir, "old", &source, 0) == 0);
	fd = openat(dir, "new", O_CREAT | O_WRONLY | O_EXCL, 0600);
	CHECK(fd >= 0 && close(fd) == 0);
	EXPECT_ERR(xrenameat2(dir, "old", dir, "new", RENAME_NOREPLACE), EEXIST);
	CHECK(fstatat(dir, "new", &target, 0) == 0 && target.st_ino != source.st_ino);
	CHECK(xrenameat2(dir, "old", dir, "new", 0) == 0);
	CHECK(fstatat(dir, "new", &target, 0) == 0 && target.st_ino == source.st_ino);
	CHECK(renameat(dir, "new", dir, "old") == 0);
	CHECK(unlinkat(dir, "old", 0) == 0);
	CHECK(close(dir) == 0);
}

static void move_program(int dir)
{
	const struct bpf_insn insns[] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .imm = 1 },
		{ .code = BPF_JMP | BPF_EXIT }
	};
	union bpf_attr a = {};
	char old[160], new[160];
	int fd;

	CHECK(snprintf(old, sizeof(old), "%s/tmp_prog", first) < (int)sizeof(old));
	CHECK(snprintf(new, sizeof(new), "%s/prog", first) < (int)sizeof(new));
	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = sizeof(insns) / sizeof(insns[0]);
	a.insns = PTR(insns);
	a.license = PTR("GPL");
	fd = bpf_cmd(BPF_PROG_LOAD, &a);
	CHECK(fd >= 0);
	CHECK(bpffs_obj(BPF_OBJ_PIN, old, fd) == 0);
	CHECK(close(fd) == 0);
	CHECK(xrenameat2(dir, "tmp_prog", dir, "prog", RENAME_NOREPLACE) == 0);
	EXPECT_ERR(bpffs_obj(BPF_OBJ_GET, old, 0), ENOENT);
	fd = bpffs_obj(BPF_OBJ_GET, new, 0);
	CHECK(fd >= 0 && close(fd) == 0);
	CHECK(unlinkat(dir, "prog", 0) == 0);
}

static void competing_renames(int dir)
{
	char path[160];
	const char *const names[] = { "racea", "raceb" };
	int start[2], status[2], i;
	pid_t pids[2];

	CHECK(pipe(start) == 0);
	for (i = 0; i < 2; i++) {
		CHECK(snprintf(path, sizeof(path), "%s/%s", first, names[i]) <
		      (int)sizeof(path));
		CHECK(close(value_is(pin_map(path, 40 + i), 40 + i)) == 0);
	}

	for (i = 0; i < 2; i++) {
		pids[i] = fork();
		CHECK(pids[i] >= 0);
		if (pids[i] == 0) {
			char go;

			close(start[1]);
			if (read(start[0], &go, 1) != 1)
				_exit(2);
			if (xrenameat2(dir, names[i], dir, "winner", RENAME_NOREPLACE) == 0)
				_exit(0);
			_exit(errno == EEXIST ? 1 : 2);
		}
	}
	CHECK(close(start[0]) == 0);
	CHECK(write(start[1], "go", 2) == 2 && close(start[1]) == 0);
	for (i = 0; i < 2; i++) {
		CHECK(waitpid(pids[i], &status[i], 0) == pids[i]);
		CHECK(WIFEXITED(status[i]) && WEXITSTATUS(status[i]) < 2);
	}
	CHECK(WEXITSTATUS(status[0]) + WEXITSTATUS(status[1]) == 1);

	CHECK(snprintf(path, sizeof(path), "%s/winner", first) < (int)sizeof(path));
	CHECK(close(value_is(bpffs_obj(BPF_OBJ_GET, path, 0), 40 + WEXITSTATUS(status[0]))) == 0);
	CHECK(unlinkat(dir, names[WEXITSTATUS(status[1])], 0) == 0);
	CHECK(unlinkat(dir, "winner", 0) == 0);
}

static void bpffs(void)
{
	int d1, d2, a, b, fd;
	struct stat before, after;

	CHECK(mkdir(first, 0700) == 0);
	clean_first = 1;
	CHECK(mkdir(second, 0700) == 0);
	clean_second = 1;
	CHECK(mount("bpf", first, "bpf", 0, NULL) == 0);
	mount_first = 1;
	CHECK(mount("bpf", second, "bpf", 0, NULL) == 0);
	mount_second = 1;
	CHECK(snprintf(from, sizeof(from), "%s/src", first) < (int)sizeof(from));
	CHECK(snprintf(to, sizeof(to), "%s/dst", first) < (int)sizeof(to));
	CHECK(snprintf(moved, sizeof(moved), "%s/sub/moved", first) <
	      (int)sizeof(moved));
	d1 = open(first, O_RDONLY | O_DIRECTORY);
	d2 = open(second, O_RDONLY | O_DIRECTORY);
	CHECK(d1 >= 0 && d2 >= 0);
	CHECK(mkdirat(d1, "sub", 0700) == 0);
	b = value_is(pin_map(to, 22), 22);
	a = value_is(pin_map(from, 11), 11);

	EXPECT_ERR(xrenameat2(d1, "src", d1, "dst", RENAME_NOREPLACE), EEXIST);
	EXPECT_ERR(xrenameat2(d1, "src", d1, "src", RENAME_NOREPLACE), EEXIST);
	EXPECT_ERR(xrenameat2(d1, "src", d2, "cross", RENAME_NOREPLACE), EXDEV);
	EXPECT_ERR(xrenameat2(d1, "src", d1, "reserved.name", RENAME_NOREPLACE), EPERM);
	EXPECT_ERR(xrenameat2(d1, "src", d1, "sub/moved", RENAME_NOREPLACE | 2U),
		   EINVAL);
	EXPECT_ERR(xrenameat2(d1, "missing", d1, "sub/moved", RENAME_NOREPLACE),
		   ENOENT);
	CHECK(close(value_is(bpffs_obj(BPF_OBJ_GET, from, 0), 11)) == 0);
	CHECK(close(value_is(bpffs_obj(BPF_OBJ_GET, to, 0), 22)) == 0);

	CHECK(stat(from, &before) == 0);
	CHECK(xrenameat2(d1, "src", d1, "sub/moved", RENAME_NOREPLACE) == 0);
	EXPECT_ERR(bpffs_obj(BPF_OBJ_GET, from, 0), ENOENT);
	CHECK(stat(moved, &after) == 0);
	CHECK(before.st_ino == after.st_ino && before.st_mode == after.st_mode);
	fd = value_is(bpffs_obj(BPF_OBJ_GET, moved, 0), 11);

	CHECK(rename(moved, from) == 0);
	CHECK(xrenameat2(d1, "src", d1, "dst", 0) == 0);
	EXPECT_ERR(bpffs_obj(BPF_OBJ_GET, from, 0), ENOENT);
	CHECK(close(value_is(bpffs_obj(BPF_OBJ_GET, to, 0), 11)) == 0);
	CHECK(close(value_is(a, 11)) == 0);
	CHECK(close(value_is(b, 22)) == 0); /* old destination fd survives */
	CHECK(close(value_is(fd, 11)) == 0);
	CHECK(unlinkat(d1, "dst", 0) == 0);
	CHECK(unlinkat(d1, "sub", AT_REMOVEDIR) == 0);
	move_program(d1);
	competing_renames(d1);
	CHECK(close(d1) == 0 && close(d2) == 0);
}

int main(int argc, char **argv)
{
	if (argc != 2 || (strcmp(argv[1], "on") && strcmp(argv[1], "ordinary"))) {
		fprintf(stderr, "usage: %s on|ordinary\n", argv[0]);
		return 2;
	}

	CHECK(atexit(cleanup) == 0);
	CHECK(mkdtemp(tmp) != NULL);
	clean_tmp = 1;
	CHECK(snprintf(first, sizeof(first), "%s/one", tmp) < (int)sizeof(first));
	CHECK(snprintf(second, sizeof(second), "%s/two", tmp) < (int)sizeof(second));
	ordinary_fs();
	if (strcmp(argv[1], "on") == 0)
		bpffs();
	printf("PASS: %s\n", argv[1]);
	return 0;
}
