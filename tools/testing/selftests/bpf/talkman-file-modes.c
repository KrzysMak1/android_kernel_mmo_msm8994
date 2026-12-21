/* SPDX-License-Identifier: GPL-2.0 */
/* Check bpffs reopen rights using a fresh mount and local objects only. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_bpf
#if defined(__aarch64__)
#define __NR_bpf 280
#elif defined(__arm__)
#define __NR_bpf 386
#else
#error "need __NR_bpf from the target architecture's installed headers"
#endif
#endif
#ifndef SO_ATTACH_BPF
#define SO_ATTACH_BPF 50
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define EXPECT_ERR(x, e) CHECK((x) == -1 && errno == (e))
#define PTR(p) ((uint64_t)(uintptr_t)(p))

static char tmp[] = "/tmp/talkman-modes-XXXXXX";
static char root[128], binddir[128], map[160], prog[160], other[160], bindmap[160];
static int clean_tmp, clean_root, clean_bind, mounted, bound;

static void cleanup(void)
{
	if (bound)
		umount(binddir);
	if (mounted)
		umount(root);
	if (clean_bind)
		rmdir(binddir);
	if (clean_root)
		rmdir(root);
	if (clean_tmp)
		rmdir(tmp);
}

static int cmd(enum bpf_cmd op, union bpf_attr *a)
{
	return syscall(__NR_bpf, op, a, sizeof(*a));
}

static int obj(enum bpf_cmd op, const char *path, int fd, uint32_t flags)
{
	union bpf_attr a = {};

	a.pathname = PTR(path);
	a.bpf_fd = fd;
	a.file_flags = flags;
	return cmd(op, &a);
}

static int reopen(const char *path, uint32_t flags)
{
	return obj(BPF_OBJ_GET, path, 0, flags);
}

static int legacy_reopen(const char *path)
{
	union bpf_attr a = {};

	a.pathname = PTR(path);
	return syscall(__NR_bpf, BPF_OBJ_GET, &a, 12);
}

static int with_mode(int fd, int mode)
{
	int flags;

	CHECK(fd >= 0);
	flags = fcntl(fd, F_GETFL);
	CHECK(flags >= 0 && (flags & O_ACCMODE) == mode);
	CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
	return fd;
}

static int elem(int fd, enum bpf_cmd op, const uint32_t *key, uint32_t *value)
{
	union bpf_attr a = {};

	a.map_fd = fd;
	a.key = PTR(key);
	a.value = PTR(value);
	return cmd(op, &a);
}

static int make_map(void)
{
	union bpf_attr a = {};

	a.map_type = BPF_MAP_TYPE_HASH;
	a.key_size = sizeof(uint32_t);
	a.value_size = sizeof(uint32_t);
	a.max_entries = 4;
	return cmd(BPF_MAP_CREATE, &a);
}

static int load(int map_fd)
{
	struct bpf_insn insns[] = {
		{ .code = BPF_LD | BPF_DW | BPF_IMM, .dst_reg = 1,
		  .src_reg = BPF_PSEUDO_MAP_FD, .imm = map_fd },
		{ .code = 0 },
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .imm = 1 },
		{ .code = BPF_JMP | BPF_EXIT }
	};
	union bpf_attr a = {};

	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = sizeof(insns) / sizeof(insns[0]);
	a.insns = PTR(insns);
	a.license = PTR("GPL");
	return cmd(BPF_PROG_LOAD, &a);
}

static void clear_cap(unsigned int cap)
{
	struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct caps[2] = {};
	unsigned int bit = 1U << (cap % 32), word = cap / 32;

	CHECK(syscall(__NR_capget, &h, caps) == 0);
	caps[word].effective &= ~bit;
	caps[word].permitted &= ~bit;
	caps[word].inheritable &= ~bit;
	CHECK(syscall(__NR_capset, &h, caps) == 0);
	CHECK(syscall(__NR_capget, &h, caps) == 0);
	CHECK((caps[word].effective & bit) == 0);
}

static void check_child(pid_t pid)
{
	int status;

	CHECK(pid > 0 && waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void permission_tests(int ro)
{
	uint32_t zero = 0, value = 0;
	pid_t child;

	CHECK(chmod(map, 0400) == 0);
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		clear_cap(CAP_DAC_OVERRIDE);
		clear_cap(CAP_DAC_READ_SEARCH);
		CHECK(close(with_mode(reopen(map, BPF_F_RDONLY), O_RDONLY)) == 0);
		EXPECT_ERR(reopen(map, 0), EACCES);
		EXPECT_ERR(reopen(map, BPF_F_WRONLY), EACCES);
		_exit(0);
	}
	check_child(child);
	CHECK(chmod(map, 0200) == 0);
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		clear_cap(CAP_DAC_OVERRIDE);
		clear_cap(CAP_DAC_READ_SEARCH);
		CHECK(close(with_mode(reopen(map, BPF_F_WRONLY), O_WRONLY)) == 0);
		EXPECT_ERR(reopen(map, 0), EACCES);
		EXPECT_ERR(reopen(map, BPF_F_RDONLY), EACCES);
		_exit(0);
	}
	check_child(child);
	CHECK(chmod(map, 0600) == 0);

	child = fork();
	CHECK(child >= 0);
	if (!child) {
		clear_cap(CAP_SYS_ADMIN);
		EXPECT_ERR(reopen(map, BPF_F_RDONLY), EPERM);
		EXPECT_ERR(elem(ro, BPF_MAP_LOOKUP_ELEM, &zero, &value), EPERM);
		_exit(0);
	}
	check_child(child);
}

static void mount_tests(void)
{
	CHECK(mount(root, binddir, NULL, MS_BIND, NULL) == 0);
	bound = 1;
	CHECK(mount(NULL, binddir, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL) == 0);
	CHECK(close(with_mode(reopen(bindmap, BPF_F_RDONLY), O_RDONLY)) == 0);
	EXPECT_ERR(reopen(bindmap, 0), EROFS);
	EXPECT_ERR(reopen(bindmap, BPF_F_WRONLY), EROFS);
	CHECK(close(with_mode(reopen(map, 0), O_RDWR)) == 0);
}

static void access_tests(void)
{
	uint32_t key = 0, val = 42, result = 0, next = 99;
	int fd, rw, ro, wo, pfd, s;

	fd = with_mode(make_map(), O_RDWR);
	CHECK(obj(BPF_OBJ_PIN, map, fd, 0) == 0);
	CHECK(close(fd) == 0);
	rw = with_mode(legacy_reopen(map), O_RDWR);
	ro = with_mode(reopen(map, BPF_F_RDONLY), O_RDONLY);
	wo = with_mode(reopen(map, BPF_F_WRONLY), O_WRONLY);
	EXPECT_ERR(reopen(map, BPF_F_RDONLY | BPF_F_WRONLY), EINVAL);
	EXPECT_ERR(reopen(map, 1U << 31), EINVAL);
	EXPECT_ERR(obj(BPF_OBJ_GET, map, rw, 0), EINVAL);
	EXPECT_ERR(obj(BPF_OBJ_PIN, other, rw, BPF_F_RDONLY), EINVAL);

	CHECK(elem(rw, BPF_MAP_UPDATE_ELEM, &key, &val) == 0);
	CHECK(elem(rw, BPF_MAP_LOOKUP_ELEM, &key, &result) == 0 && result == val);
	CHECK(elem(rw, BPF_MAP_GET_NEXT_KEY, NULL, &next) == 0 && next == key);
	CHECK(elem(rw, BPF_MAP_DELETE_ELEM, &key, NULL) == 0);
	CHECK(elem(wo, BPF_MAP_UPDATE_ELEM, &key, &val) == 0);
	CHECK(elem(ro, BPF_MAP_LOOKUP_ELEM, &key, &result) == 0 && result == val);
	CHECK(elem(ro, BPF_MAP_GET_NEXT_KEY, NULL, &next) == 0 && next == key);
	EXPECT_ERR(elem(ro, BPF_MAP_UPDATE_ELEM, &key, &val), EPERM);
	EXPECT_ERR(elem(ro, BPF_MAP_DELETE_ELEM, &key, NULL), EPERM);
	EXPECT_ERR(elem(wo, BPF_MAP_LOOKUP_ELEM, &key, &result), EPERM);
	EXPECT_ERR(elem(wo, BPF_MAP_GET_NEXT_KEY, NULL, &next), EPERM);
	CHECK(elem(wo, BPF_MAP_DELETE_ELEM, &key, NULL) == 0);
	EXPECT_ERR(elem(ro, BPF_MAP_LOOKUP_ELEM, &key, &result), ENOENT);

	EXPECT_ERR(obj(BPF_OBJ_PIN, other, ro, 0), EPERM);
	EXPECT_ERR(obj(BPF_OBJ_PIN, other, wo, 0), EPERM);
	EXPECT_ERR(reopen(other, 0), ENOENT);
	EXPECT_ERR(load(ro), EPERM);
	EXPECT_ERR(load(wo), EPERM);
	fd = with_mode(load(rw), O_RDWR);
	CHECK(obj(BPF_OBJ_PIN, prog, fd, 0) == 0);
	CHECK(close(fd) == 0);
	EXPECT_ERR(reopen(prog, BPF_F_WRONLY), EINVAL);
	pfd = with_mode(reopen(prog, BPF_F_RDONLY), O_RDONLY);
	EXPECT_ERR(obj(BPF_OBJ_PIN, other, pfd, 0), EPERM);
	EXPECT_ERR(reopen(other, 0), ENOENT);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(s >= 0);
	CHECK(setsockopt(s, SOL_SOCKET, SO_ATTACH_BPF, &pfd, sizeof(pfd)) == 0);
	CHECK(close(s) == 0 && close(pfd) == 0);

	permission_tests(ro);
	mount_tests();
	CHECK(close(rw) == 0 && close(ro) == 0 && close(wo) == 0);
}

int main(void)
{
	CHECK(atexit(cleanup) == 0);
	CHECK(mkdtemp(tmp) != NULL);
	clean_tmp = 1;
	CHECK(snprintf(root, sizeof(root), "%s/rw", tmp) < (int)sizeof(root));
	CHECK(snprintf(binddir, sizeof(binddir), "%s/ro", tmp) < (int)sizeof(binddir));
	CHECK(mkdir(root, 0700) == 0);
	clean_root = 1;
	CHECK(mkdir(binddir, 0700) == 0);
	clean_bind = 1;
	CHECK(mount("bpf", root, "bpf", 0, NULL) == 0);
	mounted = 1;
	CHECK(snprintf(map, sizeof(map), "%s/map", root) < (int)sizeof(map));
	CHECK(snprintf(prog, sizeof(prog), "%s/prog", root) < (int)sizeof(prog));
	CHECK(snprintf(other, sizeof(other), "%s/another", root) < (int)sizeof(other));
	CHECK(snprintf(bindmap, sizeof(bindmap), "%s/map", binddir) < (int)sizeof(bindmap));
	access_tests();
	puts("PASS: file modes");
	return 0;
}
