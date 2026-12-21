/* SPDX-License-Identifier: GPL-2.0 */
/* Check the fd-only object info ABI using fresh, private BPF objects. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/resource.h>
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
#ifndef F_OFD_SETLK
#define F_OFD_SETLK 37
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define EXPECT_ERR(x, e) CHECK((x) == -1 && errno == (e))
#define PTR(p) ((uint64_t)(uintptr_t)(p))

static char tmp[] = "/tmp/talkman-info-XXXXXX";
static char map[128], prog[128];
static int clean_tmp, mounted;

static void cleanup(void)
{
	if (mounted)
		umount(tmp);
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

static int make_map(enum bpf_map_type type, uint32_t key, uint32_t val, uint32_t max)
{
	union bpf_attr a = {};

	a.map_type = type;
	a.key_size = key;
	a.value_size = val;
	a.max_entries = max;
	return cmd(BPF_MAP_CREATE, &a);
}

static const struct bpf_insn insns[] = {
	{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .imm = 1 },
	{ .code = BPF_JMP | BPF_EXIT }
};

static int make_prog(void)
{
	union bpf_attr a = {};

	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = sizeof(insns) / sizeof(insns[0]);
	a.insns = PTR(insns);
	a.license = PTR("GPL");
	return cmd(BPF_PROG_LOAD, &a);
}

static int get_info(int fd, void *p, uint32_t *len)
{
	union bpf_attr a = {};
	int ret;

	a.info.bpf_fd = fd;
	a.info.info = PTR(p);
	a.info.info_len = *len;
	ret = cmd(BPF_OBJ_GET_INFO_BY_FD, &a);
	if (ret == 0)
		*len = a.info.info_len;
	return ret;
}

static struct bpf_map_info map_info(int fd)
{
	struct bpf_map_info info = {0};
	uint32_t n = sizeof(info);

	CHECK(get_info(fd, &info, &n) == 0 && n == sizeof(info));
	CHECK(info.id > 0 && !info.map_flags);
	return info;
}

static struct bpf_prog_info prog_info(int fd)
{
	const uint8_t zero[BPF_TAG_SIZE] = {};
	struct bpf_prog_info info = {0};
	uint32_t n = sizeof(info);

	CHECK(get_info(fd, &info, &n) == 0 && n == sizeof(info));
	CHECK(info.id > 0 && info.type == BPF_PROG_TYPE_SOCKET_FILTER);
	CHECK(info.jited_prog_len == 0 && info.xlated_prog_len == sizeof(insns));
	CHECK(memcmp(info.tag, zero, sizeof(zero)) == 0);
	return info;
}

static void denied(int fd)
{
	struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct caps[2] = {};
	pid_t child;
	int status;

	child = fork();
	CHECK(child >= 0);
	if (!child) {
		struct bpf_map_info info = {0};
		uint32_t len = sizeof(info);
		const unsigned int bit = 1U << CAP_SYS_ADMIN;

		CHECK(syscall(__NR_capget, &h, caps) == 0 && (caps[0].effective & bit));
		caps[0].effective &= ~bit;
		caps[0].permitted &= ~bit;
		caps[0].inheritable &= ~bit;
		CHECK(syscall(__NR_capset, &h, caps) == 0);
		CHECK(syscall(__NR_capget, &h, caps) == 0 && !(caps[0].effective & bit));
		EXPECT_ERR(get_info(fd, &info, &len), EPERM);
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* Both kinds of object allocate an ID before attempting FD installation. */
static void exhausted_fd_table(void)
{
	pid_t child;
	int status;

	child = fork();
	CHECK(child >= 0);
	if (!child) {
		const struct rlimit zero = { .rlim_cur = 0, .rlim_max = 0 };

		CHECK(setrlimit(RLIMIT_NOFILE, &zero) == 0);
		EXPECT_ERR(make_map(BPF_MAP_TYPE_ARRAY, 4, 8, 3), EMFILE);
		EXPECT_ERR(make_prog(), EMFILE);
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void len_tests(int fd, int pfd, uint32_t map_id)
{
	struct {
		struct bpf_map_info info;
		uint32_t tail[22];
	} buf = { {0}, {0} };
	struct {
		struct bpf_prog_info info;
		uint64_t unsupported_insn_buffer;
	} pbuf = { {0}, 0 };
	union bpf_attr a = {};
	uint32_t n;
	int pipefd[2];

	n = sizeof(buf);
	CHECK(get_info(fd, &buf, &n) == 0 && n == sizeof(buf.info));
	CHECK(buf.info.id == map_id && buf.tail[0] == 0);
	buf.tail[0] = 1;
	n = sizeof(buf);
	EXPECT_ERR(get_info(fd, &buf, &n), E2BIG);
	memset(&buf, 0xa5, sizeof(buf));
	n = 2 * sizeof(uint32_t);
	CHECK(get_info(fd, &buf, &n) == 0 && n == 2 * sizeof(uint32_t));
	CHECK(buf.info.id == map_id && buf.info.key_size == 0xa5a5a5a5);
	n = 0;
	CHECK(get_info(fd, NULL, &n) == 0 && n == 0);
	n = sizeof(buf);
	EXPECT_ERR(get_info(fd, (void *)1, &n), EFAULT);
	n = sizeof(buf.info);
	EXPECT_ERR(get_info(fd, (void *)1, &n), EFAULT);
	n = UINT32_MAX;
	EXPECT_ERR(get_info(fd, &buf, &n), E2BIG);

	n = sizeof(pbuf);
	CHECK(get_info(pfd, &pbuf, &n) == 0 && n == sizeof(pbuf.info));
	CHECK(pbuf.unsupported_insn_buffer == 0);
	pbuf.unsupported_insn_buffer = PTR(&buf);
	n = sizeof(pbuf);
	EXPECT_ERR(get_info(pfd, &pbuf, &n), E2BIG);

	a.info.bpf_fd = fd;
	a.info.info = PTR(&buf);
	a.info.info_len = sizeof(buf.info);
	EXPECT_ERR(syscall(__NR_bpf, BPF_OBJ_GET_INFO_BY_FD, &a, 8), EINVAL);
	CHECK(syscall(__NR_bpf, BPF_OBJ_GET_INFO_BY_FD, &a, 16) == 0);
	a.log_level = 1; /* outside the info command's 16-byte request */
	EXPECT_ERR(cmd(BPF_OBJ_GET_INFO_BY_FD, &a), EINVAL);
	n = sizeof(buf.info);
	EXPECT_ERR(get_info(-1, &buf, &n), EBADF);
	CHECK(pipe(pipefd) == 0);
	EXPECT_ERR(get_info(pipefd[0], &buf, &n), EINVAL);
	CHECK(close(pipefd[0]) == 0 && close(pipefd[1]) == 0);
}

static void map_lock_ids(int f1, int f2, uint32_t id1, uint32_t id2)
{
	struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 1 };

	fl.l_start = id1;
	CHECK(fcntl(f1, F_OFD_SETLK, &fl) == 0);
	EXPECT_ERR(fcntl(f2, F_OFD_SETLK, &fl), EAGAIN);
	fl.l_start = id2;
	CHECK(fcntl(f2, F_OFD_SETLK, &fl) == 0);
	fl.l_type = F_UNLCK;
	CHECK(fcntl(f2, F_OFD_SETLK, &fl) == 0);
	fl.l_start = id1;
	CHECK(fcntl(f1, F_OFD_SETLK, &fl) == 0);
}

int main(void)
{
	struct bpf_map_info m1, m2;
	struct bpf_prog_info p1, p2;
	int f1, f2, pro1, pro2, ro, wo, p_ro, flags;

	CHECK(atexit(cleanup) == 0);
	CHECK(mkdtemp(tmp) != NULL);
	clean_tmp = 1;
	CHECK(mount("bpf", tmp, "bpf", 0, NULL) == 0);
	mounted = 1;
	CHECK(snprintf(map, sizeof(map), "%s/map", tmp) < (int)sizeof(map));
	CHECK(snprintf(prog, sizeof(prog), "%s/prog", tmp) < (int)sizeof(prog));
	CHECK(BPF_OBJ_GET_INFO_BY_FD == 15);
	exhausted_fd_table();

	f1 = make_map(BPF_MAP_TYPE_ARRAY, 4, 8, 3);
	f2 = make_map(BPF_MAP_TYPE_HASH, 8, 4, 7);
	m1 = map_info(f1);
	m2 = map_info(f2);
	CHECK(m1.id != m2.id);
	CHECK(m1.type == BPF_MAP_TYPE_ARRAY && m1.key_size == 4 &&
	      m1.value_size == 8 && m1.max_entries == 3);
	CHECK(m2.type == BPF_MAP_TYPE_HASH && m2.key_size == 8 &&
	      m2.value_size == 4 && m2.max_entries == 7);
	CHECK(obj(BPF_OBJ_PIN, map, f1, 0) == 0);
	ro = obj(BPF_OBJ_GET, map, 0, BPF_F_RDONLY);
	wo = obj(BPF_OBJ_GET, map, 0, BPF_F_WRONLY);
	flags = fcntl(ro, F_GETFL);
	CHECK(flags >= 0 && (flags & O_ACCMODE) == O_RDONLY);
	flags = fcntl(wo, F_GETFL);
	CHECK(flags >= 0 && (flags & O_ACCMODE) == O_WRONLY);
	CHECK(map_info(ro).id == m1.id && map_info(wo).id == m1.id);
	map_lock_ids(wo, f2, m1.id, m2.id);
	CHECK(close(f1) == 0 && unlink(map) == 0);
	CHECK(map_info(ro).id == m1.id && map_info(wo).id == m1.id);

	pro1 = make_prog();
	pro2 = make_prog();
	p1 = prog_info(pro1);
	p2 = prog_info(pro2);
	CHECK(p1.id != p2.id);
	CHECK(obj(BPF_OBJ_PIN, prog, pro1, 0) == 0);
	CHECK(close(pro1) == 0);
	p_ro = obj(BPF_OBJ_GET, prog, 0, BPF_F_RDONLY);
	CHECK(unlink(prog) == 0);
	CHECK(prog_info(p_ro).id == p1.id);

	len_tests(ro, p_ro, m1.id);
	denied(ro);
	CHECK(close(ro) == 0 && close(wo) == 0 && close(f2) == 0);
	CHECK(close(p_ro) == 0 && close(pro2) == 0);
	puts("PASS: object info");
	return 0;
}
