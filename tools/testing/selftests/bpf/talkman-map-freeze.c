/* SPDX-License-Identifier: GPL-2.0 */
/* Check syscall-side freezing on private maps without restricting BPF writes. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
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

/* Run unchanged against the preceding stage's installed headers. */
#define FREEZE_CMD 22
#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define NR(a) (sizeof(a) / sizeof((a)[0]))
#define INS(c,d,s,o,i) { .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) }
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define EXPECT_ERR(x, e) CHECK((x) == -1 && errno == (e))

static const uint32_t first = 1, second = 2;

static int cmd(int op, union bpf_attr *a)
{
	return syscall(__NR_bpf, op, a, sizeof(*a));
}

static int freeze(int fd)
{
	union bpf_attr a = {};

	a.map_fd = fd;
	return syscall(__NR_bpf, FREEZE_CMD, &a, sizeof(a.map_fd));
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

static int elem(int fd, int op, const uint32_t *key, uint32_t *val)
{
	union bpf_attr a = {};

	a.map_fd = fd;
	a.key = PTR(key);
	a.value = PTR(val);
	return cmd(op, &a);
}

static int put(int fd, const uint32_t *key, uint32_t val)
{
	return elem(fd, BPF_MAP_UPDATE_ELEM, key, &val);
}

static uint32_t get(int fd, const uint32_t *key)
{
	uint32_t val;

	CHECK(elem(fd, BPF_MAP_LOOKUP_ELEM, key, &val) == 0);
	return val;
}

static int obj(int op, const char *path, int fd, uint32_t flags)
{
	union bpf_attr a = {};

	a.pathname = PTR(path);
	a.bpf_fd = fd;
	a.file_flags = flags;
	return cmd(op, &a);
}

static void check_unprivileged(int fd)
{
	int status;
	pid_t child = fork();

	CHECK(child >= 0);
	if (!child) {
		CHECK(setgid(1000) == 0 && setuid(1000) == 0);
		EXPECT_ERR(freeze(fd), EPERM);
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void check_minimal(void)
{
	int fd = make_map();

	CHECK(fd >= 0 && put(fd, &first, 11) == 0);
	CHECK(freeze(fd) == 0);
	EXPECT_ERR(put(fd, &first, 12), EPERM);
	EXPECT_ERR(elem(fd, BPF_MAP_DELETE_ELEM, &first, NULL), EPERM);
	EXPECT_ERR(freeze(fd), EPERM);
	CHECK(get(fd, &first) == 11 && close(fd) == 0);
	puts("PASS: raw 4-byte freeze makes future syscall writes fail");
}

static int load(int map)
{
	struct bpf_insn insns[] = {
		INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -4, 1),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -8),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -8, 201),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, BPF_EXIST),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_update_elem),
		INS(BPF_JMP | BPF_JNE | BPF_K, 0, 0, 1, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, -1),
		INS(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
	};
	union bpf_attr a = {};

	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = NR(insns);
	a.insns = PTR(insns);
	a.license = PTR("GPL");
	return cmd(BPF_PROG_LOAD, &a);
}

static void check_bpf_write(int map)
{
	struct sockaddr_in dst = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct pollfd p = { .events = POLLIN };
	socklen_t len = sizeof(dst);
	int rx, tx, fd;
	char got;

	rx = socket(AF_INET, SOCK_DGRAM, 0);
	tx = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(rx >= 0 && tx >= 0 && bind(rx, (struct sockaddr *)&dst, len) == 0);
	CHECK(getsockname(rx, (struct sockaddr *)&dst, &len) == 0);
	CHECK(connect(tx, (struct sockaddr *)&dst, len) == 0);
	fd = load(map);
	CHECK(fd >= 0 && setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)) == 0);
	CHECK(send(tx, "F", 1, 0) == 1);
	p.fd = rx;
	CHECK(poll(&p, 1, 1500) == 1 && recv(rx, &got, 1, 0) == 1 && got == 'F');
	CHECK(get(map, &first) == 201);
	CHECK(close(fd) == 0 && close(tx) == 0 && close(rx) == 0);
	puts("PASS: frozen maps still support existing verified BPF program writes");
}

static void check_pin(void)
{
	char tmp[] = "/tmp/talkman-freeze-XXXXXX";
	char pin[128];
	union bpf_attr bad = {};
	int fd = make_map(), ro, rw, wo, d, sibling = make_map();

	CHECK(fd >= 0 && sibling >= 0);
	CHECK(put(fd, &first, 101) == 0 && put(fd, &second, 102) == 0);
	CHECK(elem(fd, BPF_MAP_DELETE_ELEM, &second, NULL) == 0);
	CHECK(put(fd, &second, 103) == 0 && get(fd, &second) == 103);
	/* Ordinary invalid user arguments must release write admission. */
	EXPECT_ERR(elem(fd, BPF_MAP_UPDATE_ELEM, &first, NULL), EFAULT);
	EXPECT_ERR(elem(fd, BPF_MAP_DELETE_ELEM, NULL, NULL), EFAULT);
	bad.map_fd = fd;
	bad.key = 1;
	EXPECT_ERR(cmd(FREEZE_CMD, &bad), EINVAL);
	check_unprivileged(fd);

	CHECK(mkdtemp(tmp) != NULL && mount("bpf", tmp, "bpf", 0, NULL) == 0);
	CHECK(snprintf(pin, sizeof(pin), "%s/map", tmp) < (int)sizeof(pin));
	CHECK(obj(BPF_OBJ_PIN, pin, fd, 0) == 0);
	ro = obj(BPF_OBJ_GET, pin, 0, BPF_F_RDONLY);
	wo = obj(BPF_OBJ_GET, pin, 0, BPF_F_WRONLY);
	d = dup(fd);
	CHECK(ro >= 0 && wo >= 0 && d >= 0);
	EXPECT_ERR(freeze(ro), EPERM);
	CHECK(put(fd, &first, 111) == 0 && get(ro, &first) == 111);
	CHECK(freeze(wo) == 0);
	CHECK(close(wo) == 0 && close(fd) == 0);
	rw = obj(BPF_OBJ_GET, pin, 0, 0);
	CHECK(rw >= 0 && (fcntl(rw, F_GETFL) & O_ACCMODE) == O_RDWR);
	EXPECT_ERR(freeze(rw), EPERM);
	EXPECT_ERR(put(rw, &first, 999), EPERM);
	EXPECT_ERR(elem(d, BPF_MAP_DELETE_ELEM, &second, NULL), EPERM);
	CHECK(get(ro, &first) == 111 && get(rw, &second) == 103);
	CHECK(put(sibling, &first, 999) == 0 && get(sibling, &first) == 999);
	puts("PASS: frozen object retained through dup/pin/reopen with exact FD and CAP checks");

	check_bpf_write(rw);
	EXPECT_ERR(put(rw, &first, 222), EPERM);
	CHECK(close(ro) == 0 && close(rw) == 0 && close(d) == 0 && close(sibling) == 0);
	CHECK(unlink(pin) == 0 && umount(tmp) == 0 && rmdir(tmp) == 0);
}

static void pin_cpu(int cpu)
{
	cpu_set_t mask;

	CPU_ZERO(&mask);
	CPU_SET(cpu, &mask);
	CHECK(sched_setaffinity(0, sizeof(mask), &mask) == 0);
}

static void check_race(void)
{
	int status, fd = make_map(), ready[2], i, cpus[2], ncpus = 0;
	cpu_set_t original;
	uint32_t final;
	pid_t child;
	char byte;

	CHECK(fd >= 0 && put(fd, &first, 100) == 0 && pipe(ready) == 0);
	if (sched_getaffinity(0, sizeof(original), &original) == 0)
		for (i = 0; i < CPU_SETSIZE && ncpus < 2; i++)
			if (CPU_ISSET(i, &original))
				cpus[ncpus++] = i;
	if (ncpus == 2)
		pin_cpu(cpus[0]);
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		if (ncpus == 2)
			pin_cpu(cpus[1]);
		CHECK(close(ready[0]) == 0 && put(fd, &first, 101) == 0);
		CHECK(write(ready[1], "R", 1) == 1);
		CHECK(close(ready[1]) == 0);
		for (i = 0; i < 65536; i++) {
			if (put(fd, &first, (uint32_t)i) == 0)
				continue;
			CHECK(errno == EPERM);
			EXPECT_ERR(elem(fd, BPF_MAP_DELETE_ELEM, &first, NULL), EPERM);
			_exit(0);
		}
		_exit(2);
	}
	CHECK(close(ready[1]) == 0 && read(ready[0], &byte, 1) == 1 && byte == 'R');
	CHECK(close(ready[0]) == 0);
	for (i = 0; i < 4096; i++) {
		if (freeze(fd) == 0)
			break;
		CHECK(errno == EBUSY);
		sched_yield();
	}
	CHECK(i < 4096);
	final = get(fd, &first);
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(get(fd, &first) == final && close(fd) == 0);
	if (ncpus == 2)
		CHECK(sched_setaffinity(0, sizeof(original), &original) == 0);
	printf("INFO: freeze retried %d times while %d CPUs were selected\n", i, ncpus);
	puts("PASS: no syscall mutation after freeze wins against a concurrent writer");
}

int main(void)
{
	check_minimal();
	check_pin();
	check_race();
	puts("PASS: BPF map freeze syscall ABI");
	return 0;
}
