/* SPDX-License-Identifier: GPL-2.0 */
/* Check the socket BPF CLOCK_BOOTTIME helper against the same userspace clock. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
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
#define HELPER_BOOT_NS 125
#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define NR(a) (sizeof(a) / sizeof((a)[0]))
#define INS(c,d,s,o,i) { .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) }
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define EXPECT_ERR(x, e) CHECK((x) == -1 && errno == (e))

static int cmd(enum bpf_cmd op, union bpf_attr *a)
{
	return syscall(__NR_bpf, op, a, sizeof(*a));
}

static int make_map(void)
{
	union bpf_attr a = {};

	a.map_type = BPF_MAP_TYPE_ARRAY;
	a.key_size = sizeof(uint32_t);
	a.value_size = sizeof(uint64_t);
	a.max_entries = 1;
	return cmd(BPF_MAP_CREATE, &a);
}

static uint64_t read_value(int map)
{
	uint32_t key = 0;
	uint64_t value = 0;
	union bpf_attr a = {};

	a.map_fd = map;
	a.key = PTR(&key);
	a.value = PTR(&value);
	CHECK(cmd(BPF_MAP_LOOKUP_ELEM, &a) == 0);
	return value;
}

static int load(int map, int helper)
{
	struct bpf_insn insns[] = {
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, helper),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 6, 0, 0, 0),
		INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -4, 0),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem),
		INS(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, 0),
		INS(BPF_STX | BPF_DW | BPF_MEM, 0, 6, 0, 0),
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

static uint64_t now(void)
{
	struct timespec t;

	CHECK(clock_gettime(CLOCK_BOOTTIME, &t) == 0);
	return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static void check_socket(int map, int fd)
{
	struct sockaddr_in dst = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct timespec delay = { .tv_nsec = 5000000 };
	socklen_t len = sizeof(dst);
	struct pollfd f = { .events = POLLIN };
	uint64_t before, after, seen, prev = 0;
	int rx, tx, i;
	char payload = 'T', got;

	rx = socket(AF_INET, SOCK_DGRAM, 0);
	tx = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(rx >= 0 && tx >= 0);
	CHECK(bind(rx, (struct sockaddr *)&dst, len) == 0);
	CHECK(getsockname(rx, (struct sockaddr *)&dst, &len) == 0);
	CHECK(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)) == 0);
	f.fd = rx;

	for (i = 0; i < 8; i++) {
		CHECK(nanosleep(&delay, NULL) == 0);
		before = now();
		CHECK(sendto(tx, &payload, 1, 0, (struct sockaddr *)&dst, sizeof(dst)) == 1);
		CHECK(poll(&f, 1, 1500) == 1);
		CHECK(recv(rx, &got, 1, 0) == 1 && got == payload);
		after = now();
		seen = read_value(map);
		CHECK(before <= seen && seen <= after && seen > prev);
		prev = seen;
	}
	CHECK(close(rx) == 0 && close(tx) == 0);
	puts("PASS: verified socket helper samples bracketed by CLOCK_BOOTTIME");
}

static void check_cap(int map)
{
	int status;
	pid_t child = fork();

	CHECK(child >= 0);
	if (!child) {
		CHECK(setgid(65534) == 0 && setuid(65534) == 0);
		EXPECT_ERR(load(map, HELPER_BOOT_NS), EPERM);
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	puts("PASS: clock helper still requires the existing BPF load capability");
}

int main(void)
{
	int map, fd;

	map = make_map();
	CHECK(map >= 0);
	fd = load(map, HELPER_BOOT_NS);
	CHECK(fd >= 0);
	EXPECT_ERR(load(map, HELPER_BOOT_NS - 1), EINVAL);
	EXPECT_ERR(load(map, HELPER_BOOT_NS + 1), EINVAL);
	EXPECT_ERR(load(map, BPF_FUNC_ktime_get_ns), EINVAL);
	check_socket(map, fd);
	check_cap(map);
	CHECK(close(fd) == 0 && close(map) == 0);
	puts("PASS: BOOTTIME helper and unchanged allowlist");
	return 0;
}
