/* SPDX-License-Identifier: GPL-2.0 */
/* Check socket owner UID with guest-owned local sockets. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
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
#define HELPER_SOCKET_UID 47
#define CHILD_UID 1000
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
	a.value_size = sizeof(uint32_t);
	a.max_entries = 1;
	return cmd(BPF_MAP_CREATE, &a);
}

static uint32_t map_uid(int map, int set)
{
	uint32_t key = 0, value = UINT32_MAX;
	union bpf_attr a = {};

	a.map_fd = map;
	a.key = PTR(&key);
	a.value = PTR(&value);
	CHECK(cmd(set ? BPF_MAP_UPDATE_ELEM : BPF_MAP_LOOKUP_ELEM, &a) == 0);
	return value;
}

static int load(int map)
{
	struct bpf_insn insns[] = {
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, HELPER_SOCKET_UID),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 6, 0, 0, 0),
		INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -4, 0),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem),
		INS(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, 0),
		INS(BPF_STX | BPF_W | BPF_MEM, 0, 6, 0, 0),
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

static void attach(int rx, int fd)
{
	CHECK(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)) == 0);
}

static void receive(int rx, int map, uint32_t expected)
{
	struct pollfd f = { .fd = rx, .events = POLLIN };
	char byte;

	CHECK(poll(&f, 1, 1500) == 1);
	CHECK(recv(rx, &byte, sizeof(byte), 0) == 1 && byte == 'U');
	CHECK(map_uid(map, 0) == expected);
}

static void as_unix_child(int rx, int tx, int map, int fd,
			  const struct sockaddr_un *dst, socklen_t len)
{
	int status;
	pid_t child;

	map_uid(map, 1);
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		struct stat st;

		CHECK(close(rx) == 0 && close(fd) == 0);
		CHECK(setgid(CHILD_UID) == 0 && setuid(CHILD_UID) == 0);
		CHECK(getuid() == CHILD_UID);
		EXPECT_ERR(load(map), EPERM);
		CHECK(close(map) == 0);
		if (tx < 0) {
			tx = socket(AF_UNIX, SOCK_DGRAM, 0);
			CHECK(tx >= 0 && fstat(tx, &st) == 0 && st.st_uid == CHILD_UID);
		}
		CHECK(sendto(tx, "U", 1, 0, (const struct sockaddr *)dst, len) == 1);
		CHECK(close(tx) == 0);
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void check_unix(int map, int fd)
{
	struct sockaddr_un dst = { .sun_family = AF_UNIX };
	struct stat st;
	socklen_t len;
	int rx, tx, count;

	rx = socket(AF_UNIX, SOCK_DGRAM, 0);
	tx = socket(AF_UNIX, SOCK_DGRAM, 0);
	CHECK(rx >= 0 && tx >= 0 && fstat(tx, &st) == 0 && st.st_uid == 0);
	count = snprintf(dst.sun_path + 1, sizeof(dst.sun_path) - 1,
			 "talkman-uid-%ld", (long)getpid());
	CHECK(count > 0 && (size_t)count < sizeof(dst.sun_path) - 1);
	len = offsetof(struct sockaddr_un, sun_path) + 1 + count;
	CHECK(bind(rx, (struct sockaddr *)&dst, len) == 0);
	attach(rx, fd);

	as_unix_child(rx, -1, map, fd, &dst, len);
	receive(rx, map, CHILD_UID);
	as_unix_child(rx, tx, map, fd, &dst, len);
	receive(rx, map, 0);

	CHECK(close(tx) == 0 && close(rx) == 0);
	puts("PASS: packet-associated socket owner is not current task or receiver UID");
	puts("PASS: existing BPF load privilege still required");
}

static void check_udp(int map, int fd)
{
	struct sockaddr_in dst = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(dst);
	unsigned int overflow;
	int rx, tx;
	FILE *sysctl = fopen("/proc/sys/kernel/overflowuid", "r");

	CHECK(sysctl != NULL);
	CHECK(fscanf(sysctl, "%u", &overflow) == 1 && fclose(sysctl) == 0);
	rx = socket(AF_INET, SOCK_DGRAM, 0);
	tx = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(rx >= 0 && tx >= 0);
	CHECK(bind(rx, (struct sockaddr *)&dst, len) == 0);
	CHECK(getsockname(rx, (struct sockaddr *)&dst, &len) == 0);
	attach(rx, fd);

	map_uid(map, 1);
	CHECK(sendto(tx, "U", 1, 0, (struct sockaddr *)&dst, len) == 1);
	receive(rx, map, overflow);

	CHECK(close(tx) == 0 && close(rx) == 0);
	puts("PASS: unassociated UDP packet returns configured overflow UID");
}

int main(void)
{
	int map, fd;

	map = make_map();
	CHECK(map >= 0);
	fd = load(map);
	CHECK(fd >= 0);

	check_unix(map, fd);
	check_udp(map, fd);
	CHECK(close(fd) == 0 && close(map) == 0);
	puts("PASS: socket UID helper");
	return 0;
}
