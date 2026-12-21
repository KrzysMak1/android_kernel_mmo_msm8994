/* SPDX-License-Identifier: GPL-2.0 */
/* Check bounded absolute skb reads in a loopback UDP socket filter. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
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
#define HELPER_SKB_LOAD 26
#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define NR(a) (sizeof(a) / sizeof((a)[0]))
#define INS(c,d,s,o,i) { .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) }
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define EXPECT_ERR(x, e) CHECK((x) == -1 && errno == (e))

struct result {
	uint8_t bytes[8];
	int64_t status;
};

static const uint8_t body[] = "abcdefghijklmnop";
static const uint8_t zero[8];

static int cmd(enum bpf_cmd op, union bpf_attr *a)
{
	return syscall(__NR_bpf, op, a, sizeof(*a));
}

static int make_map(void)
{
	union bpf_attr a = {};

	a.map_type = BPF_MAP_TYPE_ARRAY;
	a.key_size = sizeof(uint32_t);
	a.value_size = sizeof(struct result);
	a.max_entries = 1;
	return cmd(BPF_MAP_CREATE, &a);
}

static struct result read_result(int map)
{
	uint32_t key = 0;
	struct result r;
	union bpf_attr a = {};

	a.map_fd = map;
	a.key = PTR(&key);
	a.value = PTR(&r);
	CHECK(cmd(BPF_MAP_LOOKUP_ELEM, &a) == 0);
	return r;
}

static int load(int map, int off, int len, int initialized)
{
	struct bpf_insn insns[] = {
		INS(BPF_ST | BPF_DW | BPF_MEM, 10, 0, -16, -1),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -16),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, off),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, len),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, HELPER_SKB_LOAD),
		INS(BPF_STX | BPF_DW | BPF_MEM, 10, 0, -8, 0),
		INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -20),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -20, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -16),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, BPF_ANY),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_update_elem),
		INS(BPF_JMP | BPF_JNE | BPF_K, 0, 0, 1, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, -1),
		INS(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
	};
	union bpf_attr a = {};

	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = NR(insns) - !initialized;
	a.insns = PTR(insns + !initialized);
	a.license = PTR("GPL");
	return cmd(BPF_PROG_LOAD, &a);
}

static void attach(int rx, int fd)
{
	CHECK(fd >= 0);
	CHECK(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)) == 0);
	CHECK(close(fd) == 0);
}

static void exchange(int rx, int tx, size_t size, int split)
{
	struct pollfd f = { .fd = rx, .events = POLLIN };
	uint8_t got[sizeof(body)];

	if (split) {
		CHECK(size == 16);
		CHECK(send(tx, body, 8, MSG_MORE) == 8);
		CHECK(send(tx, body + 8, 8, 0) == 8);
	} else {
		CHECK(send(tx, body, size, 0) == (ssize_t)size);
	}
	CHECK(poll(&f, 1, 1500) == 1);
	CHECK(recv(rx, got, sizeof(got), 0) == (ssize_t)size);
	CHECK(memcmp(got, body, size) == 0);
}

static int loopback_sg(int sock)
{
	struct ethtool_value ev = { .cmd = ETHTOOL_GSG };
	struct ifreq ifr = { .ifr_name = "lo", .ifr_data = (void *)&ev };

	return ioctl(sock, SIOCETHTOOL, &ifr) == 0 && ev.data != 0;
}

static void check_cap(int map)
{
	int status;
	pid_t child = fork();

	CHECK(child >= 0);
	if (!child) {
		CHECK(setgid(65534) == 0 && setuid(65534) == 0);
		EXPECT_ERR(load(map, 8, 8, 1), EPERM);
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	puts("PASS: packet helper does not change BPF load permissions");
}

int main(void)
{
	struct sockaddr_in dst = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(dst);
	struct result r;
	int rx, tx, map, fd;

	map = make_map();
	CHECK(map >= 0);
	fd = load(map, 8, 8, 1);
	CHECK(fd >= 0);
	rx = socket(AF_INET, SOCK_DGRAM, 0);
	tx = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(rx >= 0 && tx >= 0);
	CHECK(bind(rx, (struct sockaddr *)&dst, len) == 0);
	CHECK(getsockname(rx, (struct sockaddr *)&dst, &len) == 0);
	CHECK(connect(tx, (struct sockaddr *)&dst, len) == 0);
	attach(rx, fd);

	/* UDP receive skb data starts at the UDP header (8 bytes). */
	exchange(rx, tx, 16, 0);
	r = read_result(map);
	CHECK(r.status == 0 && !memcmp(r.bytes, body, sizeof(r.bytes)));
	puts("PASS: absolute packet read sees expected bytes, packet unchanged");

	exchange(rx, tx, 3, 0);
	r = read_result(map);
	CHECK(r.status == -EFAULT && !memcmp(r.bytes, zero, sizeof(r.bytes)));
	puts("PASS: short packet read returns EFAULT and zeroes the slice");

	attach(rx, load(map, 12, 8, 1));
	exchange(rx, tx, 16, 1);
	r = read_result(map);
	CHECK(r.status == 0 && !memcmp(r.bytes, body + 4, sizeof(r.bytes)));
	puts(loopback_sg(tx) ?
	     "PASS: corked UDP read crosses head/page append boundary with loopback SG" :
	     "PASS: corked UDP read (loopback SG not confirmed)");

	EXPECT_ERR(load(map, 8, 0, 1), EACCES);
	EXPECT_ERR(load(map, 8, 8, 0), EACCES);
	check_cap(map);
	CHECK(close(rx) == 0 && close(tx) == 0 && close(map) == 0);
	puts("PASS: bounded initialized stack and absolute skb ABI");
	return 0;
}
