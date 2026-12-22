/* SPDX-License-Identifier: GPL-2.0 */
/* Check exact read-only socket skb metadata without changing classic BPF. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define NR(a) (sizeof(a) / sizeof((a)[0]))
#define INS(c,d,s,o,i) { .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) }
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define EXPECT_ERR(x, e) CHECK((x) == -1 && errno == (e))

struct result {
	uint64_t protocol;
	uint64_t length;
	uint64_t mark;
};

static const char payload[] = "ABI";
static const uint32_t high_mark = 0x81234567U;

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

static struct result map_result(int map, int set)
{
	uint32_t key = 0;
	struct result r = { UINT64_MAX, UINT64_MAX, UINT64_MAX };
	union bpf_attr a = {};

	a.map_fd = map;
	a.key = PTR(&key);
	a.value = PTR(&r);
	CHECK(cmd(set ? BPF_MAP_UPDATE_ELEM : BPF_MAP_LOOKUP_ELEM, &a) == 0);
	return r;
}

static int load(int map, struct bpf_insn load_proto, struct bpf_insn load_mark)
{
	struct bpf_insn insns[] = {
		/* Also initialize the value when exercising a context store. */
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 6, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 8, 0, 0, 0),
		load_proto,
		load_mark,
		INS(BPF_LDX | BPF_W | BPF_MEM, 7, 1, offsetof(struct __sk_buff, len), 0),
		INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -4, 0),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem),
		INS(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 4, 0),
		INS(BPF_STX | BPF_DW | BPF_MEM, 0, 6, 0, 0),
		INS(BPF_STX | BPF_DW | BPF_MEM, 0, 7, 8, 0),
		INS(BPF_STX | BPF_DW | BPF_MEM, 0, 8, 16, 0),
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

static void exchange(int rx, int tx)
{
	struct pollfd f = { .fd = rx, .events = POLLIN };
	char byte[sizeof(payload)] = {0};

	CHECK(send(tx, payload, sizeof(payload), 0) == sizeof(payload));
	CHECK(poll(&f, 1, 1500) == 1);
	CHECK(recv(rx, byte, sizeof(byte), 0) == sizeof(byte));
	CHECK(memcmp(byte, payload, sizeof(byte)) == 0);
}

static void check_mark_write_permission(int tx)
{
	int status;
	pid_t child = fork();

	CHECK(child >= 0);
	if (!child) {
		CHECK(setgid(1000) == 0 && setuid(1000) == 0);
		EXPECT_ERR(setsockopt(tx, SOL_SOCKET, SO_MARK,
				     &high_mark, sizeof(high_mark)), EPERM);
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	puts("PASS: existing SO_MARK privilege unchanged");
}

static void check_ipv4(int map, int fd)
{
	struct sockaddr_in dst = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(dst);
	struct result r;
	struct sock_filter insns[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_PROTOCOL),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IP, 0, 3),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_MARK),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, high_mark, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, UINT32_MAX),
		BPF_STMT(BPF_RET | BPF_K, 0)
	};
	struct sock_fprog classic = { .len = NR(insns), .filter = insns };
	int rx, tx;

	rx = socket(AF_INET, SOCK_DGRAM, 0);
	tx = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(rx >= 0 && tx >= 0 && bind(rx, (struct sockaddr *)&dst, len) == 0);
	CHECK(getsockname(rx, (struct sockaddr *)&dst, &len) == 0);
	CHECK(connect(tx, (struct sockaddr *)&dst, len) == 0);
	attach(rx, fd);
	map_result(map, 1);
	exchange(rx, tx);
	r = map_result(map, 0);
	CHECK(r.protocol == htons(ETH_P_IP) && r.length == sizeof(payload) + 8);
	CHECK(r.mark == 0);
	puts("PASS: IPv4 eBPF protocol uses network order, zero extension and original skb len");

	check_mark_write_permission(tx);
	CHECK(setsockopt(tx, SOL_SOCKET, SO_MARK, &high_mark, sizeof(high_mark)) == 0);
	map_result(map, 1);
	exchange(rx, tx);
	r = map_result(map, 0);
	CHECK(r.mark == high_mark && r.protocol == htons(ETH_P_IP) &&
	      r.length == sizeof(payload) + 8);
	puts("PASS: IPv4 eBPF packet mark preserves all 32 bits and zero extends");

	CHECK(setsockopt(rx, SOL_SOCKET, SO_ATTACH_FILTER, &classic, sizeof(classic)) == 0);
	exchange(rx, tx);
	CHECK(close(tx) == 0 && close(rx) == 0);
	puts("PASS: classic SKF_AD_PROTOCOL and SKF_AD_MARK unchanged");
}

static void check_unix(int map, int fd)
{
	struct result r;
	int us[2];

	CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, us) == 0);
	attach(us[0], fd);
	map_result(map, 1);
	exchange(us[0], us[1]);
	r = map_result(map, 0);
	CHECK(r.protocol == 0 && r.mark == 0 && r.length == sizeof(payload));
	CHECK(close(us[1]) == 0 && close(us[0]) == 0);
	puts("PASS: UNIX datagram has no network protocol and preserves skb len");
}

int main(void)
{
	const int proto = offsetof(struct __sk_buff, protocol);
	const int mark = offsetof(struct __sk_buff, mark);
	const struct bpf_insn p = INS(BPF_LDX | BPF_W | BPF_MEM, 6, 1, proto, 0);
	const struct bpf_insn m = INS(BPF_LDX | BPF_W | BPF_MEM, 8, 1, mark, 0);
	int map, fd;

	CHECK(proto == 16 && mark == 8);
	map = make_map();
	CHECK(map >= 0);
	fd = load(map, p, m);
	CHECK(fd >= 0);
	EXPECT_ERR(load(map, (struct bpf_insn)INS(BPF_LDX | BPF_H | BPF_MEM, 6, 1, proto, 0), m),
		   EACCES);
	EXPECT_ERR(load(map, (struct bpf_insn)INS(BPF_ST | BPF_W | BPF_MEM, 1, 0, proto, 0), m),
		   EACCES);
	EXPECT_ERR(load(map, p, (struct bpf_insn)INS(BPF_LDX | BPF_H | BPF_MEM, 8, 1, mark, 0)),
		   EACCES);
	EXPECT_ERR(load(map, p, (struct bpf_insn)INS(BPF_ST | BPF_W | BPF_MEM, 1, 0, mark, 0)),
		   EACCES);
	EXPECT_ERR(load(map, p, (struct bpf_insn)INS(BPF_LDX | BPF_W | BPF_MEM, 8, 1,
						   offsetof(struct __sk_buff, pkt_type), 0)),
		   EACCES);
	check_ipv4(map, fd);
	check_unix(map, fd);
	CHECK(close(fd) == 0 && close(map) == 0);
	puts("PASS: exact read-only skb mark");
	return 0;
}
