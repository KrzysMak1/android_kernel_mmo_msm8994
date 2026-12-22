/* SPDX-License-Identifier: GPL-2.0 */
/* Check program-side read-only arrays without changing syscall permissions. */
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
#define RDONLY_PROG (1U << 7)
#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define NR(a) (sizeof(a) / sizeof((a)[0]))
#define INS(c,d,s,o,i) { .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) }
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define EXPECT_ERR(x, e) CHECK((x) == -1 && errno == (e))

static const struct bpf_insn read_value = INS(BPF_LDX | BPF_DW | BPF_MEM, 0, 7, 0, 0);
static const struct bpf_insn store_imm = INS(BPF_ST | BPF_DW | BPF_MEM, 7, 0, 0, 23);
static const struct bpf_insn store_reg = INS(BPF_STX | BPF_DW | BPF_MEM, 7, 8, 0, 0);
static const struct bpf_insn atomic_add = INS(BPF_STX | BPF_DW | BPF_XADD, 7, 8, 0, 0);

static int cmd(int op, union bpf_attr *a)
{
	return syscall(__NR_bpf, op, a, sizeof(*a));
}

static int make_map(int type, uint32_t flags)
{
	union bpf_attr a = {};

	a.map_type = type;
	a.key_size = sizeof(uint32_t);
	a.value_size = sizeof(uint64_t);
	a.max_entries = 1;
	a.map_flags = flags;
	return cmd(BPF_MAP_CREATE, &a);
}

static int elem(int fd, int op, uint64_t *value)
{
	uint32_t key = 0;
	union bpf_attr a = {};

	a.map_fd = fd;
	a.key = PTR(&key);
	a.value = PTR(value);
	return cmd(op, &a);
}

static void check_info(int fd, uint32_t flags)
{
	struct bpf_map_info info = {0};
	union bpf_attr a = {};

	a.info.bpf_fd = fd;
	a.info.info = PTR(&info);
	a.info.info_len = sizeof(info);
	CHECK(cmd(BPF_OBJ_GET_INFO_BY_FD, &a) == 0);
	CHECK(info.type == BPF_MAP_TYPE_ARRAY && info.map_flags == flags);
}

static uint64_t get(int fd)
{
	uint64_t val;

	CHECK(elem(fd, BPF_MAP_LOOKUP_ELEM, &val) == 0);
	return val;
}

static int put(int fd, uint64_t val)
{
	return elem(fd, BPF_MAP_UPDATE_ELEM, &val);
}

static int load(const struct bpf_insn *insns, size_t count)
{
	union bpf_attr a = {};

	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = count;
	a.insns = PTR(insns);
	a.license = PTR("GPL");
	return cmd(BPF_PROG_LOAD, &a);
}

static int load_direct(int map, struct bpf_insn operation, int reading)
{
	struct bpf_insn insns[] = {
		INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -4, 0),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem),
		INS(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 6, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 6, 0, 0, 0),
		INS(BPF_STX | BPF_DW | BPF_MEM, 10, 6, -16, 0),
		INS(BPF_LDX | BPF_DW | BPF_MEM, 7, 10, -16, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 8, 0, 0, 17),
		operation,
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, -1),
		INS(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
	};

	if (reading)
		insns[12] = (struct bpf_insn)INS(BPF_ALU64 | BPF_MOV | BPF_X, 0, 0, 0, 0);
	return load(insns, NR(insns));
}

static int load_mutation(int map, int helper)
{
	struct bpf_insn insns[] = {
		INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -4, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -16),
		INS(BPF_ST | BPF_DW | BPF_MEM, 10, 0, -16, 181),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, BPF_ANY),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, helper),
		INS(BPF_JMP | BPF_JNE | BPF_K, 0, 0, 1, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, -1),
		INS(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
	};

	return load(insns, NR(insns));
}

static void run(int fd, int should_pass)
{
	struct sockaddr_in dst = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct pollfd p = { .events = POLLIN };
	socklen_t len = sizeof(dst);
	int rx, tx;
	char got;

	CHECK(fd >= 0);
	rx = socket(AF_INET, SOCK_DGRAM, 0);
	tx = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(rx >= 0 && tx >= 0 && bind(rx, (struct sockaddr *)&dst, len) == 0);
	CHECK(getsockname(rx, (struct sockaddr *)&dst, &len) == 0);
	CHECK(connect(tx, (struct sockaddr *)&dst, len) == 0);
	CHECK(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)) == 0);
	CHECK(send(tx, "R", 1, 0) == 1);
	p.fd = rx;
	if (should_pass)
		CHECK(poll(&p, 1, 1500) == 1 && recv(rx, &got, 1, 0) == 1 && got == 'R');
	else
		CHECK(poll(&p, 1, 50) == 0);
	CHECK(close(tx) == 0 && close(rx) == 0);
}

int main(void)
{
	union bpf_attr a = {};
	int fd, ordinary, prog, mutation;

	fd = make_map(BPF_MAP_TYPE_ARRAY, RDONLY_PROG);
	CHECK(fd >= 0);
	check_info(fd, RDONLY_PROG);
	ordinary = make_map(BPF_MAP_TYPE_HASH, RDONLY_PROG);
	CHECK(ordinary >= 0);
	EXPECT_ERR(load_direct(ordinary, store_imm, 0), EACCES);
	EXPECT_ERR(load_mutation(ordinary, BPF_FUNC_map_update_elem), EACCES);
	CHECK(close(ordinary) == 0);
	EXPECT_ERR(make_map(BPF_MAP_TYPE_ARRAY, RDONLY_PROG | (1U << 8)), EINVAL);
	EXPECT_ERR(make_map(BPF_MAP_TYPE_ARRAY, RDONLY_PROG | (1U << 31)), EINVAL);
	CHECK(put(fd, 0) == 0);
	prog = load_direct(fd, read_value, 1);
	run(prog, 0);
	CHECK(put(fd, 100) == 0);
	run(prog, 1);
	puts("PASS: read-only program array permits lookup via a moved and spilled value pointer");

	EXPECT_ERR(load_direct(fd, store_imm, 0), EACCES);
	EXPECT_ERR(load_direct(fd, store_reg, 0), EACCES);
	EXPECT_ERR(load_direct(fd, atomic_add, 0), EACCES);
	EXPECT_ERR(load_mutation(fd, BPF_FUNC_map_update_elem), EACCES);
	EXPECT_ERR(load_mutation(fd, BPF_FUNC_map_delete_elem), EACCES);
	CHECK(get(fd) == 100);
	puts("PASS: read-only program array rejects direct, atomic and helper writes");

	ordinary = make_map(BPF_MAP_TYPE_ARRAY, 0);
	CHECK(ordinary >= 0);
	check_info(ordinary, 0);
	mutation = load_direct(ordinary, store_imm, 0);
	run(mutation, 1);
	CHECK(close(mutation) == 0 && get(ordinary) == 23);
	mutation = load_direct(ordinary, store_reg, 0);
	run(mutation, 1);
	CHECK(close(mutation) == 0 && get(ordinary) == 17);
	mutation = load_direct(ordinary, atomic_add, 0);
	run(mutation, 1);
	CHECK(close(mutation) == 0 && get(ordinary) == 34);
	mutation = load_mutation(ordinary, BPF_FUNC_map_update_elem);
	run(mutation, 1);
	CHECK(close(mutation) == 0 && get(ordinary) == 181);
	/* Array delete remains a runtime error, not a new verifier ban. */
	mutation = load_mutation(ordinary, BPF_FUNC_map_delete_elem);
	CHECK(mutation >= 0 && close(mutation) == 0);
	puts("PASS: ordinary arrays retain established program writes");

	a.map_fd = fd;
	CHECK(cmd(BPF_MAP_FREEZE, &a) == 0);
	EXPECT_ERR(put(fd, 1), EPERM);
	CHECK(get(fd) == 100);
	run(prog, 1);
	CHECK(close(prog) == 0 && close(fd) == 0 && close(ordinary) == 0);
	puts("PASS: independent syscall freeze retains read-only program lookup");
	return 0;
}
