/* SPDX-License-Identifier: GPL-2.0 */
/* Freezing against mappings and batches, plus the ring buffer data path. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_bpf
#if defined(__aarch64__)
#define __NR_bpf 280
#else
#define __NR_bpf 386
#endif
#endif
#ifndef SO_ATTACH_BPF
#define SO_ATTACH_BPF 50
#endif
#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define EXPECT_ERR(x, e) CHECK((x) == -1 && errno == (e))
#define INS(c, d, s, o, i) { .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) }

static int cmd(int op, union bpf_attr *a)
{
	return syscall(__NR_bpf, op, a, sizeof(*a));
}

static int make_map(uint32_t type, uint32_t key, uint32_t val, uint32_t max, uint32_t flags)
{
	union bpf_attr a = {};

	a.map_type = type;
	a.key_size = key;
	a.value_size = val;
	a.max_entries = max;
	a.map_flags = flags;
	return cmd(BPF_MAP_CREATE, &a);
}

static int put(int fd, uint32_t key, uint64_t val)
{
	union bpf_attr a = {};

	a.map_fd = fd;
	a.key = PTR(&key);
	a.value = PTR(&val);
	return cmd(BPF_MAP_UPDATE_ELEM, &a);
}

static int freeze(int fd)
{
	union bpf_attr a = {};

	a.map_fd = fd;
	return cmd(BPF_MAP_FREEZE, &a);
}

static void mappings(void)
{
	size_t pg = sysconf(_SC_PAGESIZE);
	uint64_t *p, *r;
	pid_t child;
	int fd, st;

	fd = make_map(BPF_MAP_TYPE_ARRAY, 4, 8, 2 * pg / 8, BPF_F_MMAPABLE);
	CHECK(fd >= 0);
	p = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(p != MAP_FAILED);
	CHECK(put(fd, 3, 77) == 0 && p[3] == 77);
	EXPECT_ERR(freeze(fd), EBUSY);
	/* A copy in a child and a split each hold their own count. */
	child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(p[3] == 77 ? 0 : 1);
	CHECK(waitpid(child, &st, 0) == child && st == 0);
	EXPECT_ERR(freeze(fd), EBUSY);
	CHECK(munmap(p, pg) == 0);
	EXPECT_ERR(freeze(fd), EBUSY);
	/* Read protection does not give up the right to write again. */
	CHECK(mprotect((char *)p + pg, pg, PROT_READ) == 0);
	EXPECT_ERR(freeze(fd), EBUSY);
	CHECK(munmap((char *)p + pg, pg) == 0);
	CHECK(freeze(fd) == 0);
	EXPECT_ERR(put(fd, 3, 78), EPERM);
	CHECK(mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED &&
	      errno == EPERM);
	r = mmap(NULL, pg, PROT_READ, MAP_SHARED, fd, 0);
	CHECK(r != MAP_FAILED && r[3] == 77);
	EXPECT_ERR(mprotect(r, pg, PROT_READ | PROT_WRITE), EACCES);
	CHECK(munmap(r, pg) == 0 && close(fd) == 0);
	puts("PASS: freeze against mappings");
}

static int batch(int op, int fd, uint32_t *keys, uint64_t *vals, uint32_t *count)
{
	union bpf_attr a = {};
	uint32_t out = 0;
	int ret;

	a.batch.map_fd = fd;
	a.batch.out_batch = PTR(&out);
	a.batch.keys = PTR(keys);
	a.batch.values = PTR(vals);
	a.batch.count = *count;
	ret = cmd(op, &a);
	*count = a.batch.count;
	return ret;
}

static void batches(void)
{
	uint32_t keys[16], n = 16, i, sum = 0;
	uint64_t vals[16];
	int fd = make_map(BPF_MAP_TYPE_HASH, 4, 8, 8, 0), ret;

	CHECK(fd >= 0);
	for (i = 1; i <= 4; i++)
		CHECK(put(fd, i, i * 10) == 0);
	ret = batch(BPF_MAP_LOOKUP_BATCH, fd, keys, vals, &n);
	CHECK((ret == 0 || errno == ENOENT) && n == 4);
	for (i = 0; i < n; i++) {
		CHECK(vals[i] == keys[i] * 10);
		sum += keys[i];
	}
	CHECK(sum == 10);
	CHECK(freeze(fd) == 0);
	n = 16;
	EXPECT_ERR(batch(BPF_MAP_LOOKUP_AND_DELETE_BATCH, fd, keys, vals, &n), EPERM);
	n = 16;
	ret = batch(BPF_MAP_LOOKUP_BATCH, fd, keys, vals, &n);
	CHECK((ret == 0 || errno == ENOENT) && n == 4);
	CHECK(close(fd) == 0);

	fd = make_map(BPF_MAP_TYPE_HASH, 4, 8, 8, 0);
	CHECK(fd >= 0 && put(fd, 5, 50) == 0);
	n = 16;
	ret = batch(BPF_MAP_LOOKUP_AND_DELETE_BATCH, fd, keys, vals, &n);
	CHECK((ret == 0 || errno == ENOENT) && n == 1 && keys[0] == 5 && vals[0] == 50);
	n = 16;
	ret = batch(BPF_MAP_LOOKUP_BATCH, fd, keys, vals, &n);
	CHECK((ret == 0 || errno == ENOENT) && n == 0);
	CHECK(freeze(fd) == 0 && close(fd) == 0);
	puts("PASS: batch operations and freeze");
}

static void ring(void)
{
	size_t pg = sysconf(_SC_PAGESIZE);
	int fd = make_map(BPF_MAP_TYPE_RINGBUF, 0, 0, pg, 0), prog, rx, tx;
	struct bpf_insn insns[] = {
		INS(BPF_ST | BPF_DW | BPF_MEM, 10, 0, -8, 0x1234567),
		INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, fd),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -8),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 3, 0, 0, 8),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, 0),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_ringbuf_output),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
		INS(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
	};
	struct sockaddr_in dst = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(dst);
	struct pollfd f = { .fd = fd, .events = POLLIN };
	volatile unsigned long *cons, *prod;
	volatile uint32_t *hdr;
	union bpf_attr a = {};
	char log[4096] = "";
	int i;

	CHECK(fd >= 0);
	cons = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(cons != MAP_FAILED);
	CHECK(mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, pg) == MAP_FAILED);
	/* The data pages are mapped twice in a row. */
	prod = mmap(NULL, 3 * pg, PROT_READ, MAP_SHARED, fd, pg);
	CHECK(prod != MAP_FAILED);
	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = sizeof(insns) / sizeof(insns[0]);
	a.insns = PTR(insns);
	a.license = PTR("GPL");
	a.log_buf = PTR(log);
	a.log_size = sizeof(log);
	a.log_level = 1;
	prog = cmd(BPF_PROG_LOAD, &a);
	if (prog < 0)
		fprintf(stderr, "%s\n", log);
	CHECK(prog >= 0);
	rx = socket(AF_INET, SOCK_DGRAM, 0);
	tx = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(rx >= 0 && tx >= 0 && bind(rx, (void *)&dst, len) == 0);
	CHECK(getsockname(rx, (void *)&dst, &len) == 0);
	CHECK(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof(prog)) == 0);
	CHECK(poll(&f, 1, 0) == 0);
	/* 16 bytes per record: go around the 4 KiB ring more than once. */
	for (i = 0; i < 600; i++) {
		CHECK(sendto(tx, "x", 1, 0, (void *)&dst, len) == 1);
		CHECK(poll(&f, 1, 1000) == 1);
		CHECK(*prod == (i + 1) * 16UL);
		hdr = (void *)((char *)prod + pg + (*cons & (pg - 1)));
		CHECK(hdr[0] == 8 && hdr[2] == 0x1234567);
		__atomic_store_n(cons, *cons + 16, __ATOMIC_RELEASE);
	}
	CHECK(poll(&f, 1, 0) == 0);
	CHECK(close(rx) == 0 && close(tx) == 0 && close(prog) == 0 && close(fd) == 0);
	puts("PASS: ring buffer output, mapping and poll");
}

int main(void)
{
	mappings();
	batches();
	ring();
	return 0;
}
