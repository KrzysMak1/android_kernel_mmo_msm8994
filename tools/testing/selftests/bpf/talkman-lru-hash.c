/* SPDX-License-Identifier: GPL-2.0 */
/* Check the global LRU map ABI using private keys and loopback sockets. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <poll.h>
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
#define LRU_HASH 9
#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define NR(a) (sizeof(a) / sizeof((a)[0]))
#define INS(c,d,s,o,i) { .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) }
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define EXPECT_ERR(x, e) CHECK((x) == -1 && errno == (e))

struct key {
	uint32_t src, dst, result;
};

static const struct key k1 = {1, 0, 0}, k2 = {2, 0, 0};
static const struct key k3 = {3, 0, 0}, k4 = {4, 0, 0};
static const struct key k5 = {5, 0, 0}, k6 = {6, 0, 0};
static char tmp[] = "/tmp/talkman-lru-XXXXXX";
static char pin[128];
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

static int make_map(uint32_t key, uint32_t val, uint32_t max, uint32_t flags)
{
	union bpf_attr a = {};

	a.map_type = LRU_HASH;
	a.key_size = key;
	a.value_size = val;
	a.max_entries = max;
	a.map_flags = flags;
	return cmd(BPF_MAP_CREATE, &a);
}

static int elem(int fd, enum bpf_cmd op, const void *key, void *val, uint64_t flags)
{
	union bpf_attr a = {};

	a.map_fd = fd;
	a.key = PTR(key);
	a.value = PTR(val);
	a.flags = flags;
	return cmd(op, &a);
}

static int put(int fd, const struct key *key, uint64_t val, uint64_t flags)
{
	return elem(fd, BPF_MAP_UPDATE_ELEM, key, &val, flags);
}

static uint64_t get(int fd, const struct key *key)
{
	uint64_t val = 0;

	CHECK(elem(fd, BPF_MAP_LOOKUP_ELEM, key, &val, 0) == 0);
	return val;
}

static void missing(int fd, const struct key *key)
{
	uint64_t val;

	EXPECT_ERR(elem(fd, BPF_MAP_LOOKUP_ELEM, key, &val, 0), ENOENT);
}

static int obj(enum bpf_cmd op, int fd, uint32_t flags)
{
	union bpf_attr a = {};

	a.pathname = PTR(pin);
	a.bpf_fd = fd;
	a.file_flags = flags;
	return cmd(op, &a);
}

static void check_info(int fd, uint32_t key, uint32_t value, uint32_t capacity)
{
	struct bpf_map_info info = {0};
	union bpf_attr a = {};

	a.info.bpf_fd = fd;
	a.info.info = PTR(&info);
	a.info.info_len = sizeof(info);
	CHECK(cmd(BPF_OBJ_GET_INFO_BY_FD, &a) == 0);
	CHECK(info.id && info.type == LRU_HASH && info.key_size == key &&
	      info.value_size == value && info.max_entries == capacity);
	CHECK(info.map_flags == 0);
}

static void check_shapes(void)
{
	uint32_t key = 123, val = 456, out;
	int fd;

	fd = make_map(4, 4, 100, 0);
	CHECK(fd >= 0);
	check_info(fd, 4, 4, 100);
	CHECK(elem(fd, BPF_MAP_UPDATE_ELEM, &key, &val, BPF_ANY) == 0);
	CHECK(elem(fd, BPF_MAP_LOOKUP_ELEM, &key, &out, 0) == 0 && out == val);
	CHECK(close(fd) == 0);

	fd = make_map(12, 8, 100, 0);
	CHECK(fd >= 0);
	check_info(fd, 12, 8, 100);
	CHECK(put(fd, &k1, 0x1234567887654321ULL, BPF_NOEXIST) == 0);
	CHECK(get(fd, &k1) == 0x1234567887654321ULL && close(fd) == 0);

	EXPECT_ERR(make_map(12, 8, 100, 1U << 0), EINVAL);
	EXPECT_ERR(make_map(12, 8, 100, 1U << 1), EINVAL);
	EXPECT_ERR(make_map(12, 8, 100, 1U << 31), EINVAL);
	EXPECT_ERR(make_map(0, 8, 100, 0), EINVAL);
	EXPECT_ERR(make_map(12, 0, 100, 0), EINVAL);
	EXPECT_ERR(make_map(12, 8, 0, 0), EINVAL);
	EXPECT_ERR(make_map(12, 8, 0xffffffffU, 0), E2BIG);
	EXPECT_ERR(make_map(12, 4096, 1U << 21, 0), E2BIG);
	puts("PASS: LRU Android map shapes and strict bounded attrs");
}

static int load(int map)
{
	struct bpf_insn insns[] = {
		INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -16),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -16, 2),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -12, 0),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -8, 0),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem),
		INS(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, 0),
		INS(BPF_ST | BPF_DW | BPF_MEM, 0, 0, 0, -1),
		INS(BPF_LDX | BPF_DW | BPF_MEM, 0, 0, 0, 0),
		INS(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
	};
	union bpf_attr a = {};

	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = NR(insns);
	a.insns = PTR(insns);
	a.license = PTR("GPL");
	return cmd(BPF_PROG_LOAD, &a);
}

static void run_program(int fd)
{
	const char payload[] = "talkman-lru";
	char output[sizeof(payload)] = {0};
	struct sockaddr_in dst = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(dst);
	struct pollfd f = { .events = POLLIN };
	int rx, tx;

	rx = socket(AF_INET, SOCK_DGRAM, 0);
	tx = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(rx >= 0 && tx >= 0);
	CHECK(bind(rx, (struct sockaddr *)&dst, len) == 0);
	CHECK(getsockname(rx, (struct sockaddr *)&dst, &len) == 0);
	CHECK(fd >= 0 && setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)) == 0);
	CHECK(close(fd) == 0);
	f.fd = rx;
	CHECK(sendto(tx, payload, sizeof(payload), 0, (struct sockaddr *)&dst,
		     sizeof(dst)) == sizeof(payload));
	CHECK(poll(&f, 1, 1500) == 1);
	CHECK(recv(rx, output, sizeof(output), 0) == sizeof(output));
	CHECK(memcmp(output, payload, sizeof(output)) == 0);
	CHECK(close(rx) == 0 && close(tx) == 0);
}

static void check_lru(int fd)
{
	struct key next, prev;
	unsigned int i, seen = 0;

	CHECK(put(fd, &k1, 11, BPF_ANY) == 0);
	CHECK(put(fd, &k2, 22, BPF_ANY) == 0);
	CHECK(put(fd, &k3, 33, BPF_ANY) == 0);
	CHECK(get(fd, &k1) == 11); /* userspace lookup does not refresh LRU */
	EXPECT_ERR(put(fd, &k3, 31, BPF_NOEXIST), EEXIST);
	EXPECT_ERR(put(fd, &k4, 41, BPF_EXIST), ENOENT);
	EXPECT_ERR(put(fd, &k4, 41, 3), EINVAL);
	CHECK(get(fd, &k1) == 11 && get(fd, &k2) == 22 && get(fd, &k3) == 33);
	CHECK(put(fd, &k4, 44, BPF_NOEXIST) == 0);
	missing(fd, &k1);

	/* Oldest k2 is accessed and updated in place by the socket helper. */
	run_program(load(fd));
	CHECK(get(fd, &k2) == UINT64_MAX);
	CHECK(put(fd, &k5, 55, BPF_ANY) == 0);
	missing(fd, &k3);
	CHECK(get(fd, &k2) == UINT64_MAX && get(fd, &k4) == 44 && get(fd, &k5) == 55);

	/* A replacement refreshes k4 and never consumes active capacity. */
	CHECK(put(fd, &k4, 46, BPF_EXIST) == 0);
	CHECK(put(fd, &k6, 66, BPF_ANY) == 0);
	missing(fd, &k2);

	for (i = 0; i < 3; i++) {
		CHECK(elem(fd, BPF_MAP_GET_NEXT_KEY, i ? &prev : NULL, &next, 0) == 0);
		CHECK(next.src >= 4 && next.src <= 6 && !next.dst && !next.result);
		seen |= 1U << next.src;
		prev = next;
	}
	CHECK(seen == ((1U << 4) | (1U << 5) | (1U << 6)));
	EXPECT_ERR(elem(fd, BPF_MAP_GET_NEXT_KEY, &prev, &next, 0), ENOENT);
	CHECK(elem(fd, BPF_MAP_DELETE_ELEM, &k5, NULL, 0) == 0);
	EXPECT_ERR(elem(fd, BPF_MAP_DELETE_ELEM, &k5, NULL, 0), ENOENT);
	CHECK(get(fd, &k4) == 46 && get(fd, &k6) == 66);
	puts("PASS: real LRU eviction and helper recency, user lookup only observes");
}

static void check_pressure(void)
{
	int fd = make_map(sizeof(struct key), sizeof(uint64_t), 1, 0);
	int status, i;
	pid_t child;

	CHECK(fd >= 0 && put(fd, &k1, 100, BPF_ANY) == 0);
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		int successes = 0;
		for (i = 0; i < 4096; i++) {
			int err = put(fd, &k1, 100 + (i % 2), BPF_EXIST);

			if (err == 0)
				successes++;
			else
				CHECK(err == -1 && errno == ENOMEM);
		}
		CHECK(successes > 0);
		_exit(0);
	}
	for (i = 0; i < 4096; i++) {
		uint64_t v = get(fd, &k1);
		CHECK(v == 100 || v == 101);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(close(fd) == 0);
	puts("PASS: LRU bounded replacement with concurrent readers");
}

/* 64 successful replacements inside one read-side critical section
 * consume all the spare slots of a capacity-one table, deterministically.
 */
static void check_reserve(void)
{
	struct bpf_insn insns[1024];
	union bpf_attr a = {};
	int fd = make_map(sizeof(struct key), sizeof(uint64_t), 1, 0);
	int n = 0, i;

#define ADD(c,d,s,o,v) (insns[n++] = (struct bpf_insn)INS(c,d,s,o,v))
#define UPDATE(flag) do { \
	ADD(BPF_ALU64 | BPF_MOV | BPF_X, 1, 6, 0, 0); \
	ADD(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0); \
	ADD(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -16); \
	ADD(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0); \
	ADD(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -24); \
	ADD(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, (flag)); \
	ADD(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_update_elem); \
} while (0)
#define EXPECT(ret) do { \
	ADD(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, (ret)); \
	ADD(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0); \
	ADD(BPF_JMP | BPF_EXIT, 0, 0, 0, 0); \
} while (0)

	CHECK(fd >= 0 && put(fd, &k1, 100, BPF_ANY) == 0);
	ADD(BPF_LD | BPF_DW | BPF_IMM, 6, BPF_PSEUDO_MAP_FD, 0, fd);
	ADD(0, 0, 0, 0, 0);
	ADD(BPF_ST | BPF_W | BPF_MEM, 10, 0, -16, 1);
	ADD(BPF_ST | BPF_W | BPF_MEM, 10, 0, -12, 0);
	ADD(BPF_ST | BPF_W | BPF_MEM, 10, 0, -8, 0);
	ADD(BPF_ST | BPF_DW | BPF_MEM, 10, 0, -24, 101);
	for (i = 0; i < 64; i++) {
		UPDATE(BPF_EXIST);
		EXPECT(0);
	}
	ADD(BPF_ST | BPF_W | BPF_MEM, 10, 0, -16, 2);
	UPDATE(BPF_NOEXIST);
	EXPECT(-ENOMEM);
	ADD(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, -1);
	ADD(BPF_JMP | BPF_EXIT, 0, 0, 0, 0);

#undef EXPECT
#undef UPDATE
#undef ADD

	CHECK((unsigned int)n < NR(insns));
	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = n;
	a.insns = PTR(insns);
	a.license = PTR("GPL");
	run_program(cmd(BPF_PROG_LOAD, &a));
	CHECK(get(fd, &k1) == 101);
	missing(fd, &k2);
	CHECK(close(fd) == 0);
	puts("PASS: LRU reserve exhaustion preserves the last live entry");
}

static void check_cap(void)
{
	int status;
	pid_t child = fork();

	CHECK(child >= 0);
	if (!child) {
		CHECK(setgid(65534) == 0 && setuid(65534) == 0);
		EXPECT_ERR(make_map(12, 8, 100, 0), EPERM);
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	puts("PASS: LRU is not available without the existing capability");
}

static void check_restricted(int fd)
{
	int ro, wo;

	CHECK(atexit(cleanup) == 0 && mkdtemp(tmp) != NULL);
	clean_tmp = 1;
	CHECK(mount("bpf", tmp, "bpf", 0, NULL) == 0);
	mounted = 1;
	CHECK(snprintf(pin, sizeof(pin), "%s/map", tmp) < (int)sizeof(pin));
	CHECK(obj(BPF_OBJ_PIN, fd, 0) == 0);
	ro = obj(BPF_OBJ_GET, 0, BPF_F_RDONLY);
	wo = obj(BPF_OBJ_GET, 0, BPF_F_WRONLY);
	CHECK(ro >= 0 && wo >= 0);
	CHECK(get(ro, &k4) == 46);
	EXPECT_ERR(put(ro, &k4, 0, BPF_ANY), EPERM);
	EXPECT_ERR(load(ro), EPERM);
	{
		uint64_t v;
		EXPECT_ERR(elem(wo, BPF_MAP_LOOKUP_ELEM, &k4, &v, 0), EPERM);
	}
	check_info(ro, 12, 8, 3);
	CHECK(close(wo) == 0 && close(ro) == 0 && unlink(pin) == 0);
	puts("PASS: LRU metadata preserves existing FD and verifier restrictions");
}

int main(void)
{
	int fd = make_map(sizeof(struct key), sizeof(uint64_t), 3, 0);

	CHECK(fd >= 0);
	check_shapes();
	check_lru(fd);
	check_pressure();
	check_reserve();
	check_cap();
	check_restricted(fd);
	CHECK(close(fd) == 0);
	puts("PASS: global LRU hash");
	return 0;
}
