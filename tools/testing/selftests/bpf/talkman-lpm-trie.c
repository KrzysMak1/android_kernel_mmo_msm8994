/* SPDX-License-Identifier: GPL-2.0 */
/* Check longest-prefix maps with private, synthetic keys and sockets. */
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

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define EXPECT_ERR(x, e) CHECK((x) == -1 && errno == (e))
#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define NR(a) (sizeof(a) / sizeof((a)[0]))
#define INS(c,d,s,o,i) { .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) }

/* Deliberately awkward data size: the returned u64 map value must align. */
struct key5 {
	uint32_t prefixlen;
	uint8_t data[5];
} __attribute__((packed));

static const struct key5 k0 = {0, {0}};
static const struct key5 k1 = {1, {0x80}};
static const struct key5 k16 = {16, {0xc0, 0xa8}};
static const struct key5 a17 = {17, {0xc0, 0xa8}};
static const struct key5 b17 = {17, {0xc0, 0xa8, 0x80}};
static const struct key5 a40 = {40, {0xc0, 0xa8, 0x02, 0x55, 1}};
static const struct key5 b40 = {40, {0xc0, 0xa8, 0x82, 0x55, 2}};
static const struct key5 other = {40, {0x40, 0xa8, 0x02, 0x55, 3}};

static char tmp[] = "/tmp/talkman-lpm-XXXXXX";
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

static int make_map(enum bpf_map_type type, uint32_t key, uint32_t val,
		    uint32_t max, uint32_t flags)
{
	union bpf_attr a = {};

	a.map_type = type;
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

static int put(int fd, const struct key5 *key, uint64_t val, uint64_t flags)
{
	return elem(fd, BPF_MAP_UPDATE_ELEM, key, &val, flags);
}

static uint64_t get(int fd, const struct key5 *key)
{
	uint64_t val = 0;

	CHECK(elem(fd, BPF_MAP_LOOKUP_ELEM, key, &val, 0) == 0);
	return val;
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
	CHECK(info.type == BPF_MAP_TYPE_LPM_TRIE && info.key_size == key &&
	      info.value_size == value && info.max_entries == capacity);
	CHECK(info.map_flags == BPF_F_NO_PREALLOC);
}

static void check_legacy_array(void)
{
	union bpf_attr a = {};
	int fd;

	a.map_type = BPF_MAP_TYPE_ARRAY;
	a.key_size = sizeof(uint32_t);
	a.value_size = sizeof(uint32_t);
	a.max_entries = 1;
	fd = syscall(__NR_bpf, BPF_MAP_CREATE, &a, 16);
	CHECK(fd >= 0 && close(fd) == 0);
}

static void android_shape(void)
{
	struct {
		uint32_t prefixlen;
		uint8_t data[24];
	} key = {192, {0x01, 0x02, 0x03, 0x04}};
	uint8_t value = 1, got = 0;
	int fd;

	CHECK(sizeof(key) == 28);
	fd = make_map(BPF_MAP_TYPE_LPM_TRIE, sizeof(key), 1, 1000, BPF_F_NO_PREALLOC);
	CHECK(fd >= 0);
	check_info(fd, 28, 1, 1000);
	CHECK(elem(fd, BPF_MAP_UPDATE_ELEM, &key, &value, BPF_ANY) == 0);
	CHECK(elem(fd, BPF_MAP_LOOKUP_ELEM, &key, &got, 0) == 0 && got == value);
	CHECK(close(fd) == 0);
	puts("PASS: LPM Android-size map shape");
}

static void check_order(int fd)
{
	const struct key5 *order[] = { &a17, &b17, &k16, &k1, &k0 };
	struct key5 next, prev;
	size_t i;

	for (i = 0; i < NR(order); i++) {
		CHECK(elem(fd, BPF_MAP_GET_NEXT_KEY, i ? &prev : NULL, &next, 0) == 0);
		CHECK(memcmp(&next, order[i], sizeof(next)) == 0);
		prev = next;
	}
	EXPECT_ERR(elem(fd, BPF_MAP_GET_NEXT_KEY, &prev, &next, 0), ENOENT);
	CHECK(elem(fd, BPF_MAP_GET_NEXT_KEY, &other, &next, 0) == 0);
	CHECK(memcmp(&next, &a17, sizeof(next)) == 0);
}

static void check_prefixes(int fd)
{
	struct key5 same_prefix = {17, {0xc0, 0xa8, 0x55, 0x24, 0x7f}};
	struct key5 bad = {41, {0}};

	CHECK(put(fd, &k0, 10, BPF_ANY) == 0);
	CHECK(put(fd, &a17, 33, BPF_ANY) == 0);
	CHECK(put(fd, &k1, 11, BPF_ANY) == 0);
	CHECK(put(fd, &b17, 44, BPF_ANY) == 0); /* Creates an intermediate branch. */
	CHECK(put(fd, &k16, 22, BPF_NOEXIST) == 0); /* Gives that branch a value. */
	CHECK(get(fd, &other) == 10 && get(fd, &k16) == 22);
	CHECK(get(fd, &a40) == 33 && get(fd, &b40) == 44);
	CHECK(get(fd, &k1) == 11);
	check_order(fd);

	EXPECT_ERR(put(fd, &a40, 9, BPF_ANY), ENOSPC);
	EXPECT_ERR(put(fd, &a40, 9, BPF_EXIST), ENOENT);
	EXPECT_ERR(put(fd, &same_prefix, 9, BPF_NOEXIST), EEXIST);
	EXPECT_ERR(put(fd, &bad, 9, BPF_ANY), EINVAL);
	EXPECT_ERR(put(fd, &k16, 9, 3), EINVAL);
	CHECK(put(fd, &same_prefix, 55, BPF_EXIST) == 0); /* Update at capacity. */
	CHECK(get(fd, &a40) == 55 && get(fd, &b40) == 44);

	EXPECT_ERR(elem(fd, BPF_MAP_DELETE_ELEM, &a40, NULL, 0), ENOENT);
	CHECK(elem(fd, BPF_MAP_DELETE_ELEM, &k16, NULL, 0) == 0);
	CHECK(get(fd, &k16) == 11 && get(fd, &a40) == 55 && get(fd, &b40) == 44);
	CHECK(elem(fd, BPF_MAP_DELETE_ELEM, &a17, NULL, 0) == 0);
	CHECK(get(fd, &a40) == 11 && get(fd, &b40) == 44);
	CHECK(elem(fd, BPF_MAP_DELETE_ELEM, &b17, NULL, 0) == 0);
	CHECK(get(fd, &b40) == 11 && get(fd, &other) == 10);
	puts("PASS: LPM precedence/flags/delete/postorder");
}

static void check_replacements(int fd)
{
	pid_t child;
	int i, status;
	uint64_t val;

	CHECK(put(fd, &a40, 501, BPF_ANY) == 0);
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		for (i = 0; i < 2048; i++) {
			int err = put(fd, &a40, 501 + (i % 2), BPF_EXIST);

			/* Budget may temporarily be charged to retired versions. */
			CHECK(err == 0 || (err == -1 && errno == ENOMEM));
		}
		_exit(0);
	}
	for (i = 0; i < 2048; i++) {
		val = get(fd, &a40);
		CHECK(val == 501 || val == 502);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	puts("PASS: LPM concurrent lookup/replacement");
}

static int load(int map)
{
	uint32_t word;
	struct bpf_insn insns[] = {
		INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -16),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -16, 40),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -12, 0),
		INS(BPF_ST | BPF_B | BPF_MEM, 10, 0, -8, 1),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem),
		INS(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1, 0),
		INS(BPF_LDX | BPF_DW | BPF_MEM, 0, 0, 0, 0),
		INS(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
	};
	union bpf_attr a = {};

	memcpy(&word, a40.data, sizeof(word));
	insns[5].imm = word;
	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = NR(insns);
	a.insns = PTR(insns);
	a.license = PTR("GPL");
	return cmd(BPF_PROG_LOAD, &a);
}

static void check_filter(int map)
{
	const char payload[] = "talkman-lpm";
	char output[sizeof(payload)] = {0};
	struct sockaddr_in dst = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(dst);
	int rx, tx, fd;
	struct pollfd f = { .events = POLLIN };

	rx = socket(AF_INET, SOCK_DGRAM, 0);
	tx = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(rx >= 0 && tx >= 0);
	CHECK(bind(rx, (struct sockaddr *)&dst, len) == 0);
	CHECK(getsockname(rx, (struct sockaddr *)&dst, &len) == 0);
	fd = load(map);
	CHECK(fd >= 0 && setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)) == 0);
	CHECK(close(fd) == 0);
	f.fd = rx;

	CHECK(put(map, &a40, 0, BPF_EXIST) == 0);
	CHECK(sendto(tx, payload, sizeof(payload), 0, (struct sockaddr *)&dst,
		     sizeof(dst)) == sizeof(payload));
	CHECK(poll(&f, 1, 150) == 0);
	CHECK(put(map, &a40, UINT64_MAX, BPF_EXIST) == 0);
	CHECK(sendto(tx, payload, sizeof(payload), 0, (struct sockaddr *)&dst,
		     sizeof(dst)) == sizeof(payload));
	CHECK(poll(&f, 1, 1500) == 1);
	CHECK(recv(rx, output, sizeof(output), 0) == sizeof(output));
	CHECK(memcmp(output, payload, sizeof(output)) == 0);
	CHECK(close(rx) == 0 && close(tx) == 0);
	puts("PASS: LPM aligned 64-bit value in verified socket program");
}

int main(void)
{
	uint32_t flags = BPF_F_NO_PREALLOC;
	int fd, ro;

	CHECK(atexit(cleanup) == 0);
	CHECK(BPF_MAP_TYPE_LPM_TRIE == 11 && sizeof(struct key5) == 9);
	EXPECT_ERR(make_map(BPF_MAP_TYPE_LPM_TRIE, 9, 8, 5, 0), EINVAL);
	EXPECT_ERR(make_map(BPF_MAP_TYPE_LPM_TRIE, 9, 8, 5, flags | (1U << 31)), EINVAL);
	EXPECT_ERR(make_map(BPF_MAP_TYPE_ARRAY, 4, 8, 5, flags), EINVAL);
	EXPECT_ERR(make_map(BPF_MAP_TYPE_LPM_TRIE, 4, 8, 5, flags), EINVAL);
	EXPECT_ERR(make_map(BPF_MAP_TYPE_LPM_TRIE, 9, 4096, 1U << 21, flags), E2BIG);
	EXPECT_ERR(make_map(BPF_MAP_TYPE_LPM_TRIE, 5, 1, UINT32_MAX, flags), E2BIG);

	check_legacy_array();
	android_shape();
	fd = make_map(BPF_MAP_TYPE_LPM_TRIE, sizeof(struct key5), sizeof(uint64_t), 5, flags);
	CHECK(fd >= 0);
	check_info(fd, 9, 8, 5);
	check_prefixes(fd);
	check_replacements(fd);
	check_filter(fd);

	CHECK(mkdtemp(tmp) != NULL);
	clean_tmp = 1;
	CHECK(mount("bpf", tmp, "bpf", 0, NULL) == 0);
	mounted = 1;
	CHECK(snprintf(pin, sizeof(pin), "%s/map", tmp) < (int)sizeof(pin));
	CHECK(obj(BPF_OBJ_PIN, fd, 0) == 0);
	ro = obj(BPF_OBJ_GET, 0, BPF_F_RDONLY);
	CHECK(ro >= 0 && (fcntl(ro, F_GETFL) & O_ACCMODE) == O_RDONLY);
	CHECK(get(ro, &a40) == UINT64_MAX);
	EXPECT_ERR(put(ro, &a40, 0, BPF_ANY), EPERM);
	EXPECT_ERR(load(ro), EPERM);
	check_info(ro, 9, 8, 5);
	CHECK(close(ro) == 0 && unlink(pin) == 0 && close(fd) == 0);
	puts("PASS: LPM trie");
	return 0;
}
