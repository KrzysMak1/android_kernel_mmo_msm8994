/* SPDX-License-Identifier: GPL-2.0 */
/* Check possible-CPU array layout and CPU-local interpreter access. */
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
#define INS(c,d,s,o,i) { .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) }

struct slot {
	uint32_t verdict;
	uint8_t extra;
	uint8_t padding[3];
};

struct pair {
	int rx, tx;
	struct sockaddr_in addr;
};

static char tmp[] = "/tmp/talkman-percpu-XXXXXX";
static char pin[128];
static int clean_tmp, mounted;
static int cpus[CPU_SETSIZE];

static void cleanup(void)
{
	if (mounted)
		umount(tmp);
	if (clean_tmp)
		rmdir(tmp);
}

static int possible_cpus(void)
{
	char line[256], *s = line, *end;
	int n = 0;
	FILE *f = fopen("/sys/devices/system/cpu/possible", "r");

	CHECK(f != NULL);
	CHECK(fgets(line, sizeof(line), f) == line && fclose(f) == 0);
	for (;;) {
		long lo = strtol(s, &end, 10), hi;

		CHECK(end != s && lo >= 0 && lo < CPU_SETSIZE);
		s = end;
		hi = lo;
		if (*s == '-') {
			s++;
			hi = strtol(s, &end, 10);
			CHECK(end != s && hi >= lo && hi < CPU_SETSIZE);
			s = end;
		}
		for (; lo <= hi; lo++) {
			CHECK(n < CPU_SETSIZE && (!n || lo > cpus[n - 1]));
			cpus[n++] = lo;
		}
		if (*s != ',')
			break;
		s++;
	}
	CHECK(*s == '\n' || *s == '\0');
	return n;
}

static int cmd(enum bpf_cmd op, union bpf_attr *a)
{
	return syscall(__NR_bpf, op, a, sizeof(*a));
}

static int obj(enum bpf_cmd op, int fd, uint32_t flags)
{
	union bpf_attr a = {};

	a.pathname = PTR(pin);
	a.bpf_fd = fd;
	a.file_flags = flags;
	return cmd(op, &a);
}

static int make_map(uint32_t key, uint32_t value, uint32_t entries)
{
	union bpf_attr a = {};

	a.map_type = BPF_MAP_TYPE_PERCPU_ARRAY;
	a.key_size = key;
	a.value_size = value;
	a.max_entries = entries;
	return cmd(BPF_MAP_CREATE, &a);
}

static int elem(int fd, enum bpf_cmd op, const uint32_t *key, void *val, uint64_t flags)
{
	union bpf_attr a = {};

	a.map_fd = fd;
	a.key = PTR(key);
	a.value = PTR(val);
	a.flags = flags;
	return cmd(op, &a);
}

static int load(int map)
{
	const struct bpf_insn insns[] = {
		INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -4, 0),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem),
		INS(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1, 0),
		INS(BPF_LDX | BPF_W | BPF_MEM, 0, 0, 0, 0),
		INS(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
	};
	union bpf_attr a = {};

	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = sizeof(insns) / sizeof(insns[0]);
	a.insns = PTR(insns);
	a.license = PTR("GPL");
	return cmd(BPF_PROG_LOAD, &a);
}

static int load_writer(int map)
{
	const struct bpf_insn insns[] = {
		INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -4, 0),
		INS(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0),
		INS(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -16),
		INS(BPF_ST | BPF_W | BPF_MEM, 10, 0, -16, 77),
		INS(BPF_ST | BPF_B | BPF_MEM, 10, 0, -12, 91),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, BPF_EXIST),
		INS(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_update_elem),
		INS(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, -1),
		INS(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
	};
	union bpf_attr a = {};

	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = sizeof(insns) / sizeof(insns[0]);
	a.insns = PTR(insns);
	a.license = PTR("GPL");
	return cmd(BPF_PROG_LOAD, &a);
}

static struct pair open_pair(void)
{
	struct pair p = {
		.rx = socket(AF_INET, SOCK_DGRAM, 0),
		.tx = socket(AF_INET, SOCK_DGRAM, 0),
		.addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) }
	};
	socklen_t len = sizeof(p.addr);

	CHECK(p.rx >= 0 && p.tx >= 0);
	CHECK(bind(p.rx, (struct sockaddr *)&p.addr, len) == 0);
	CHECK(getsockname(p.rx, (struct sockaddr *)&p.addr, &len) == 0);
	return p;
}

static void packet(struct pair *p, int delivered)
{
	const char payload[] = "talkman-percpu";
	char result[sizeof(payload)] = {0};
	struct pollfd f = { .fd = p->rx, .events = POLLIN };

	CHECK(sendto(p->tx, payload, sizeof(payload), 0,
	     (struct sockaddr *)&p->addr, sizeof(p->addr)) == sizeof(payload));
	CHECK(poll(&f, 1, delivered ? 1500 : 150) == delivered);
	if (delivered) {
		CHECK(recv(p->rx, result, sizeof(result), 0) == sizeof(result));
		CHECK(memcmp(payload, result, sizeof(result)) == 0);
	}
}

static void check_packet_slots(int map, struct slot *values, struct slot *out, int n)
{
	struct pair p = open_pair();
	int fd = load(map), seen = 0, invert, i, j;
	cpu_set_t allowed, selected;
	uint32_t key = 0;

	CHECK(fd >= 0);
	CHECK(setsockopt(p.rx, SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)) == 0);
	CHECK(close(fd) == 0);
	CHECK(sched_getaffinity(0, sizeof(allowed), &allowed) == 0);
	for (invert = 0; invert < 2; invert++) {
		for (i = 0; i < n; i++)
			values[i].verdict = (i % 2 == invert) ? UINT32_MAX : 0;
		CHECK(elem(map, BPF_MAP_UPDATE_ELEM, &key, values, BPF_EXIST) == 0);
		for (i = 0; i < n; i++) {
			if (!CPU_ISSET(cpus[i], &allowed))
				continue;
			CPU_ZERO(&selected);
			CPU_SET(cpus[i], &selected);
			CHECK(sched_setaffinity(0, sizeof(selected), &selected) == 0);
			packet(&p, values[i].verdict != 0);
			printf("PASS: packet cpu=%d slot=%d %s\n", cpus[i], i,
			       values[i].verdict == 0 ? "drop" : "accept");
			seen++;
		}
	}
	CHECK(seen >= 2);
	fd = load_writer(map);
	CHECK(fd >= 0);
	CHECK(setsockopt(p.rx, SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)) == 0);
	CHECK(close(fd) == 0);
	memset(values, 0, sizeof(*values) * n);
	for (i = 0; i < n; i++) {
		if (!CPU_ISSET(cpus[i], &allowed))
			continue;
		CPU_ZERO(&selected);
		CPU_SET(cpus[i], &selected);
		CHECK(sched_setaffinity(0, sizeof(selected), &selected) == 0);
		CHECK(elem(map, BPF_MAP_UPDATE_ELEM, &key, values, BPF_EXIST) == 0);
		packet(&p, 1);
		CHECK(elem(map, BPF_MAP_LOOKUP_ELEM, &key, out, 0) == 0);
		for (j = 0; j < n; j++)
			CHECK(out[j].verdict == (j == i ? 77 : 0) &&
			      out[j].extra == (j == i ? 91 : 0));
		printf("PASS: helper update cpu=%d slot=%d\n", cpus[i], i);
	}
	CHECK(sched_setaffinity(0, sizeof(allowed), &allowed) == 0);
	CHECK(close(p.rx) == 0 && close(p.tx) == 0);
	printf("PASS: packet CPUs tested=%d possible slots=%d\n", seen / 2, n);
}

static void check_info(int fd)
{
	struct bpf_map_info info = {0};
	union bpf_attr a = {};

	a.info.bpf_fd = fd;
	a.info.info = PTR(&info);
	a.info.info_len = sizeof(info);
	CHECK(cmd(BPF_OBJ_GET_INFO_BY_FD, &a) == 0);
	CHECK(info.type == BPF_MAP_TYPE_PERCPU_ARRAY && info.key_size == 4 &&
	      info.value_size == 5 && info.max_entries == 2 && !info.map_flags);
}

static void check_vectors(int fd, struct slot *in, struct slot *out, int n)
{
	uint32_t key = 0, next = 99, invalid = 2;
	int i;

	CHECK(elem(fd, BPF_MAP_GET_NEXT_KEY, NULL, &next, 0) == 0 && next == 0);
	CHECK(elem(fd, BPF_MAP_GET_NEXT_KEY, &key, &next, 0) == 0 && next == 1);
	EXPECT_ERR(elem(fd, BPF_MAP_GET_NEXT_KEY, &next, &key, 0), ENOENT);
	EXPECT_ERR(elem(fd, BPF_MAP_DELETE_ELEM, &key, NULL, 0), EINVAL);
	EXPECT_ERR(elem(fd, BPF_MAP_LOOKUP_ELEM, &invalid, out, 0), ENOENT);
	EXPECT_ERR(elem(fd, BPF_MAP_UPDATE_ELEM, &invalid, in, BPF_ANY), E2BIG);

	memset(out, 0xa5, sizeof(*out) * n);
	CHECK(elem(fd, BPF_MAP_LOOKUP_ELEM, &key, out, 0) == 0);
	for (i = 0; i < n; i++) {
		const struct slot zero = {0};
		CHECK(memcmp(&out[i], &zero, sizeof(zero)) == 0);
	}
	memset(in, 0x7d, sizeof(*in) * n);
	for (i = 0; i < n; i++) {
		in[i].verdict = 200 + i;
		in[i].extra = 10 + i;
	}
	EXPECT_ERR(elem(fd, BPF_MAP_UPDATE_ELEM, &key, in, BPF_NOEXIST), EEXIST);
	CHECK(elem(fd, BPF_MAP_UPDATE_ELEM, &key, in, BPF_ANY) == 0);
	CHECK(elem(fd, BPF_MAP_LOOKUP_ELEM, &key, out, 0) == 0);
	for (i = 0; i < n; i++) {
		CHECK(out[i].verdict == in[i].verdict && out[i].extra == in[i].extra);
		CHECK(!out[i].padding[0] && !out[i].padding[1] && !out[i].padding[2]);
	}
	printf("PASS: userspace stride=8 logical=5 possible slots=%d\n", n);
}

int main(void)
{
	int fd, ro, n = possible_cpus();
	uint32_t key = 0;
	struct slot *in, *out;

	CHECK(atexit(cleanup) == 0);
	CHECK(n >= 1 && sizeof(*in) == 8 && BPF_MAP_TYPE_PERCPU_ARRAY == 6);
	EXPECT_ERR(make_map(8, 5, 2), EINVAL);
	EXPECT_ERR(make_map(4, 4096, 16384), E2BIG);
	if (n > 1)
		/* Fits the ordinary 1 MiB check, but not the per-CPU backing cap. */
		EXPECT_ERR(make_map(4, 4096, 200), E2BIG);
	fd = make_map(4, 5, 2);
	CHECK(fd >= 0);
	check_info(fd);
	in = calloc(n, sizeof(*in));
	out = calloc(n, sizeof(*out));
	CHECK(in && out);
	check_vectors(fd, in, out, n);

	CHECK(mkdtemp(tmp) != NULL);
	clean_tmp = 1;
	CHECK(mount("bpf", tmp, "bpf", 0, NULL) == 0);
	mounted = 1;
	CHECK(snprintf(pin, sizeof(pin), "%s/map", tmp) < (int)sizeof(pin));
	CHECK(obj(BPF_OBJ_PIN, fd, 0) == 0);
	ro = obj(BPF_OBJ_GET, 0, BPF_F_RDONLY);
	CHECK(ro >= 0);
	check_info(ro);
	CHECK(elem(ro, BPF_MAP_LOOKUP_ELEM, &key, out, 0) == 0);
	EXPECT_ERR(elem(ro, BPF_MAP_UPDATE_ELEM, &key, in, BPF_ANY), EPERM);
	EXPECT_ERR(load(ro), EPERM);
	CHECK(close(ro) == 0 && unlink(pin) == 0);
	check_packet_slots(fd, in, out, n);
	CHECK(close(fd) == 0);
	free(in);
	free(out);
	puts("PASS: percpu array");
	return 0;
}
