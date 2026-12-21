/* SPDX-License-Identifier: GPL-2.0 */
/* Exercise the experimental ABI using only private UDP loopback sockets. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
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

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define NR(a) (sizeof(a) / sizeof((a)[0]))
#define INS(c,d,s,o,i) { .code=(c), .dst_reg=(d), .src_reg=(s), .off=(o), .imm=(i) }

static int bpf_cmd(enum bpf_cmd cmd, union bpf_attr *a)
{
	return syscall(__NR_bpf, cmd, a, sizeof(*a));
}

static int new_map(enum bpf_map_type type)
{
	union bpf_attr a = {};

	a.map_type = type;
	a.key_size = sizeof(uint32_t);
	a.value_size = sizeof(uint32_t);
	a.max_entries = 2;
	return bpf_cmd(BPF_MAP_CREATE, &a);
}

static int map_op(int fd, enum bpf_cmd cmd, const uint32_t *key, uint32_t *value)
{
	union bpf_attr a = {};

	a.map_fd = fd;
	a.key = PTR(key);
	a.value = PTR(value);
	return bpf_cmd(cmd, &a);
}

static int load(const struct bpf_insn *insns, int n)
{
	union bpf_attr a = {};

	a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	a.insn_cnt = n;
	a.insns = PTR(insns);
	a.license = PTR("GPL");
	return bpf_cmd(BPF_PROG_LOAD, &a);
}

struct pair {
	int rx, tx;
	struct sockaddr_in addr;
};

static struct pair open_pair(void)
{
	struct pair p = {
		.rx=socket(AF_INET, SOCK_DGRAM, 0), .tx=socket(AF_INET, SOCK_DGRAM, 0),
		.addr={ .sin_family=AF_INET, .sin_addr.s_addr=htonl(INADDR_LOOPBACK) }
	};
	socklen_t len = sizeof(p.addr);

	CHECK(p.rx >= 0 && p.tx >= 0);
	CHECK(bind(p.rx, (struct sockaddr *)&p.addr, len) == 0);
	CHECK(getsockname(p.rx, (struct sockaddr *)&p.addr, &len) == 0);
	return p;
}

static void packet(struct pair *p, int delivered)
{
	const char payload[] = "talkman-bpf";
	char result[sizeof(payload)] = {0};
	struct pollfd f = { .fd=p->rx, .events=POLLIN };

	CHECK(sendto(p->tx, payload, sizeof(payload), 0,
	     (struct sockaddr *)&p->addr, sizeof(p->addr)) == sizeof(payload));
	CHECK(poll(&f, 1, delivered ? 1500 : 200) == delivered);
	if (delivered) {
		CHECK(recv(p->rx, result, sizeof(result), 0) == sizeof(result));
		CHECK(memcmp(payload, result, sizeof(result)) == 0);
	}
}

static void classic(struct pair *p)
{
	struct sock_filter drop[] = { BPF_STMT(BPF_RET | BPF_K, 0) };
	struct sock_fprog fp = { .len=NR(drop), .filter=drop };
	int val = 0;

	packet(p, 1);
	CHECK(setsockopt(p->rx, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof(fp)) == 0);
	packet(p, 0);
	CHECK(setsockopt(p->rx, SOL_SOCKET, SO_DETACH_FILTER, &val, sizeof(val)) == 0);
	packet(p, 1);
}

static void maps(int fd, int hash)
{
	uint32_t key=0, val=42, got=0, next=99;

	CHECK(map_op(fd, BPF_MAP_UPDATE_ELEM, &key, &val) == 0);
	CHECK(map_op(fd, BPF_MAP_GET_NEXT_KEY, NULL, &next) == 0 && next == key);
	CHECK(map_op(fd, BPF_MAP_LOOKUP_ELEM, &key, &got) == 0 && got == val);
	if (hash) {
		CHECK(map_op(fd, BPF_MAP_DELETE_ELEM, &key, NULL) == 0);
		CHECK(map_op(fd, BPF_MAP_LOOKUP_ELEM, &key, &got) == -1 && errno == ENOENT);
	}
}

static void positive(struct pair *p)
{
	uint32_t key=0, val=0;
	int hash=new_map(BPF_MAP_TYPE_HASH), array=new_map(BPF_MAP_TYPE_ARRAY), prog;
	int valopt=0;
	struct bpf_insn map_filter[] = {
		INS(BPF_LD|BPF_DW|BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, array),
		INS(0, 0, 0, 0, 0),
		INS(BPF_ALU64|BPF_MOV|BPF_X, 2, 10, 0, 0),
		INS(BPF_ALU64|BPF_ADD|BPF_K, 2, 0, 0, -4),
		INS(BPF_ST|BPF_W|BPF_MEM, 10, 0, -4, 0),
		INS(BPF_JMP|BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem),
		INS(BPF_JMP|BPF_JEQ|BPF_K, 0, 0, 1, 0),
		INS(BPF_LDX|BPF_W|BPF_MEM, 0, 0, 0, 0),
		INS(BPF_JMP|BPF_EXIT, 0, 0, 0, 0)
	};
	const struct bpf_insn accept_len[] = {
		INS(BPF_LDX|BPF_W|BPF_MEM, 0, 1, offsetof(struct __sk_buff, len), 0),
		INS(BPF_JMP|BPF_EXIT, 0, 0, 0, 0)
	};
	const struct bpf_insn invalid[] = {
		INS(BPF_JMP|BPF_EXIT, 0, 0, 0, 0) /* No return value */
	};

	CHECK(hash >= 0 && array >= 0);
	maps(hash, 1); maps(array, 0);
	CHECK(close(hash) == 0);
	CHECK(load(invalid, NR(invalid)) == -1 && errno == EACCES);
	CHECK(map_op(array, BPF_MAP_UPDATE_ELEM, &key, &val) == 0);
	prog = load(map_filter, NR(map_filter)); CHECK(prog >= 0);
	CHECK(setsockopt(p->rx, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof(prog)) == 0);
	CHECK(close(prog) == 0); /* attachment holds program; program holds map */
	packet(p, 0);
	val = UINT32_MAX;
	CHECK(map_op(array, BPF_MAP_UPDATE_ELEM, &key, &val) == 0);
	CHECK(close(array) == 0);
	packet(p, 1);
	prog = load(accept_len, NR(accept_len)); CHECK(prog >= 0);
	CHECK(setsockopt(p->rx, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof(prog)) == 0);
	CHECK(close(prog) == 0);
	packet(p, 1);
	CHECK(setsockopt(p->rx, SOL_SOCKET, SO_DETACH_FILTER, &valopt, sizeof(valopt)) == 0);
}

static int obj(enum bpf_cmd cmd, const char *path, int fd)
{
	union bpf_attr a = {};

	a.pathname = PTR(path);
	a.bpf_fd = fd;
	return bpf_cmd(cmd, &a);
}

/* Only clean up pins in the private directory made by this process. */
static char testdir[PATH_MAX], mpath[PATH_MAX], ppath[PATH_MAX];

static void cleanup_pins(void)
{
	if (ppath[0])
		unlink(ppath);
	if (mpath[0])
		unlink(mpath);
	if (testdir[0])
		rmdir(testdir);
}

static void denied_by_mode(const char *path)
{
	struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct caps[2] = {};
	int status;
	pid_t child;

	/* Preserve the parent's credentials. The child only drops effective
	 * DAC override capabilities it may have inherited; never acquire any.
	 */
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		if (syscall(SYS_capget, &h, caps) ||
		    !(caps[0].effective & (1U << CAP_SYS_ADMIN)))
			_exit(1);
		caps[0].effective &= ~((1U << CAP_DAC_OVERRIDE) |
				     (1U << CAP_DAC_READ_SEARCH));
		if (syscall(SYS_capset, &h, caps))
			_exit(1);
		_exit(obj(BPF_OBJ_GET, path, 0) == -1 && errno == EACCES ? 0 : 1);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void pinning(const char *mount)
{
	const struct bpf_insn pass[] = {
		INS(BPF_ALU64|BPF_MOV|BPF_K, 0, 0, 0, -1),
		INS(BPF_JMP|BPF_EXIT, 0, 0, 0, 0)
	};
	struct statfs fs;
	struct pair p;
	uint32_t key = 0, val = 123, got = 0;
	char dir[PATH_MAX];
	int m, prog, m2, p2, n;

	CHECK(statfs(mount, &fs) == 0);
	CHECK((unsigned long)(unsigned int)fs.f_type == BPF_FS_MAGIC);
	n = snprintf(dir, sizeof(dir), "%s/talkman_XXXXXX", mount);
	CHECK(n > 0 && (size_t)n < sizeof(dir) && mkdtemp(dir));
	strcpy(testdir, dir);
	CHECK(atexit(cleanup_pins) == 0);
	n = snprintf(mpath, sizeof(mpath), "%s/map", dir);
	CHECK(n > 0 && (size_t)n < sizeof(mpath));
	n = snprintf(ppath, sizeof(ppath), "%s/prog", dir);
	CHECK(n > 0 && (size_t)n < sizeof(ppath));

	m = new_map(BPF_MAP_TYPE_ARRAY);
	CHECK(m >= 0 && map_op(m, BPF_MAP_UPDATE_ELEM, &key, &val) == 0);
	prog = load(pass, NR(pass));
	CHECK(prog >= 0);
	CHECK(obj(BPF_OBJ_PIN, mpath, m) == 0);
	CHECK(obj(BPF_OBJ_PIN, mpath, m) == -1 && errno == EEXIST);
	CHECK(obj(BPF_OBJ_PIN, ppath, prog) == 0);
	CHECK(close(m) == 0 && close(prog) == 0);
	CHECK(obj(BPF_OBJ_GET, mpath, 1) == -1 && errno == EINVAL);
	CHECK(chmod(mpath, 0400) == 0);
	denied_by_mode(mpath);
	CHECK(chmod(mpath, 0200) == 0);
	denied_by_mode(mpath);
	CHECK(chmod(mpath, 0600) == 0);
	m2 = obj(BPF_OBJ_GET, mpath, 0);
	p2 = obj(BPF_OBJ_GET, ppath, 0);
	CHECK(m2 >= 0 && p2 >= 0);
	CHECK(fcntl(m2, F_GETFD) == FD_CLOEXEC && fcntl(p2, F_GETFD) == FD_CLOEXEC);
	CHECK(unlink(mpath) == 0 && unlink(ppath) == 0);
	CHECK(obj(BPF_OBJ_GET, mpath, 0) == -1 && errno == ENOENT);
	CHECK(map_op(m2, BPF_MAP_LOOKUP_ELEM, &key, &got) == 0 && got == val);
	p = open_pair();
	CHECK(setsockopt(p.rx, SOL_SOCKET, SO_ATTACH_BPF, &p2, sizeof(p2)) == 0);
	CHECK(close(p2) == 0);
	packet(&p, 1);
	CHECK(close(m2) == 0 && close(p.rx) == 0 && close(p.tx) == 0);
	CHECK(rmdir(testdir) == 0);
	testdir[0] = mpath[0] = ppath[0] = 0;
}

int main(int argc, char **argv)
{
	struct pair p;
	int fd=-1;

	if (argc == 3 && !strcmp(argv[1], "bpffs")) {
		pinning(argv[2]);
		puts("PASS: bpffs");
		return 0;
	}
	if (argc != 2 || (strcmp(argv[1], "on") && strcmp(argv[1], "off") &&
			 strcmp(argv[1], "denied") && strcmp(argv[1], "classic"))) {
		fprintf(stderr, "usage: %s on|off|denied|classic | bpffs MOUNT\n", argv[0]);
		return 2;
	}
	p = open_pair();
	classic(&p);
	if (strcmp(argv[1], "on") == 0)
		positive(&p);
	else if (strcmp(argv[1], "off") == 0)
		CHECK(new_map(BPF_MAP_TYPE_HASH) == -1 && errno == ENOSYS);
	else if (strcmp(argv[1], "denied") == 0) {
		CHECK(new_map(BPF_MAP_TYPE_HASH) == -1 && errno == EPERM);
		CHECK(obj(BPF_OBJ_PIN, "/sys/fs/bpf", 0) == -1 && errno == EPERM);
		CHECK(obj(BPF_OBJ_GET, "/sys/fs/bpf", 0) == -1 && errno == EPERM);
		CHECK(setsockopt(p.rx, SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)) == -1 &&
		      errno == EPERM);
	}
	CHECK(close(p.rx) == 0 && close(p.tx) == 0);
	printf("PASS: %s\n", argv[1]);
	return 0;
}