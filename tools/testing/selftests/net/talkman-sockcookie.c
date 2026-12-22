/* SPDX-License-Identifier: GPL-2.0 */
/* Generic QEMU only. All sockets belong to this isolated fixture. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <net/if.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SO_COOKIE
#define SO_COOKIE 57
#endif
#if defined(__aarch64__)
#define ABI "ARM64"
#elif defined(__arm__)
#define ABI "ARM32"
#else
#error ARM fixture
#endif

static int fail(const char *where)
{
	fprintf(stderr, "VMTEST RESULT FAIL SOCOOKIE " ABI " %s: %s\n",
		where, errno ? strerror(errno) : "mismatch");
	return 1;
}

static int cookie(int fd, uint64_t *value)
{
	socklen_t len = sizeof(*value);
	if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, value, &len) < 0)
		return -1;
	if (len != sizeof(*value) || !*value) {
		errno = EIO;
		return -1;
	}
	return 0;
}

static int wait_status(pid_t p)
{
	int status;
	pid_t ret;
	do {
		ret = waitpid(p, &status, 0);
	} while (ret < 0 && errno == EINTR);
	return ret == p && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

struct first_cookie {
	pthread_barrier_t *barrier;
	int fd;
	int ok;
	uint64_t val;
};

static void *read_first(void *arg)
{
	struct first_cookie *f = arg;
	int rc = pthread_barrier_wait(f->barrier);
	f->ok = (rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD) &&
		cookie(f->fd, &f->val) == 0;
	return NULL;
}

static int compare_owned_diag(int conn, uint64_t expected)
{
	struct sockaddr_in local, peer;
	socklen_t len;
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct timeval timeout = { .tv_sec = 2 };
	struct {
		struct nlmsghdr hdr;
		struct inet_diag_req_v2 req;
	} request;
	union {
		struct nlmsghdr align;
		unsigned char data[4096];
	} reply;
	struct nlmsghdr *n;
	int fd, remaining;
	ssize_t ret;

	len = sizeof(local);
	if (getsockname(conn, (struct sockaddr *)&local, &len) < 0 || len != sizeof(local))
		return fail("owned TCP local address");
	len = sizeof(peer);
	if (getpeername(conn, (struct sockaddr *)&peer, &len) < 0 || len != sizeof(peer))
		return fail("owned TCP peer address");
	if (local.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
	    peer.sin_addr.s_addr != htonl(INADDR_LOOPBACK))
		return fail("loopback addresses");

	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
	if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
		return fail("open diag endpoint");
	memset(&request, 0, sizeof(request));
	request.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(request.req));
	request.hdr.nlmsg_type = SOCK_DIAG_BY_FAMILY;
	request.hdr.nlmsg_flags = NLM_F_REQUEST; /* exact one socket: never dump */
	request.hdr.nlmsg_seq = 123;
	request.req.sdiag_family = AF_INET;
	request.req.sdiag_protocol = IPPROTO_TCP;
	request.req.id.idiag_sport = local.sin_port;
	request.req.id.idiag_dport = peer.sin_port;
	request.req.id.idiag_src[0] = local.sin_addr.s_addr;
	request.req.id.idiag_dst[0] = peer.sin_addr.s_addr;
	request.req.id.idiag_cookie[0] = (uint32_t) expected;
	request.req.id.idiag_cookie[1] = (uint32_t) (expected >> 32);
	if (sendto(fd, &request, request.hdr.nlmsg_len, 0,
		   (struct sockaddr *)&kernel, sizeof(kernel)) != (ssize_t)request.hdr.nlmsg_len)
		return fail("diag exact own request");
	ret = recv(fd, reply.data, sizeof(reply.data), 0);
	close(fd);
	if (ret < 0)
		return fail("diag exact own reply");
	remaining = (int)ret;
	for (n = &reply.align; NLMSG_OK(n, remaining); n = NLMSG_NEXT(n, remaining)) {
		const struct inet_diag_msg *m;
		uint64_t v;
		if (n->nlmsg_seq != request.hdr.nlmsg_seq)
			continue;
		if (n->nlmsg_type == NLMSG_ERROR &&
		    n->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
			const struct nlmsgerr *e = NLMSG_DATA(n);
			errno = e->error < 0 ? -e->error : EPROTO;
			return fail("diag rejected exact returned cookie");
		}
		if (n->nlmsg_type != SOCK_DIAG_BY_FAMILY ||
		    n->nlmsg_len < NLMSG_LENGTH(sizeof(*m)))
			continue;
		m = NLMSG_DATA(n);
		v = m->id.idiag_cookie[0] | ((uint64_t)m->id.idiag_cookie[1] << 32);
		if (m->idiag_family != AF_INET || m->id.idiag_sport != local.sin_port ||
		    m->id.idiag_dport != peer.sin_port ||
		    m->id.idiag_src[0] != local.sin_addr.s_addr ||
		    m->id.idiag_dst[0] != peer.sin_addr.s_addr || v != expected)
			return fail("owned tuple or returned diag cookie mismatch");
		return 0;
	}
	return fail("missing exact DIAG reply");
}

static int tcp_child(void)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(addr);
	uint64_t listener_id, inherited, child_id;
	int listenfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	int client, rc;
	pid_t child;
	if (listenfd < 0 || bind(listenfd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    listen(listenfd, 1) < 0 || getsockname(listenfd, (struct sockaddr *)&addr, &len) < 0 ||
	    cookie(listenfd, &listener_id) < 0)
		return fail("create own listener");
	child = fork();
	if (child < 0)
		return fail("fork listener consumer");
	if (!child) {
		int accepted;
		if (cookie(listenfd, &inherited) < 0 || inherited != listener_id)
			_exit(fail("inherited listener identity"));
		accepted = accept4(listenfd, NULL, NULL, SOCK_CLOEXEC);
		if (accepted < 0 || cookie(accepted, &child_id) < 0 || child_id == listener_id)
			_exit(fail("accepted socket must have its own identity"));
		rc = compare_owned_diag(accepted, child_id);
		close(accepted);
		close(listenfd);
		_exit(rc);
	}
	client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (client < 0 || connect(client, (struct sockaddr *)&addr, sizeof(addr)) < 0)
		return fail("own loopback connection");
	rc = wait_status(child);
	close(client);
	close(listenfd);
	return rc ? fail("accepted child and exact diag") : 0;
}

static int run(void)
{
	uint64_t first, distinct, reopened;
	int fd, dupped, other, repeated, expect_off = access("/expect-off", F_OK) == 0;
	pthread_barrier_t barrier;
	pthread_t a, b;
	struct first_cookie x = { 0 }, y = { 0 };

	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return fail("open valid own UDP socket");
	if (expect_off) {
		if (cookie(fd, &first) == -1 && errno == ENOPROTOOPT) {
			puts("SOCOOKIE " ABI " STOCK OFF PASS");
			close(fd);
			return 0;
		}
		return fail("stock valid SO_COOKIE did not return ENOPROTOOPT");
	}

	dupped = dup(fd);
	if (dupped < 0)
		return fail("dup own descriptor");
	if (pthread_barrier_init(&barrier, NULL, 3))
		return fail("first-reader barrier");
	x.barrier = y.barrier = &barrier;
	x.fd = fd;
	y.fd = dupped;
	if (pthread_create(&a, NULL, read_first, &x) || pthread_create(&b, NULL, read_first, &y))
		return fail("start own concurrent cookie readers");
	(void)pthread_barrier_wait(&barrier);
	if (pthread_join(a, NULL) || pthread_join(b, NULL))
		return fail("join own concurrent cookie readers");
	pthread_barrier_destroy(&barrier);
	if (!x.ok || !y.ok) {
		if (cookie(fd, &first) == -1 && errno == ENOPROTOOPT) {
			puts("SOCOOKIE " ABI " RED ENOPROTOOPT");
			close(dupped);
			close(fd);
			return 2;
		}
		return fail("concurrent first reads");
	}
	if (x.val != y.val || cookie(fd, &first) < 0 || first != x.val)
		return fail("stable dup and repeat identity");
	other = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (other < 0 || cookie(other, &distinct) < 0 || distinct == first)
		return fail("distinct owned sockets");
	close(dupped);
	close(fd);
	repeated = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (repeated < 0 || cookie(repeated, &reopened) < 0 || reopened == first || reopened == distinct)
		return fail("close and fresh socket");
	close(repeated);
	close(other);
	if (tcp_child())
		return 1;
	puts("SOCOOKIE " ABI " GREEN PASS: dup/race/reopen/fork & exact own DIAG");
	return 0;
}

static int enable_test_loopback(void)
{
	struct ifreq ifr;
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	int rc;
	if (fd < 0)
		return -1;
	memset(&ifr, 0, sizeof(ifr));
	memcpy(ifr.ifr_name, "lo", 3);
	rc = ioctl(fd, SIOCGIFFLAGS, &ifr);
	if (rc == 0 && !(ifr.ifr_flags & IFF_UP)) {
		ifr.ifr_flags |= IFF_UP;
		rc = ioctl(fd, SIOCSIFFLAGS, &ifr);
	}
	close(fd);
	return rc;
}

int main(void)
{
	int n, c, fd;
	pid_t child;

	if (getpid() == 1 && fcntl(STDOUT_FILENO, F_GETFD) < 0) {
		fd = open("/dev/kmsg", O_WRONLY);
		if (fd >= 0) {
			dup2(fd, STDOUT_FILENO);
			dup2(fd, STDERR_FILENO);
			if (fd != STDOUT_FILENO && fd != STDERR_FILENO)
				close(fd);
		}
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	if (getpid() != 1)
		return run();
	if (enable_test_loopback() < 0) {
		fail("isolated QEMU loopback");
		goto park;
	}
	n = run();
	if (n == 1)
		goto park;
	child = fork();
	if (child < 0) {
		fail("start compat binary");
		goto park;
	}
	if (!child) {
		execl("/arm-client", "arm-client", (char *)NULL);
		_exit(fail("exec compat binary"));
	}
	c = wait_status(child);
	if (c == n && c == 2)
		puts("SOCOOKIE ABI PAIR RED");
	else if (c == n && c == 0)
		puts(access("/expect-off", F_OK) == 0 ? "SOCOOKIE ABI PAIR STOCK OFF PASS" :
			"SOCOOKIE ABI PAIR GREEN PASS");
	else
		fail("ABI pair mismatch");
park:
	for (;;)
		pause();
}
