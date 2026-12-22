/* SPDX-License-Identifier: GPL-2.0 */
/* Aborted TCP connections must tell the peer, leak nothing and survive
 * routes that go away at the same time. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NL_SOCK_DESTROY 21
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%s)\n", \
	__FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)

union addr {
	struct sockaddr sa;
	struct sockaddr_in in;
	struct sockaddr_in6 in6;
};

static void loopback(union addr *a, int family)
{
	memset(a, 0, sizeof(*a));
	a->sa.sa_family = family;
	if (family == AF_INET)
		a->in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	else
		a->in6.sin6_addr = in6addr_loopback;
}

static int listener(union addr *a, socklen_t *len)
{
	int fd = socket(a->sa.sa_family, SOCK_STREAM, 0), one = 1;

	CHECK(fd >= 0);
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	*len = a->sa.sa_family == AF_INET ? sizeof(a->in) : sizeof(a->in6);
	CHECK(bind(fd, &a->sa, *len) == 0 && listen(fd, 64) == 0);
	CHECK(getsockname(fd, &a->sa, len) == 0);
	return fd;
}

static void pair(int lfd, const union addr *a, socklen_t len, int *c, int *s)
{
	*c = socket(a->sa.sa_family, SOCK_STREAM, 0);
	CHECK(*c >= 0 && connect(*c, &a->sa, len) == 0);
	*s = accept(lfd, NULL, NULL);
	CHECK(*s >= 0);
}

static void expect_reset(int fd)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };
	char c;

	CHECK(poll(&p, 1, 2000) == 1);
	CHECK(read(fd, &c, 1) == -1 && errno == ECONNRESET);
}

/* What netd does when a network goes away. */
static int destroy(int fd)
{
	struct {
		struct nlmsghdr h;
		struct inet_diag_req_v2 r;
	} req = { .h = { .nlmsg_len = sizeof(req), .nlmsg_type = NL_SOCK_DESTROY,
			 .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK } };
	struct {
		struct nlmsghdr h;
		struct nlmsgerr e;
		char pad[256];
	} ack;
	union addr l, r;
	socklen_t len = sizeof(l);
	int nl;

	CHECK(getsockname(fd, &l.sa, &len) == 0);
	len = sizeof(r);
	CHECK(getpeername(fd, &r.sa, &len) == 0);
	req.r.sdiag_family = l.sa.sa_family;
	req.r.sdiag_protocol = IPPROTO_TCP;
	req.r.idiag_states = -1;
	req.r.id.idiag_cookie[0] = req.r.id.idiag_cookie[1] = INET_DIAG_NOCOOKIE;
	if (l.sa.sa_family == AF_INET) {
		req.r.id.idiag_sport = l.in.sin_port;
		req.r.id.idiag_dport = r.in.sin_port;
		req.r.id.idiag_src[0] = l.in.sin_addr.s_addr;
		req.r.id.idiag_dst[0] = r.in.sin_addr.s_addr;
	} else {
		req.r.id.idiag_sport = l.in6.sin6_port;
		req.r.id.idiag_dport = r.in6.sin6_port;
		memcpy(req.r.id.idiag_src, &l.in6.sin6_addr, 16);
		memcpy(req.r.id.idiag_dst, &r.in6.sin6_addr, 16);
	}
	nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
	CHECK(nl >= 0 && send(nl, &req, sizeof(req), 0) == sizeof(req));
	CHECK(recv(nl, &ack, sizeof(ack), 0) > 0 && ack.h.nlmsg_type == NLMSG_ERROR);
	close(nl);
	return ack.e.error;
}

static long slab_kb(void)
{
	char line[128];
	long v = -1;
	FILE *f = fopen("/proc/meminfo", "r");

	CHECK(f);
	while (fgets(line, sizeof(line), f))
		if (sscanf(line, "Slab: %ld", &v) == 1)
			break;
	fclose(f);
	CHECK(v > 0);
	return v;
}

static void linger_close(int fd)
{
	struct linger l = { .l_onoff = 1, .l_linger = 0 };

	CHECK(setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof(l)) == 0 && close(fd) == 0);
}

static void basic(int family)
{
	union addr a;
	socklen_t len;
	int lfd, c, s, i;
	long before, after;
	char ch;

	loopback(&a, family);
	lfd = listener(&a, &len);
	pair(lfd, &a, len, &c, &s);
	linger_close(c);
	expect_reset(s);
	close(s);

	pair(lfd, &a, len, &c, &s);
	CHECK(destroy(c) == 0);
	CHECK(read(c, &ch, 1) == -1 && errno == ECONNABORTED);
	expect_reset(s);
	close(c);
	close(s);

	for (i = 0, before = 0; i < 4200; i++) {
		if (i == 200)
			before = slab_kb();
		pair(lfd, &a, len, &c, &s);
		linger_close(c);
		close(s);
	}
	usleep(300000);
	after = slab_kb();
	printf("INFO: IPv%d slab %ld -> %ld kB after 4000 aborts\n",
	       family == AF_INET ? 4 : 6, before, after);
	/* A lost buffer costs more than 0.5 kB, 2 MB in total. */
	CHECK(after - before < 1500);
	close(lfd);
}

/* Change addresses and flush routes while connections carry data and abort. */
static void churn(int family)
{
	time_t end = time(NULL) + 4;
	pid_t kids[3];
	int i, st;

	for (i = 0; i < 3; i++) {
		kids[i] = fork();
		CHECK(kids[i] >= 0);
		if (kids[i])
			continue;
		if (i == 2) {
			struct ifreq q;
			int fd = socket(AF_INET, SOCK_DGRAM, 0);
			int fl = open("/proc/sys/net/ipv4/route/flush", O_WRONLY);
			unsigned int n = 0;

			while (time(NULL) < end) {
				memset(&q, 0, sizeof(q));
				strcpy(q.ifr_name, "lo:1");
				q.ifr_addr.sa_family = AF_INET;
				((struct sockaddr_in *)&q.ifr_addr)->sin_addr.s_addr =
					n++ & 1 ? htonl(0x0a000001) : 0;
				ioctl(fd, SIOCSIFADDR, &q);
				if (fl >= 0)
					(void)!write(fl, "1", 1);
			}
			_exit(0);
		} else {
			union addr a;
			socklen_t len;
			char buf[512] = "";
			int lfd, c, s, j;

			loopback(&a, family);
			lfd = listener(&a, &len);
			while (time(NULL) < end) {
				pair(lfd, &a, len, &c, &s);
				for (j = 0; j < 8; j++) {
					CHECK(write(c, buf, sizeof(buf)) == sizeof(buf));
					CHECK(recv(s, buf, sizeof(buf), MSG_WAITALL) == sizeof(buf));
					CHECK(write(s, buf, 1) == 1 && read(c, buf, 1) == 1);
				}
				if (i)
					CHECK(destroy(c) == 0);
				linger_close(c);
				expect_reset(s);
				close(s);
			}
			_exit(0);
		}
	}
	for (i = 0; i < 3; i++)
		CHECK(waitpid(kids[i], &st, 0) == kids[i] && st == 0);
}

int main(void)
{
	int fd;

	basic(AF_INET);
	churn(AF_INET);
	fd = socket(AF_INET6, SOCK_STREAM, 0);
	if (fd >= 0) {
		close(fd);
		basic(AF_INET6);
		churn(AF_INET6);
	}
	puts("PASS: TCP abort");
	return 0;
}
