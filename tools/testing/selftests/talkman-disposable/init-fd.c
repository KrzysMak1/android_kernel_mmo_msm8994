/* GPL-2.0-only. Ordinary fd-based early-init prerequisites in a disposable guest. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/reboot.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static void note(const char *msg)
{
	int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		dprintf(fd, "<5>INITFD %zu-bit %s\n", sizeof(void *)*8, msg);
		close(fd);
	} else {
		dprintf(STDERR_FILENO, "INITFD %zu-bit %s\n", sizeof(void *)*8, msg);
	}
}

static void die(const char *where)
{
	char line[128];
	snprintf(line, sizeof(line), "FAIL %s errno=%d", where, errno);
	note(line);
	_exit(1);
}

static void add(int ep, int fd, unsigned id)
{
	struct epoll_event e;
	memset(&e, 0, sizeof(e));
	e.events = EPOLLIN;
	e.data.u32 = id;
	if (fd < 0 || fcntl(fd, F_GETFD) != FD_CLOEXEC ||
	    epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e))
		die("epoll registration or exact CLOEXEC");
}

static void normal_creds(int fd, pid_t child)
{
	union {
		struct cmsghdr align;
		char storage[CMSG_SPACE(sizeof(struct ucred))];
	} buf;
	struct msghdr m;
	struct iovec iov;
	struct cmsghdr *c;
	struct ucred u;
	char byte = 0;
	memset(&m, 0, sizeof(m));
	iov.iov_base = &byte;
	iov.iov_len = 1;
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	m.msg_control = buf.storage;
	m.msg_controllen = sizeof(buf.storage);
	if (recvmsg(fd, &m, 0) != 1 || byte != 'T' ||
	    (m.msg_flags & (MSG_TRUNC | MSG_CTRUNC)))
		die("seqpacket receive");
	c = CMSG_FIRSTHDR(&m);
	if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_CREDENTIALS ||
	    c->cmsg_len != CMSG_LEN(sizeof(u)))
		die("seqpacket credential header");
	memcpy(&u, CMSG_DATA(c), sizeof(u));
	if (u.pid != child || u.uid != getuid() || u.gid != getgid())
		die("seqpacket ordinary child identity");
}

static void gate(void)
{
	struct itimerspec ts;
	sigset_t mask;
	pid_t child;
	int ep, f[4], pair[2], status, one = 1;
	unsigned seen = 0;
	eventfd_t tick;
	if (sigemptyset(&mask) || sigaddset(&mask, SIGCHLD) ||
	    sigprocmask(SIG_BLOCK, &mask, NULL))
		die("block SIGCHLD");
	ep = epoll_create1(EPOLL_CLOEXEC);
	if (ep < 0 || fcntl(ep, F_GETFD) != FD_CLOEXEC)
		die("create epoll fd");
	f[0] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	f[1] = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
	f[2] = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) ||
	    setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)))
		die("seqpacket pair");
	f[3] = pair[0];
	for (unsigned j = 0; j < 4; ++j)
		add(ep, f[j], j);
	memset(&ts, 0, sizeof(ts));
	ts.it_value.tv_nsec = 50000000L;
	if (timerfd_settime(f[2], 0, &ts, NULL) || eventfd_write(f[0], 7))
		die("arm timer or wake event");
	child = fork();
	if (child < 0)
		die("fork");
	if (!child) {
		close(pair[0]);
		if (write(pair[1], "T", 1) != 1)
			_exit(8);
		_exit(17);
	}
	close(pair[1]);
	for (unsigned retry = 0; retry < 4 && seen != 15; ++retry) {
		struct epoll_event events[4];
		int got = epoll_wait(ep, events, 4, 1500);
		if (got < 1)
			die("epoll deadline");
		for (int k = 0; k < got; ++k) {
			unsigned id = events[k].data.u32;
			if (id > 3 || !(events[k].events & EPOLLIN) || (seen & (1U << id)))
				die("unexpected epoll result");
			if (epoll_ctl(ep, EPOLL_CTL_DEL, f[id], NULL))
				die("unregister processed epoll entry");
			seen |= 1U << id;
			switch (id) {
			case 0:
				if (eventfd_read(f[id], &tick) || tick != 7)
					die("eventfd counter");
				break;
			case 1: {
				struct signalfd_siginfo s;
				if (read(f[id], &s, sizeof(s)) != sizeof(s) ||
				    s.ssi_signo != SIGCHLD || s.ssi_pid != (uint32_t)child ||
				    s.ssi_status != 17)
					die("signalfd owned-child exit");
				break;
			}
			case 2: {
				uint64_t expirations;
				if (read(f[id], &expirations, sizeof(expirations)) != sizeof(expirations) ||
				    expirations != 1)
					die("timerfd monotonic single expiration");
				break;
			}
			case 3:
				normal_creds(f[id], child);
				break;
			}
		}
	}
	if (seen != 15 || waitpid(child, &status, 0) != child ||
	    !WIFEXITED(status) || WEXITSTATUS(status) != 17)
		die("gate completeness or child exit");
	for (unsigned j = 0; j < 4; ++j)
		close(f[j]);
	close(ep);
	if (sigprocmask(SIG_UNBLOCK, &mask, NULL))
		die("restore signal mask");
	note("eventfd/signalfd/timerfd epoll and seqpacket PASS");
}

int main(int argc, char **argv)
{
	struct utsname uts;
	pid_t pid;
	int status;
	if (uname(&uts) || strcmp(uts.release, "3.10.108-qemu-stacked"))
		return 78;
	if (sizeof(void *) == 4) {
		if (argc != 2 || strcmp(argv[1], "initfd-guest"))
			return 78;
		gate();
		return 0;
	}
	if (getpid() != 1)
		return 78;
	gate();
	pid = fork();
	if (pid == 0) {
		execl("/arm-client", "arm-client", "initfd-guest", (char *)NULL);
		die("exec ARM");
	}
	if (pid < 0 || waitpid(pid, &status, 0) != pid ||
	    !WIFEXITED(status) || WEXITSTATUS(status))
		die("ARM client");
	note("RESULT PASS");
	sync();
	reboot(RB_POWER_OFF);
	pause();
	return 0;
}
