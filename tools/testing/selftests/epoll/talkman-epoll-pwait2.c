/* SPDX-License-Identifier: GPL-2.0-only */
/* Ordinary local eventfd and signal interoperability test for Talkman. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

#define NR_EPOLL_PWAIT2 441
#define KERNEL_SIGSET_BYTES 8
struct timeout64 {
	int64_t sec;
	int64_t nsec;
};
static volatile sig_atomic_t handled;

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "EPOLL2 FAIL:%d: %s (errno=%d)\n", \
		__LINE__, #x, errno); return 1; } } while (0)

static long pwait2(int fd, struct epoll_event *event,
		   const struct timeout64 *timeout, const sigset_t *mask)
{
	return syscall(NR_EPOLL_PWAIT2, fd, event, 1, timeout, mask,
		       KERNEL_SIGSET_BYTES);
}
static int64_t nsec(const struct timespec *v)
{
	return (int64_t)v->tv_sec * 1000000000 + v->tv_nsec;
}
static void handle(int sig)
{
	if (sig == SIGUSR1)
		handled++;
}

int main(void)
{
	struct epoll_event interest = { .events = EPOLLIN,
		.data.u64 = UINT64_C(0x34128765cafebabe) };
	struct epoll_event event = {0};
	struct timeout64 zero = {0, 0}, short_ts = {0, 650000};
	struct timeout64 huge = { INT64_MAX, 999999999 };
	struct timeout64 signal_timeout = { 0, 50000000 };
	struct timeout64 bad;
	struct timespec before, after;
	struct sigaction act = { .sa_flags = 0 };
	sigset_t blocked, empty, current, previous;
	uint64_t word = 1;
	long ret;
	int ep = epoll_create1(EPOLL_CLOEXEC);
	int eq = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);

	CHECK(ep >= 0 && eq >= 0);
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, eq, &interest) == 0);
	CHECK(epoll_wait(ep, &event, 1, 0) == 0);
	CHECK(epoll_pwait(ep, &event, 1, 0, NULL) == 0);
	puts("PASS: existing epoll_wait and epoll_pwait immediate behavior");
	ret = pwait2(ep, &event, &zero, NULL);
	if (ret < 0 && errno == ENOSYS) {
		fputs("EPOLL2 RED: canonical syscall absent (ENOSYS)\n", stderr);
		return 77;
	}
	CHECK(ret == 0);
	CHECK(write(eq, &word, sizeof(word)) == sizeof(word));
	CHECK(pwait2(ep, &event, NULL, NULL) == 1);
	CHECK(event.events == EPOLLIN && event.data.u64 == interest.data.u64);
	CHECK(pwait2(ep, &event, &huge, NULL) == 1);
	CHECK(read(eq, &word, sizeof(word)) == sizeof(word) && word == 1);
	puts("PASS: zero timeout, null deadline and full-range deadline on an owned eventfd");

	CHECK(clock_gettime(CLOCK_MONOTONIC, &before) == 0);
	CHECK(pwait2(ep, &event, &short_ts, NULL) == 0);
	CHECK(clock_gettime(CLOCK_MONOTONIC, &after) == 0);
	CHECK(nsec(&after) - nsec(&before) >= 500000);
	puts("PASS: positive sub-millisecond request actually waits");

	bad.sec = -1; bad.nsec = 0;
	CHECK(pwait2(ep, &event, &bad, NULL) == -1 && errno == EINVAL);
	bad.sec = 0; bad.nsec = -1;
	CHECK(pwait2(ep, &event, &bad, NULL) == -1 && errno == EINVAL);
	/* The upper half of nsec is padding for 32-bit callers only. */
	bad.sec = 0; bad.nsec = INT64_C(0x5a5a5a5a00000000);
	if (sizeof(long) == 4)
		CHECK(pwait2(ep, &event, &bad, NULL) == 0);
	else
		CHECK(pwait2(ep, &event, &bad, NULL) == -1 && errno == EINVAL);
	bad.sec = 0; bad.nsec = 1000000000;
	CHECK(pwait2(ep, &event, &bad, NULL) == -1 && errno == EINVAL);
	CHECK(pwait2(-1, &event, &zero, NULL) == -1 && errno == EBADF);
	CHECK(pwait2(eq, &event, &zero, NULL) == -1 && errno == EINVAL);
	CHECK(syscall(NR_EPOLL_PWAIT2, ep, &event, 0, &zero, NULL,
		      KERNEL_SIGSET_BYTES) == -1 && errno == EINVAL);
	puts("PASS: normalized signed ABI and existing eventpoll descriptor checks");

	act.sa_handler = handle;
	CHECK(sigemptyset(&act.sa_mask) == 0 && sigaction(SIGUSR1, &act, NULL) == 0);
	CHECK(sigemptyset(&blocked) == 0 && sigaddset(&blocked, SIGUSR1) == 0);
	CHECK(sigemptyset(&empty) == 0);
	CHECK(sigprocmask(SIG_BLOCK, &blocked, &previous) == 0);
	CHECK(syscall(NR_EPOLL_PWAIT2, ep, &event, 1, &zero, &empty,
		      KERNEL_SIGSET_BYTES - 1) == -1 && errno == EINVAL);
	CHECK(pwait2(ep, &event, &zero, &empty) == 0);
	CHECK(sigprocmask(SIG_SETMASK, NULL, &current) == 0);
	CHECK(sigismember(&current, SIGUSR1) == 1 && handled == 0);
	CHECK(raise(SIGUSR1) == 0 && handled == 0);
	CHECK(pwait2(ep, &event, &signal_timeout, &empty) == -1 && errno == EINTR);
	CHECK(sigprocmask(SIG_SETMASK, NULL, &current) == 0);
	CHECK(sigismember(&current, SIGUSR1) == 1 && handled == 1);
	CHECK(sigprocmask(SIG_SETMASK, &previous, NULL) == 0);
	CHECK(close(eq) == 0 && close(ep) == 0);
	puts("PASS: existing temporary signal mask restored after timeout and self-signal EINTR");
	return 0;
}
