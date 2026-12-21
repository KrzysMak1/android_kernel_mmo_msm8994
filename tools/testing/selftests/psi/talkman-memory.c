/* SPDX-License-Identifier: GPL-2.0 */
/* Initramfs-only functional test for Talkman global PSI memory accounting. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#ifdef TALKMAN_PSI_TEST_TRIGGERS
#include <poll.h>
#include <sys/epoll.h>
#endif
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MIB (1024UL * 1024)
#define PRESSURE "/proc/pressure/memory"
#define MAX_TOUCH (72 * MIB)
#define CHUNK (128 * 1024)

struct sample {
	uint64_t some, full;
};

static void finish(int ok)
{
	puts(ok ? "VMPSI RESULT PASS" : "VMPSI RESULT FAIL");
	fflush(NULL);
	sync();
	reboot(RB_POWER_OFF);
	reboot(RB_HALT_SYSTEM);
	for (;;)
		pause();
}

static void require(int ok, const char *why)
{
	if (!ok) {
		perror(why);
		finish(0);
	}
}

static void init_output(void)
{
	int fd;

	if (fcntl(STDOUT_FILENO, F_GETFD) != -1)
		return;
	fd = open("/dev/kmsg", O_WRONLY);
	if (fd < 0)
		return;
	if (dup2(fd, STDOUT_FILENO) >= 0)
		dup2(fd, STDERR_FILENO);
	if (fd > STDERR_FILENO)
		close(fd);
}

static struct sample read_pressure(void)
{
	struct sample t;
	char buf[512], a[8], b[8];
	double v[6];
	ssize_t n;
	int fd;

	fd = open(PRESSURE, O_RDONLY | O_CLOEXEC);
	require(fd >= 0, "open memory PSI");
	n = read(fd, buf, sizeof(buf) - 1);
	require(n > 0 && n < (ssize_t)(sizeof(buf) - 1), "read memory PSI");
	buf[n] = '\0';
	require(close(fd) == 0, "close memory PSI");
	require(sscanf(buf,
		"%7s avg10=%lf avg60=%lf avg300=%lf total=%" SCNu64
		" %7s avg10=%lf avg60=%lf avg300=%lf total=%" SCNu64,
		a, &v[0], &v[1], &v[2], &t.some,
		b, &v[3], &v[4], &v[5], &t.full) == 10,
		"parse canonical PSI output");
	require(!strcmp(a, "some") && !strcmp(b, "full"), "PSI row names");
	for (n = 0; n < 6; n++)
		require(v[n] >= 0.0 && v[n] <= 100.0, "PSI percent range");
	require(t.full <= t.some, "full cannot exceed some");
	return t;
}

/* The disk is only a generated zero-filled block image, attached read-only.
 * Buffered reads create reclaimable cache. Total anon pressure is capped
 * at 72 MiB; loops, retries and final lifetime are all bounded.
 */
static int drive_reclaim(int fd)
{
	char *mem;
	char buf[CHUNK];
	size_t page = sysconf(_SC_PAGESIZE);
	unsigned int i, pass;
	int cpu, ncpu = 0, cpus[2] = {0, 0};
	cpu_set_t available;
	size_t n;

	if (sched_getaffinity(0, sizeof(available), &available) != 0)
		return 44;
	for (cpu = 0; cpu < CPU_SETSIZE && ncpu < 2; cpu++)
		if (CPU_ISSET(cpu, &available))
			cpus[ncpu++] = cpu;
	if (!ncpu)
		return 45;

	mem = mmap(NULL, MAX_TOUCH, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED || page == 0 || page > MAX_TOUCH)
		return 41;
	for (n = 0; n < MAX_TOUCH; n += page)
		((volatile char *)mem)[n] = (char)(n / page);
	for (pass = 0; pass < 3; pass++) {
		cpu_set_t affinity;
		int target = cpus[pass % ncpu];

		CPU_ZERO(&affinity);
		CPU_SET(target, &affinity);
		if (sched_setaffinity(0, sizeof(affinity), &affinity) != 0 ||
		    sched_getcpu() != target)
			return 46;
		printf("VMPSI reclaim pass=%u cpu=%d\n", pass, target);
		for (i = 0; i < (64 * MIB) / sizeof(buf); i++)
			if (pread(fd, buf, sizeof(buf),
				  (off_t)i * sizeof(buf)) != sizeof(buf))
				return 42;
		/* Keep anonymous pages live while the file read fills cache. */
		for (n = 0; n < MAX_TOUCH; n += page)
			((volatile char *)mem)[n]++;
	}
	return munmap(mem, MAX_TOUCH) ? 43 : 0;
}

#ifdef TALKMAN_PSI_TEST_TRIGGERS
#define EVENT_REAL 11
#define EVENT_HIGH 12
#define EVENT_CLOSED 13

struct triggers {
	int epoll, surviving, high, plain;
};

static int open_monitor(void)
{
	int fd = open(PRESSURE, O_WRONLY | O_CLOEXEC);

	require(fd >= 0, "open PSI write monitor");
	return fd;
}

static void add_monitor(struct triggers *t, int fd, unsigned int id)
{
	struct epoll_event event = { .events = EPOLLPRI, .data.u32 = id };

	require(epoll_ctl(t->epoll, EPOLL_CTL_ADD, fd, &event) == 0,
		"epoll registration");
}

static void update_monitor(int fd, const char *request)
{
	size_t len = strlen(request) + 1; /* AOSP libpsi includes the NUL. */

	require(write(fd, request, len) == (ssize_t)len, "register PSI trigger");
}

static void reject_monitor(int fd, const char *request, size_t len, int expected)
{
	require(write(fd, request, len) == -1 && errno == expected,
		"reject invalid or duplicate PSI trigger");
}

static struct triggers start_monitors(void)
{
	static const char *bad[] = {
		"random 10000 1000000",
		"some 0 1000000",
		"full 1100000 1000000",
		"some 10000 499999",
		"some 10000 10000001",
		"some 10000 1000000 extra",
		"some 4294967296 1000000",
	};
	static const char with_nul[] = "some 10000\0 1000000";
	struct triggers t;
	struct epoll_event event;
	int fd, closed;
	unsigned int i;

	t.epoll = epoll_create1(EPOLL_CLOEXEC);
	require(t.epoll >= 0, "create pressure epoll fd");
	fd = open_monitor();
	for (i = 0; i < sizeof(bad) / sizeof(*bad); i++)
		reject_monitor(fd, bad[i], strlen(bad[i]) + 1, EINVAL);
	reject_monitor(fd, with_nul, sizeof(with_nul), EINVAL);

	update_monitor(fd, "some 15000 1000000");
	reject_monitor(fd, "some 15000 1000000",
		       sizeof("some 15000 1000000"), EBUSY);
	add_monitor(&t, fd, EVENT_REAL);
	t.surviving = dup(fd);
	require(t.surviving >= 0, "duplicate monitored fd");
	require(close(fd) == 0, "close original, keep its monitor via dup");

	/* Verify both supported endpoint window sizes, not just rejection. */
	closed = open_monitor();
	update_monitor(closed, "full 10000000 10000000");
	require(close(closed) == 0, "accepted maximum monitor window");

	t.high = open_monitor();
	update_monitor(t.high, "full 490000 500000");
	add_monitor(&t, t.high, EVENT_HIGH);

	closed = open_monitor();
	update_monitor(closed, "some 15000 1000000");
	add_monitor(&t, closed, EVENT_CLOSED);
	require(close(closed) == 0, "close last ref to watched monitor");

	t.plain = open_monitor();
	update_monitor(t.plain, "some 20000 1000000");

	require(epoll_wait(t.epoll, &event, 1, 1250) == 0,
		"no trigger in idle/quiet window");
	puts("VMPSI triggers: quiet >1s no wake, bounds accepted, invalid EINVAL, repeat EBUSY");
	return t;
}

static void close_monitors(struct triggers *t)
{
	close(t->plain);
	close(t->high);
	close(t->surviving);
	close(t->epoll);
}

static void monitor_signal(struct triggers *t)
{
	struct epoll_event event;
	struct pollfd plain = { .fd = t->plain, .events = POLLPRI };

	/* No pressure file read is performed until these real notifications
	 * arrive; userspace reads cannot drive polling or fake the event.
	 */
	require(epoll_wait(t->epoll, &event, 1, 5000) == 1 &&
		event.data.u32 == EVENT_REAL && event.events == EPOLLPRI,
		"real reclaim delivers EPOLLPRI to the surviving file");
	require(epoll_wait(t->epoll, &event, 1, 250) == 0,
		"no repeat in window or stale event for a closed monitor");
	require(poll(&plain, 1, 1500) == 1 && plain.revents == POLLPRI,
		"real reclaim independently delivers POLLPRI");
	printf("VMPSI triggers: real EPOLLPRI, independent POLLPRI\n");
	require(close(t->surviving) == 0, "close last dup ref");
	require(epoll_wait(t->epoll, &event, 1, 100) == 0,
		"last close detaches monitor; high threshold stays quiet");
	t->surviving = -1;
}
#endif

int main(void)
{
	struct utsname uts;
	struct sysinfo info;
#ifdef TALKMAN_PSI_TEST_TRIGGERS
	struct triggers t;
#endif
	struct sample before, after, previous;
	struct stat st;
	pid_t child, reaped;
	int fd, status, waits = 120;

	/* Hard stop: don't pressure a shared host or a phone by accident. */
	if (getpid() != 1)
		return 2;
	init_output();
	setvbuf(stdout, NULL, _IOLBF, 0);
	require(uname(&uts) == 0, "uname");
	require(!strncmp(uts.release, "3.10.108-qemu-psi", 17) &&
		!strcmp(uts.machine, "aarch64"), "disposable VM only");
	require(sysinfo(&info) == 0, "sysinfo");
	require((uint64_t)info.totalram * info.mem_unit >= 86 * MIB &&
		(uint64_t)info.totalram * info.mem_unit <= 128 * MIB,
		"bounded 128 MiB guest");
	require(mount("proc", "/proc", "proc", MS_NODEV | MS_NOSUID | MS_NOEXEC,
		      NULL) == 0, "mount proc");
	require(mount("devtmpfs", "/blkdev", "devtmpfs",
		      MS_NOSUID | MS_NOEXEC, NULL) == 0, "mount guest devices");
	fd = open("/blkdev/vda", O_RDONLY | O_CLOEXEC);
	require(fd >= 0 && fstat(fd, &st) == 0 && S_ISBLK(st.st_mode),
		"synthetic read-only block data");
	before = read_pressure();
	printf("VMPSI baseline some=%" PRIu64 " full=%" PRIu64 "\n",
	       before.some, before.full);
	previous = before;
#ifdef TALKMAN_PSI_TEST_TRIGGERS
	t = start_monitors();
#endif
	child = fork();
	require(child >= 0, "fork reclaim worker");
	if (!child) {
#ifdef TALKMAN_PSI_TEST_TRIGGERS
		close_monitors(&t);
#endif
		_exit(drive_reclaim(fd));
	}
#ifdef TALKMAN_PSI_TEST_TRIGGERS
	monitor_signal(&t);
#endif
	while ((reaped = waitpid(child, &status, WNOHANG)) == 0 && waits-- > 0) {
		usleep(250000);
		after = read_pressure();
		require(after.some >= previous.some && after.full >= previous.full,
			"PSI totals moved backwards");
		previous = after;
	}
	if (waits < 0) {
		kill(child, SIGKILL);
		waitpid(child, &status, 0);
		require(0, "bounded guest timeout");
	}
	require(reaped == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
		"reclaim worker completion");
	after = read_pressure();
	printf("VMPSI pressure some=%" PRIu64 " full=%" PRIu64 "\n",
	       after.some, after.full);
	require(after.some > before.some && after.full >= before.full,
		"memory pressure must increase under real bounded reclaim");
	require(close(fd) == 0, "close synthetic data");
#ifdef TALKMAN_PSI_TEST_TRIGGERS
	close_monitors(&t);
#endif
	finish(1);
	return 0;
}
