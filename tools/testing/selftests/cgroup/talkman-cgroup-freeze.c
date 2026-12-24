/*
 * cgroup v2 cgroup.freeze, cgroup.kill and the "frozen" key of cgroup.events.
 *
 * Needs root. Mounts its own cgroup2 instance under /tmp and only touches
 * directories that it creates. Prints one line per check and exits non-zero
 * on the first failure.
 *
 * Build: $CC -static -O1 talkman-cgroup-freeze.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MNT "/tmp/talkman-cgfz"
#define BASE MNT "/talkman-freeze"
#define SLOTS 8

struct shared {
	volatile unsigned long tick[SLOTS];
	volatile int pid[SLOTS];
	volatile int usr1;
	volatile int go;
};

static struct shared *shm;
static int checks;

static long long now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

static void msleep(int ms)
{
	struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };

	while (nanosleep(&t, &t) && errno == EINTR)
		;
}

static void cleanup(void);

#define CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		int e_ = errno;						\
		printf("FAIL line %d: ", __LINE__);			\
		printf(__VA_ARGS__);					\
		printf(" (errno %s)\n", strerror(e_));			\
		cleanup();						\
		exit(1);						\
	}								\
	checks++;							\
} while (0)

/* Paths are relative to BASE; "" is BASE itself. */
static const char *path(const char *cg, const char *file)
{
	static char buf[4][256];
	static int n;
	char *p = buf[n++ & 3];

	snprintf(p, 256, "%s%s%s%s%s", BASE, *cg ? "/" : "", cg,
		 *file ? "/" : "", file);
	return p;
}

/* Returns 0 or a negative errno. */
static int put(const char *p, const char *val)
{
	int fd = open(p, O_WRONLY), ret = 0;

	if (fd < 0)
		return -errno;
	if (write(fd, val, strlen(val)) < 0)
		ret = -errno;
	close(fd);
	return ret;
}

static int get(const char *p, char *buf, size_t len)
{
	int fd = open(p, O_RDONLY);
	ssize_t n;

	if (fd < 0)
		return -errno;
	n = read(fd, buf, len - 1);
	close(fd);
	if (n < 0)
		return -errno;
	buf[n] = 0;
	return n;
}

static int event_of(const char *text, const char *key)
{
	const char *p = strstr(text, key);

	return p ? atoi(p + strlen(key)) : -1;
}

static int event(const char *cg, const char *key)
{
	char buf[128];

	if (get(path(cg, "cgroup.events"), buf, sizeof(buf)) < 0)
		return -1;
	return event_of(buf, key);
}

/* Wait for a cgroup.events key the way libprocessgroup does: poll(POLLPRI). */
static int wait_event(const char *cg, const char *key, int want)
{
	struct pollfd pfd;
	long long end = now_ms() + 5000;
	char buf[128];

	pfd.fd = open(path(cg, "cgroup.events"), O_RDONLY);
	pfd.events = POLLPRI;
	if (pfd.fd < 0)
		return -1;
	for (;;) {
		ssize_t n = pread(pfd.fd, buf, sizeof(buf) - 1, 0);
		long long left = end - now_ms();

		if (n < 0)
			break;
		buf[n] = 0;
		if (event_of(buf, key) == want) {
			close(pfd.fd);
			return 0;
		}
		if (left <= 0)
			break;
		poll(&pfd, 1, left);
	}
	printf("timeout waiting for %s %d in '%s'\n", key, want, cg);
	close(pfd.fd);
	return -1;
}

static void mk(const char *cg)
{
	CHECK(!mkdir(path(cg, ""), 0755), "mkdir %s", cg);
}

static void rm(const char *cg)
{
	long long end = now_ms() + 3000;
	int ret;

	/* A just killed task leaves its css_set a moment after its parent sees it. */
	while ((ret = rmdir(path(cg, ""))) && errno == EBUSY && now_ms() < end)
		msleep(5);
	CHECK(!ret, "rmdir %s", cg);
}

static void move(const char *cg, pid_t pid)
{
	char v[16];
	int ret;

	snprintf(v, sizeof(v), "%d", pid);
	ret = put(path(cg, "cgroup.procs"), v);
	CHECK(!ret, "move %d to '%s': %s", pid, cg, strerror(-ret));
}

static void freeze(const char *cg, int on)
{
	int ret = put(path(cg, "cgroup.freeze"), on ? "1" : "0");

	CHECK(!ret, "cgroup.freeze %d on '%s': %s", on, cg, strerror(-ret));
}

static void kill_cg(const char *cg)
{
	int ret = put(path(cg, "cgroup.kill"), "1");

	CHECK(!ret, "cgroup.kill on '%s': %s", cg, strerror(-ret));
}

static int running(int slot)
{
	unsigned long a = shm->tick[slot];
	long long end = now_ms() + 2000;

	while (shm->tick[slot] == a) {
		if (now_ms() > end)
			return 0;
		msleep(2);
	}
	return 1;
}

static int stopped(int slot)
{
	unsigned long a = shm->tick[slot];

	msleep(60);
	return shm->tick[slot] == a;
}

static void tick_forever(int slot)
{
	shm->pid[slot] = getpid();
	for (;;) {
		shm->tick[slot]++;
		usleep(1000);
	}
}

/* A child that only counts; it lives in cg once this returns. */
static pid_t ticker(const char *cg, int slot)
{
	pid_t pid;

	shm->tick[slot] = 0;
	pid = fork();
	CHECK(pid >= 0, "fork");
	if (!pid) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		tick_forever(slot);
	}
	if (cg)
		move(cg, pid);
	CHECK(running(slot), "ticker %d does not run", slot);
	return pid;
}

/* waitpid() with a time limit: 0 means nothing happened. */
static pid_t wait_ms(pid_t pid, int *status, int flags, int ms)
{
	long long end = now_ms() + ms;
	pid_t ret;

	for (;;) {
		ret = waitpid(pid, status, flags | WNOHANG);
		if (ret || now_ms() >= end)
			return ret;
		msleep(2);
	}
}

static void reap(pid_t pid, int sig)
{
	int st = 0;

	CHECK(wait_ms(pid, &st, 0, 3000) == pid, "task %d did not die", pid);
	CHECK(WIFSIGNALED(st) && WTERMSIG(st) == sig,
	      "task %d status %#x, want signal %d", pid, st, sig);
}

static void kill_reap(pid_t pid)
{
	CHECK(!kill(pid, SIGKILL), "kill");
	reap(pid, SIGKILL);
}

static void test_interface(void)
{
	static const struct { const char *val; int err; } freeze_bad[] = {
		{ "2", ERANGE }, { "-1", ERANGE }, { "x", EINVAL },
	}, kill_bad[] = {
		{ "0", ERANGE }, { "2", ERANGE }, { "x", EINVAL },
	};
	char buf[128];
	struct stat st;
	unsigned int i;
	int fd;

	mk("if");
	CHECK(!stat(path("if", "cgroup.freeze"), &st), "cgroup.freeze missing");
	CHECK((st.st_mode & 0777) == 0644, "cgroup.freeze mode %o", st.st_mode);
	CHECK(!stat(path("if", "cgroup.kill"), &st), "cgroup.kill missing");
	CHECK((st.st_mode & 0777) == 0200, "cgroup.kill mode %o", st.st_mode);
	CHECK(access(MNT "/cgroup.freeze", F_OK) && errno == ENOENT,
	      "cgroup.freeze on the root");
	CHECK(access(MNT "/cgroup.kill", F_OK) && errno == ENOENT,
	      "cgroup.kill on the root");
	CHECK(get(path("if", "cgroup.events"), buf, sizeof(buf)) > 0, "events");
	CHECK(!strcmp(buf, "populated 0\nfrozen 0\n"), "events '%s'", buf);
	CHECK(get(path("if", "cgroup.freeze"), buf, sizeof(buf)) > 0 &&
	      !strcmp(buf, "0\n"), "freeze reads '%s'", buf);
	/* Root may open the file for reading, but there is nothing to read. */
	fd = open(path("if", "cgroup.kill"), O_RDONLY);
	if (fd >= 0) {
		CHECK(read(fd, buf, sizeof(buf)) < 0 && errno == EINVAL,
		      "cgroup.kill is readable");
		close(fd);
	}

	for (i = 0; i < sizeof(freeze_bad) / sizeof(*freeze_bad); i++)
		CHECK(put(path("if", "cgroup.freeze"), freeze_bad[i].val) ==
		      -freeze_bad[i].err, "freeze '%s'", freeze_bad[i].val);
	for (i = 0; i < sizeof(kill_bad) / sizeof(*kill_bad); i++)
		CHECK(put(path("if", "cgroup.kill"), kill_bad[i].val) ==
		      -kill_bad[i].err, "kill '%s'", kill_bad[i].val);

	/* An empty cgroup freezes at once, and repeating a write is harmless. */
	freeze("if", 1);
	CHECK(!wait_event("if", "frozen ", 1), "empty cgroup not frozen");
	freeze("if", 1);
	kill_cg("if");
	freeze("if", 0);
	CHECK(!wait_event("if", "frozen ", 0), "empty cgroup still frozen");
	rm("if");
	printf("ok interface\n");
}

static void *thread_tick(void *arg)
{
	long slot = (long)arg;

	for (;;) {
		shm->tick[slot]++;
		usleep(1000);
	}
	return NULL;
}

static void test_freeze(void)
{
	pid_t a, b;
	pthread_t t;

	mk("f");
	a = ticker("f", 0);
	memset((void *)shm->tick, 0, sizeof(shm->tick[0]) * SLOTS);
	b = fork();
	CHECK(b >= 0, "fork");
	if (!b) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		pthread_create(&t, NULL, thread_tick, (void *)2L);
		pthread_create(&t, NULL, thread_tick, (void *)3L);
		tick_forever(1);
	}
	move("f", b);
	CHECK(running(0) && running(1) && running(2) && running(3), "start");
	CHECK(event("f", "frozen ") == 0, "frozen before freeze");

	freeze("f", 1);
	CHECK(!wait_event("f", "frozen ", 1), "not frozen");
	CHECK(stopped(0) && stopped(1) && stopped(2) && stopped(3),
	      "a frozen task runs");
	CHECK(event("f", "populated ") == 1, "populated");
	freeze("f", 0);
	CHECK(!wait_event("f", "frozen ", 0), "not thawed");
	CHECK(running(0) && running(1) && running(2) && running(3),
	      "a thawed task does not run");

	/* Toggle without waiting: the state must still settle. */
	for (int i = 0; i < 200; i++) {
		freeze("f", 1);
		freeze("f", 0);
	}
	CHECK(event("f", "frozen ") == 0, "frozen after toggling");
	CHECK(running(0) && running(1), "stuck after toggling");
	freeze("f", 1);
	CHECK(!wait_event("f", "frozen ", 1), "not frozen after toggling");

	kill_reap(a);
	kill_reap(b);
	CHECK(!wait_event("f", "populated ", 0), "populated after kill");
	CHECK(event("f", "frozen ") == 1, "empty cgroup lost frozen");
	freeze("f", 0);
	rm("f");
	printf("ok freeze/thaw/SIGKILL while frozen\n");
}

static void test_nested(void)
{
	char buf[16];
	pid_t c, mid;

	mk("a");
	mk("a/b");
	mk("a/b/c");
	mid = ticker("a", 1);
	c = ticker("a/b/c", 0);

	freeze("a", 1);
	CHECK(!wait_event("a", "frozen ", 1), "a");
	CHECK(event("a/b", "frozen ") == 1 && event("a/b/c", "frozen ") == 1,
	      "children not frozen");
	CHECK(stopped(0) && stopped(1), "a frozen task runs");
	CHECK(get(path("a/b", "cgroup.freeze"), buf, sizeof(buf)) > 0 &&
	      !strcmp(buf, "0\n"), "inherited freeze shown as own");

	/* A cgroup made under a frozen one is born frozen. */
	mk("a/b/new");
	CHECK(event("a/b/new", "frozen ") == 1, "new child not frozen");
	CHECK(event("a/b", "frozen ") == 1, "parent thawed by mkdir");
	rm("a/b/new");
	CHECK(event("a/b", "frozen ") == 1, "parent thawed by rmdir");

	/* The inner freeze keeps b and c frozen. */
	freeze("a/b", 1);
	freeze("a", 0);
	CHECK(!wait_event("a", "frozen ", 0), "a stays frozen");
	CHECK(event("a/b", "frozen ") == 1 && event("a/b/c", "frozen ") == 1,
	      "inner freeze lost");
	CHECK(running(1) && stopped(0), "wrong tasks frozen");
	/* The outer and the inner one the other way round. */
	freeze("a", 1);
	freeze("a/b", 0);
	CHECK(!wait_event("a", "frozen ", 1), "a not frozen again");
	CHECK(event("a/b", "frozen ") == 1, "outer freeze lost");
	CHECK(stopped(0), "c runs under a frozen a");
	freeze("a", 0);
	CHECK(!wait_event("a/b/c", "frozen ", 0), "c not thawed");
	CHECK(running(0) && running(1), "not running");

	/* Only the leaf frozen: the parents are not. */
	freeze("a/b/c", 1);
	CHECK(!wait_event("a/b/c", "frozen ", 1), "leaf");
	CHECK(event("a", "frozen ") == 0 && event("a/b", "frozen ") == 0,
	      "parent reports frozen");
	/*
	 * A parent with its own task and a frozen child is frozen only when
	 * both are: the own task here must be trapped first.
	 */
	freeze("a", 1);
	CHECK(!wait_event("a", "frozen ", 1), "parent with own task");
	CHECK(stopped(1), "own task of a runs");
	freeze("a", 0);
	freeze("a/b/c", 0);

	kill_reap(c);
	kill_reap(mid);
	rm("a/b/c");
	rm("a/b");
	/* Counters must have survived the removals. */
	freeze("a", 1);
	CHECK(!wait_event("a", "frozen ", 1), "counters broken by rmdir");
	freeze("a", 0);
	CHECK(!wait_event("a", "frozen ", 0), "counters broken by rmdir");
	rm("a");
	printf("ok nested\n");
}

static void test_migration(void)
{
	pid_t a, b;

	mk("src");
	mk("dst");
	mk("dst2");
	a = ticker("src", 0);
	b = ticker("src", 1);
	freeze("dst", 1);
	freeze("dst2", 1);

	move("dst", a);
	CHECK(!wait_event("dst", "frozen ", 1), "dst not frozen");
	CHECK(stopped(0) && running(1), "moving in did not freeze");
	CHECK(event("src", "frozen ") == 0, "src");

	move("dst2", a);
	CHECK(!wait_event("dst2", "frozen ", 1), "dst2 not frozen");
	CHECK(!wait_event("dst", "frozen ", 1), "emptied dst lost frozen");
	CHECK(stopped(0), "ran while moving between frozen cgroups");

	move("src", a);
	CHECK(running(0), "moving out did not thaw");

	freeze("src", 1);
	CHECK(!wait_event("src", "frozen ", 1), "src not frozen");
	move("", a);
	CHECK(running(0), "moving to the parent did not thaw");
	CHECK(!wait_event("src", "frozen ", 1), "src with one task left");
	move("", b);
	CHECK(running(1), "second task");
	CHECK(event("src", "frozen ") == 1, "empty src");
	move("src", a);
	move("src", b);
	CHECK(!wait_event("src", "frozen ", 1), "src refilled");
	CHECK(stopped(0) && stopped(1), "refilled tasks run");

	freeze("src", 0);
	freeze("dst", 0);
	freeze("dst2", 0);
	CHECK(running(0) && running(1), "end");
	kill_reap(a);
	kill_reap(b);
	rm("src");
	rm("dst");
	rm("dst2");
	printf("ok migration\n");
}

static void on_usr1(int sig)
{
	(void)sig;
	shm->usr1++;
}

static void test_signals(void)
{
	pid_t a;
	int st;

	mk("s");
	signal(SIGUSR1, on_usr1);
	a = ticker("s", 0);
	signal(SIGUSR1, SIG_DFL);
	shm->usr1 = 0;

	/* A handled signal waits for the thaw. */
	freeze("s", 1);
	CHECK(!wait_event("s", "frozen ", 1), "s");
	CHECK(!kill(a, SIGUSR1), "kill");
	msleep(50);
	CHECK(!shm->usr1 && stopped(0), "handler ran while frozen");
	freeze("s", 0);
	CHECK(running(0), "thaw");
	msleep(20);
	CHECK(shm->usr1 == 1, "handler ran %d times", shm->usr1);

	/* A stopped task counts as frozen; SIGCONT must not thaw it. */
	CHECK(!kill(a, SIGSTOP), "SIGSTOP");
	CHECK(wait_ms(a, &st, WUNTRACED, 2000) == a && WIFSTOPPED(st), "stop");
	freeze("s", 1);
	CHECK(!wait_event("s", "frozen ", 1), "stopped task not frozen");
	CHECK(!kill(a, SIGCONT), "SIGCONT");
	CHECK(wait_ms(a, &st, WCONTINUED, 2000) == a && WIFCONTINUED(st),
	      "no continue notification");
	CHECK(stopped(0), "SIGCONT thawed a frozen task");
	CHECK(!wait_event("s", "frozen ", 1), "frozen after SIGCONT");
	freeze("s", 0);
	CHECK(running(0), "thaw after SIGCONT");

	/* SIGSTOP sent to a frozen task takes effect at the latest on thaw. */
	freeze("s", 1);
	CHECK(!wait_event("s", "frozen ", 1), "s");
	CHECK(!kill(a, SIGSTOP), "SIGSTOP");
	freeze("s", 0);
	CHECK(wait_ms(a, &st, WUNTRACED, 2000) == a && WIFSTOPPED(st), "stop");
	CHECK(stopped(0), "stopped task runs");
	CHECK(!kill(a, SIGCONT), "SIGCONT");
	CHECK(running(0), "continue");

	/* A stopped and frozen task still dies. */
	CHECK(!kill(a, SIGSTOP), "SIGSTOP");
	freeze("s", 1);
	CHECK(!wait_event("s", "frozen ", 1), "s");
	kill_reap(a);

	/* A fatal signal with the default action kills a frozen task. */
	freeze("s", 0);
	a = ticker("s", 0);
	freeze("s", 1);
	CHECK(!wait_event("s", "frozen ", 1), "s");
	CHECK(!kill(a, SIGTERM), "SIGTERM");
	reap(a, SIGTERM);
	freeze("s", 0);
	rm("s");
	printf("ok signals\n");
}

static void test_ptrace(void)
{
	pid_t a;
	int st;

	mk("p");
	a = ticker("p", 0);
	freeze("p", 1);
	CHECK(!wait_event("p", "frozen ", 1), "p");

	/* SEIZE + INTERRUPT works on a frozen task and leaves it frozen. */
	CHECK(!ptrace(PTRACE_SEIZE, a, 0, 0), "seize");
	CHECK(!ptrace(PTRACE_INTERRUPT, a, 0, 0), "interrupt");
	CHECK(wait_ms(a, &st, __WALL, 2000) == a && WIFSTOPPED(st),
	      "no ptrace stop on a frozen task");
	CHECK(!wait_event("p", "frozen ", 1), "traced task not frozen");
	errno = 0;
	ptrace(PTRACE_PEEKDATA, a, (void *)&checks, 0);
	CHECK(!errno, "peek");
	CHECK(!ptrace(PTRACE_CONT, a, 0, 0), "cont");
	CHECK(stopped(0), "PTRACE_CONT thawed a frozen task");
	CHECK(!wait_event("p", "frozen ", 1), "frozen after cont");
	CHECK(!ptrace(PTRACE_INTERRUPT, a, 0, 0), "interrupt");
	CHECK(wait_ms(a, &st, __WALL, 2000) == a && WIFSTOPPED(st), "stop 2");
	CHECK(!ptrace(PTRACE_DETACH, a, 0, 0), "detach");
	CHECK(!wait_event("p", "frozen ", 1), "frozen after detach");
	CHECK(stopped(0), "detach thawed a frozen task");

	/* Thaw and freeze while the task sits in a ptrace stop. */
	freeze("p", 0);
	CHECK(running(0), "thaw");
	CHECK(!ptrace(PTRACE_ATTACH, a, 0, 0), "attach");
	CHECK(wait_ms(a, &st, __WALL, 2000) == a && WIFSTOPPED(st), "attach stop");
	freeze("p", 1);
	CHECK(!wait_event("p", "frozen ", 1), "traced stop not counted");
	freeze("p", 0);
	CHECK(!wait_event("p", "frozen ", 0), "thaw with a traced task");
	CHECK(stopped(0), "thaw resumed a ptrace stop");
	freeze("p", 1);
	CHECK(!wait_event("p", "frozen ", 1), "p");
	kill_reap(a);
	freeze("p", 0);
	rm("p");
	printf("ok ptrace\n");
}

static void test_vfork(void)
{
	pid_t a, pid;

	mk("v");
	shm->tick[0] = shm->tick[1] = 0;
	shm->pid[1] = 0;
	a = fork();
	CHECK(a >= 0, "fork");
	if (!a) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		while (!shm->go)
			usleep(1000);
		if (!vfork()) {
			/* The child stays on the borrowed stack until go == 2. */
			shm->pid[1] = syscall(__NR_getpid);
			while (shm->go != 2) {
				shm->tick[1]++;
				usleep(1000);
			}
			_exit(0);
		}
		tick_forever(0);
	}
	move("v", a);
	shm->go = 1;
	CHECK(running(1), "vfork child");
	freeze("v", 1);
	CHECK(!wait_event("v", "frozen ", 1), "vfork parent and child");
	CHECK(stopped(1), "vfork child runs");

	/* Parent stays in the frozen cgroup, the child leaves and finishes. */
	pid = shm->pid[1];
	move("", pid);
	CHECK(running(1), "moved child");
	CHECK(!wait_event("v", "frozen ", 1), "waiting vfork parent");
	shm->go = 2;
	msleep(60);
	CHECK(stopped(0), "vfork parent ran while frozen");
	CHECK(!wait_event("v", "frozen ", 1), "vfork parent after child exit");
	freeze("v", 0);
	CHECK(running(0), "vfork parent after thaw");

	/* Kill a parent that is waiting for its vfork child in a frozen cgroup. */
	kill_reap(a);
	shm->go = 0;
	a = fork();
	CHECK(a >= 0, "fork");
	if (!a) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		while (!shm->go)
			usleep(1000);
		if (!vfork()) {
			for (;;) {
				shm->tick[1]++;
				usleep(1000);
			}
		}
		_exit(0);
	}
	move("v", a);
	shm->go = 1;
	CHECK(running(1), "vfork child 2");
	freeze("v", 1);
	CHECK(!wait_event("v", "frozen ", 1), "vfork 2");
	kill_cg("v");
	reap(a, SIGKILL);
	CHECK(!wait_event("v", "populated ", 0), "vfork leftovers");
	shm->go = 0;
	freeze("v", 0);
	rm("v");
	printf("ok vfork\n");
}

/* Fork as fast as possible, a bounded number of processes at a time. */
static void storm(void)
{
	prctl(PR_SET_PDEATHSIG, SIGKILL);
	signal(SIGCHLD, SIG_IGN);
	for (;;) {
		pid_t c = fork();

		shm->tick[0]++;
		if (!c) {
			shm->tick[1]++;
			if (!fork()) {
				shm->tick[2]++;
				usleep(2000);
				_exit(0);
			}
			usleep(4000);
			_exit(0);
		}
		usleep(c < 0 ? 1000 : 200);
	}
}

static pid_t start_storm(const char *cg, int forkers, pid_t *pids)
{
	int i;

	for (i = 0; i < forkers; i++) {
		pids[i] = fork();
		CHECK(pids[i] >= 0, "fork");
		if (!pids[i]) {
			while (!shm->go)
				usleep(500);
			storm();
		}
		move(cg, pids[i]);
	}
	shm->go = 1;
	CHECK(running(2), "storm does not run");
	return pids[0];
}

/* True if nothing in the whole storm makes progress. */
static int storm_stopped(void)
{
	unsigned long a = shm->tick[0], b = shm->tick[1], c = shm->tick[2];

	msleep(60);
	return a == shm->tick[0] && b == shm->tick[1] && c == shm->tick[2];
}

static void test_storm(void)
{
	pid_t pids[3];
	char buf[64];
	int round, i;

	mk("storm");
	mk("storm/sub");
	for (round = 0; round < 6; round++) {
		shm->go = 0;
		start_storm("storm/sub", 3, pids);
		msleep(round * 3);
		freeze("storm", 1);
		CHECK(!wait_event("storm", "frozen ", 1), "storm not frozen");
		CHECK(storm_stopped(), "a task of a frozen storm runs");
		CHECK(event("storm/sub", "frozen ") == 1, "sub");
		if (round & 1) {
			freeze("storm", 0);
			CHECK(running(0), "storm did not resume");
		}
		kill_cg("storm");
		for (i = 0; i < 3; i++)
			reap(pids[i], SIGKILL);
		CHECK(!wait_event("storm", "populated ", 0),
		      "round %d: a task survived cgroup.kill", round);
		CHECK(storm_stopped(), "a survivor still forks");
		freeze("storm", 0);
		CHECK(!wait_event("storm", "frozen ", 0), "thaw");
	}
	/* cgroup.kill racing with forks, never frozen. */
	for (round = 0; round < 25; round++) {
		shm->go = 0;
		start_storm("storm/sub", 2, pids);
		usleep(round * 137);
		kill_cg(round & 1 ? "storm" : "storm/sub");
		for (i = 0; i < 2; i++)
			reap(pids[i], SIGKILL);
		CHECK(!wait_event("storm", "populated ", 0),
		      "kill round %d: a task survived", round);
	}
	CHECK(get(path("storm/sub", "cgroup.procs"), buf, sizeof(buf)) == 0,
	      "procs left: %s", buf);
	/* The counters must still be exact after all those forks and exits. */
	freeze("storm", 1);
	CHECK(!wait_event("storm", "frozen ", 1), "counters after storm");
	freeze("storm", 0);
	CHECK(!wait_event("storm", "frozen ", 0), "counters after storm");
	rm("storm/sub");
	rm("storm");
	printf("ok fork storm\n");
}

/*
 * Fork children that never stop by themselves, so that one which slips past
 * cgroup.freeze or cgroup.kill shows. At most a few are alive at a time.
 */
static void breeder(void)
{
	pid_t ring[4] = { 0 };
	int i;

	prctl(PR_SET_PDEATHSIG, SIGKILL);
	signal(SIGCHLD, SIG_IGN);
	for (i = 0;; i = (i + 1) % 4) {
		if (ring[i] > 0)
			kill(ring[i], SIGKILL);
		ring[i] = fork();
		if (!ring[i]) {
			for (;;) {
				shm->tick[5]++;
				usleep(500);
			}
		}
		shm->tick[6]++;
	}
}

/* "race <seconds>" on the command line repeats only this test for longer. */
static int race_seconds = 5;

static void test_fork_race(void)
{
	long long end = now_ms() + race_seconds * 1000LL;
	unsigned long a, b;
	pid_t pids[3];
	int round, i;

	mk("race");
	for (round = 0; now_ms() < end; round++) {
		shm->go = 0;
		shm->tick[5] = shm->tick[6] = 0;
		for (i = 0; i < 3; i++) {
			pids[i] = fork();
			CHECK(pids[i] >= 0, "fork");
			if (!pids[i]) {
				while (!shm->go)
					usleep(100);
				breeder();
			}
			move("race", pids[i]);
		}
		shm->go = 1;
		CHECK(running(6), "breeder does not run");
		usleep((round * 97) % 2000);

		if (round & 1) {
			freeze("race", 1);
			CHECK(!wait_event("race", "frozen ", 1),
			      "round %d not frozen", round);
			a = shm->tick[5];
			b = shm->tick[6];
			msleep(4);
			CHECK(a == shm->tick[5] && b == shm->tick[6],
			      "round %d: a new child escaped cgroup.freeze",
			      round);
		}
		kill_cg("race");
		for (i = 0; i < 3; i++)
			reap(pids[i], SIGKILL);
		CHECK(!wait_event("race", "populated ", 0),
		      "round %d: a child survived cgroup.kill", round);
		if (round & 1)
			freeze("race", 0);
	}
	rm("race");
	printf("ok fork race, %d rounds\n", round);
}

/* A thread group whose leader has exited but whose other thread runs on. */
static void zombie_leader(void)
{
	pthread_t t;

	prctl(PR_SET_PDEATHSIG, SIGKILL);
	pthread_create(&t, NULL, thread_tick, (void *)4L);
	pthread_exit(NULL);
}

static void test_kill(void)
{
	pid_t a, b, c, z, outside;

	mk("k");
	mk("k/x");
	mk("k/x/y");
	mk("other");
	a = ticker("k", 0);
	b = ticker("k/x", 1);
	c = ticker("k/x/y", 2);
	outside = ticker("other", 3);
	shm->tick[4] = 0;
	z = fork();
	CHECK(z >= 0, "fork");
	if (!z)
		zombie_leader();
	move("k/x/y", z);
	CHECK(running(4), "thread of a zombie leader");

	freeze("k/x", 1);
	CHECK(!wait_event("k/x", "frozen ", 1), "k/x with a zombie leader");
	CHECK(stopped(1) && stopped(2) && stopped(4) && running(0), "freeze");
	kill_cg("k");
	reap(a, SIGKILL);
	reap(b, SIGKILL);
	reap(c, SIGKILL);
	reap(z, SIGKILL);
	CHECK(!wait_event("k", "populated ", 0), "k still populated");
	CHECK(running(3), "cgroup.kill left its subtree");

	/* The cgroup stays usable after a kill. */
	a = ticker("k", 0);
	msleep(20);
	CHECK(running(0), "task added after a kill died");
	b = fork();
	CHECK(b >= 0, "fork");
	if (!b)
		_exit(0);
	CHECK(waitpid(b, NULL, 0) == b, "wait");
	kill_reap(a);
	kill_reap(outside);
	freeze("k/x", 0);
	rm("k/x/y");
	rm("k/x");
	rm("k");
	rm("other");
	printf("ok cgroup.kill\n");
}

#define V1 "/tmp/talkman-cgfz-v1"
#define V1CG V1 "/talkman-freeze"

/* The cgroup v1 freezer next to cgroup.freeze: each one holds the task alone. */
static void test_v1(void)
{
	char v[16], buf[32];
	pid_t a;
	int i;

	mkdir(V1, 0755);
	if (mount("none", V1, "cgroup", 0, "freezer")) {
		printf("skip v1 freezer: %s\n", strerror(errno));
		rmdir(V1);
		return;
	}
	CHECK(!mkdir(V1CG, 0755), "mkdir v1");
	mk("v1");
	a = ticker("v1", 0);
	snprintf(v, sizeof(v), "%d", a);
	CHECK(!put(V1CG "/cgroup.procs", v), "move to the v1 freezer");

	for (i = 0; i < 2; i++) {
		freeze("v1", 1);
		CHECK(!wait_event("v1", "frozen ", 1), "v2");
		CHECK(!put(V1CG "/freezer.state", "FROZEN"), "v1 freeze");
		msleep(20);
		CHECK(get(V1CG "/freezer.state", buf, sizeof(buf)) > 0 &&
		      !strcmp(buf, "FROZEN\n"), "v1 state '%s'", buf);
		freeze("v1", 0);
		CHECK(stopped(0), "v2 thaw released a v1 frozen task");
		freeze("v1", 1);
		CHECK(!put(V1CG "/freezer.state", "THAWED"), "v1 thaw");
		CHECK(stopped(0), "v1 thaw released a v2 frozen task");
		CHECK(!wait_event("v1", "frozen ", 1), "v2 after v1");
		freeze("v1", 0);
		CHECK(running(0), "not running");
	}
	/* Frozen by v1 first: cgroup.freeze cannot report frozen yet. */
	CHECK(!put(V1CG "/freezer.state", "FROZEN"), "v1 freeze");
	msleep(20);
	freeze("v1", 1);
	msleep(30);
	CHECK(event("v1", "frozen ") == 0, "v1 frozen task counted by v2");
	CHECK(!put(V1CG "/freezer.state", "THAWED"), "v1 thaw");
	CHECK(!wait_event("v1", "frozen ", 1), "v2 after v1 thaw");
	/* Killable in both, the default of this tree. */
	CHECK(!put(V1CG "/freezer.state", "FROZEN"), "v1 freeze");
	msleep(20);
	kill_reap(a);
	CHECK(!put(V1CG "/freezer.state", "THAWED"), "v1 thaw");
	freeze("v1", 0);
	rm("v1");
	CHECK(!rmdir(V1CG), "rmdir v1");
	umount2(V1, MNT_DETACH);
	rmdir(V1);
	printf("ok v1 freezer\n");
}

/* Kill whatever is left and remove our directories, deepest first. */
static void cleanup(void)
{
	static const char *const dirs[] = {
		"a/b/new", "a/b/c", "a/b", "a", "f", "if", "src", "dst",
		"dst2", "s", "p", "v", "storm/sub", "storm", "k/x/y", "k/x",
		"k", "other", "v1", "race", "",
	};
	static int busy;
	char buf[4096], *s;
	unsigned int i;
	int try;

	if (busy++)
		return;
	shm->go = 2;
	put(V1CG "/freezer.state", "THAWED");
	for (i = 0; i < sizeof(dirs) / sizeof(*dirs); i++)
		put(path(dirs[i], "cgroup.freeze"), "0");
	for (try = 0; try < 3; try++) {
		for (i = 0; i < sizeof(dirs) / sizeof(*dirs); i++) {
			if (get(path(dirs[i], "cgroup.procs"), buf,
				sizeof(buf)) <= 0)
				continue;
			for (s = strtok(buf, "\n"); s; s = strtok(NULL, "\n"))
				if (atoi(s) > 1 && atoi(s) != getpid())
					kill(atoi(s), SIGKILL);
		}
		while (waitpid(-1, NULL, WNOHANG) > 0)
			;
		msleep(20);
	}
	for (i = 0; i < sizeof(dirs) / sizeof(*dirs); i++)
		rmdir(path(dirs[i], ""));
	umount2(MNT, MNT_DETACH);
	rmdir(MNT);
	rmdir(V1CG);
	umount2(V1, MNT_DETACH);
	rmdir(V1);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	shm = mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE,
		   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shm == MAP_FAILED) {
		printf("FAIL mmap\n");
		return 1;
	}
	alarm(55);	/* qemu-runner.c gives up after 60 s */
	mkdir(MNT, 0755);
	if (mount("none", MNT, "cgroup2", 0, NULL)) {
		printf("FAIL mount cgroup2: %s\n", strerror(errno));
		return 1;
	}
	mk("");

#ifdef RACE_DEFAULT	/* for runners that cannot pass arguments */
	if (argc < 2) {
		static char *def[] = { "", "race", NULL, NULL };
		static char secs[16];

		snprintf(secs, sizeof(secs), "%d", RACE_DEFAULT);
		def[2] = secs;
		argv = def;
		argc = 3;
	}
#endif
	if (argc > 2 && !strcmp(argv[1], "race")) {
		race_seconds = atoi(argv[2]);
		alarm(race_seconds + 30);
		test_fork_race();
		cleanup();
		printf("PASS %d checks\n", checks);
		return 0;
	}
	test_interface();
	test_freeze();
	test_nested();
	test_migration();
	test_signals();
	test_ptrace();
	test_vfork();
	test_storm();
	test_fork_race();
	test_kill();
	test_v1();

	cleanup();
	printf("PASS %d checks\n", checks);
	return 0;
}
