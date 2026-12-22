/*
 * MADV_COLD, MADV_PAGEOUT and process_madvise().
 *
 * Needs root. Page state is read from /proc/pid/pagemap and /proc/kpageflags.
 * Swap is /dev/zram0, set up here; file-backed pages are tested on /dev/ram0,
 * whose page cache is ordinary evictable file cache. All process_madvise()
 * calls use the raw syscall, so the arm32 build covers the compat path.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/swap.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/capability.h>

#define T_MADV_COLD 20
#define T_MADV_PAGEOUT 21
#define T_NR_process_madvise 440

#define PM_PRESENT	(1ULL << 63)
#define PM_SWAP		(1ULL << 62)
#define PM_PFN		((1ULL << 55) - 1)
#define KPF_LRU		(1ULL << 5)
#define KPF_ACTIVE	(1ULL << 6)

#define NPAGES 256

static int failed;
static size_t ps;

#define CHECK(c, ...) do { \
	if (!(c)) { \
		failed++; \
		printf("FAIL line %d: ", __LINE__); \
		printf(__VA_ARGS__); \
		printf(" (errno %d %s)\n", errno, strerror(errno)); \
	} \
} while (0)

#define CHECK_ERR(expr, err) do { \
	errno = 0; \
	long r_ = (expr); \
	CHECK(r_ == -1 && errno == (err), "%s returned %ld, wanted %s", \
	      #expr, r_, #err); \
} while (0)

static long pmadvise(int pidfd, const struct iovec *v, size_t n, int advice,
		     unsigned int flags)
{
	return syscall(T_NR_process_madvise, pidfd, v, n, advice, flags);
}

static int pidfd_open_(pid_t pid)
{
	return syscall(434, pid, 0);
}

static uint64_t pm_entry(pid_t pid, const void *addr)
{
	char path[64];
	uint64_t e = 0;
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/pagemap", pid);
	fd = open(path, O_RDONLY);
	if (fd < 0 || pread(fd, &e, 8, (off_t)((uintptr_t)addr / ps) * 8) != 8) {
		printf("pagemap: %s\n", strerror(errno));
		failed++;
	}
	if (fd >= 0)
		close(fd);
	return e;
}

static uint64_t kpageflags(uint64_t pfn)
{
	static int fd = -1;
	uint64_t f = 0;

	if (fd < 0)
		fd = open("/proc/kpageflags", O_RDONLY);
	if (fd < 0 || pread(fd, &f, 8, (off_t)pfn * 8) != 8) {
		printf("kpageflags: %s\n", strerror(errno));
		failed++;
	}
	return f;
}

struct state {
	int present, swapped, active;
};

/* Only meaningful for pages of the calling process (kpageflags needs PFN). */
static struct state state_of(pid_t pid, const char *p, int n)
{
	struct state s = { 0, 0, 0 };
	int i;

	for (i = 0; i < n; i++) {
		uint64_t e = pm_entry(pid, p + i * ps);

		if (e & PM_PRESENT) {
			s.present++;
			if (kpageflags(e & PM_PFN) & KPF_ACTIVE)
				s.active++;
		}
		if (e & PM_SWAP)
			s.swapped++;
	}
	return s;
}

static long vm_swap_kb(void)
{
	char line[128];
	FILE *f = fopen("/proc/self/status", "r");
	long kb = -1;

	while (f && fgets(line, sizeof(line), f))
		if (sscanf(line, "VmSwap: %ld", &kb) == 1)
			break;
	if (f)
		fclose(f);
	return kb;
}

static long vmstat(const char *name)
{
	char key[64];
	long v, ret = -1;
	FILE *f = fopen("/proc/vmstat", "r");

	while (f && fscanf(f, "%63s %ld", key, &v) == 2)
		if (!strcmp(key, name))
			ret = v;
	if (f)
		fclose(f);
	return ret;
}

static void fill(char *p, int n, unsigned int seed)
{
	int i;
	size_t j;

	for (i = 0; i < n; i++) {
		unsigned int *w = (unsigned int *)(p + i * ps);

		for (j = 0; j < ps / 4; j++)
			w[j] = seed * 2654435761u + i * 4099 + j;
	}
}

static int verify(const char *p, int n, unsigned int seed)
{
	int i;
	size_t j;

	for (i = 0; i < n; i++) {
		const unsigned int *w = (const unsigned int *)(p + i * ps);

		for (j = 0; j < ps / 4; j++)
			if (w[j] != seed * 2654435761u + i * 4099 + j) {
				printf("data differs at page %d word %zu: %08x\n",
				       i, j, w[j]);
				return 0;
			}
	}
	return 1;
}

static int resident(const void *p, int n)
{
	unsigned char v[NPAGES * 4];
	int i, r = 0;

	if (mincore((void *)p, n * ps, v)) {
		printf("mincore: %s\n", strerror(errno));
		failed++;
		return -1;
	}
	for (i = 0; i < n; i++)
		r += v[i] & 1;
	return r;
}

static char *anon(int n)
{
	char *p = mmap(NULL, n * ps, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (p == MAP_FAILED) {
		printf("mmap: %s\n", strerror(errno));
		exit(1);
	}
	return p;
}

static void write_str(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY);

	if (fd < 0 || write(fd, s, strlen(s)) < 0)
		printf("note: %s: %s\n", path, strerror(errno));
	if (fd >= 0)
		close(fd);
}

static int swap_up(void)
{
	static char page[65536];
	uint32_t *info = (uint32_t *)(page + 1024);
	int fd;

	write_str("/sys/block/zram0/disksize", "67108864");
	fd = open("/dev/zram0", O_WRONLY);
	if (fd < 0)
		return -1;
	info[0] = 1;				/* version */
	info[1] = 67108864 / ps - 1;		/* last_page */
	memcpy(page + ps - 10, "SWAPSPACE2", 10);
	if (write(fd, page, ps) != (ssize_t)ps || fsync(fd)) {
		close(fd);
		return -1;
	}
	close(fd);
	return swapon("/dev/zram0", 0);
}

static void swap_down(void)
{
	CHECK(swapoff("/dev/zram0") == 0, "swapoff");
	write_str("/sys/block/zram0/reset", "1");
}

/* MADV_COLD takes the pages off the active list and keeps them. */
static void test_cold(void)
{
	char *p = anon(NPAGES);
	struct state before, after;

	fill(p, NPAGES, 1);
	/* Newly added pages sit in per-CPU vectors until they are drained. */
	madvise(p, ps, T_MADV_COLD);
	before = state_of(getpid(), p, NPAGES);
	CHECK(madvise(p, NPAGES * ps, T_MADV_COLD) == 0, "MADV_COLD");
	after = state_of(getpid(), p, NPAGES);
	CHECK(before.active > NPAGES / 2, "only %d pages active before",
	      before.active);
	/* A few may still be in another CPU's page vector (14 each). */
	CHECK(after.active <= 28, "%d pages still active", after.active);
	CHECK(after.present == NPAGES && after.swapped == 0,
	      "present %d swapped %d", after.present, after.swapped);
	CHECK(verify(p, NPAGES, 1), "data after COLD");
	munmap(p, NPAGES * ps);
}

static void test_pageout_anon(void)
{
	char *p = anon(NPAGES);
	struct state s;

	fill(p, NPAGES, 2);
	CHECK(madvise(p, NPAGES * ps, T_MADV_PAGEOUT) == 0, "MADV_PAGEOUT");
	s = state_of(getpid(), p, NPAGES);
	CHECK(s.swapped > NPAGES * 9 / 10 && s.present < NPAGES / 10,
	      "after PAGEOUT: swapped %d present %d", s.swapped, s.present);
	CHECK(madvise(p, NPAGES * ps, MADV_WILLNEED) == 0, "WILLNEED");
	CHECK(verify(p, NPAGES, 2), "data after PAGEOUT");
	s = state_of(getpid(), p, NPAGES);
	CHECK(s.present == NPAGES, "present %d after reading", s.present);
	/* Rewrite and go around again: the swap cache copy must not win. */
	fill(p, NPAGES, 3);
	CHECK(madvise(p, NPAGES * ps, T_MADV_PAGEOUT) == 0, "PAGEOUT again");
	CHECK(verify(p, NPAGES, 3), "data after second PAGEOUT");
	/* Read faults leave a clean pte over a swap-backed page. */
	CHECK(madvise(p, NPAGES * ps, T_MADV_PAGEOUT) == 0, "PAGEOUT clean");
	CHECK(verify(p, NPAGES, 3), "data after third PAGEOUT");
	munmap(p, NPAGES * ps);
}

/* Pages with a second mapping are left alone. */
static void test_shared_anon(void)
{
	char *p = anon(NPAGES);
	int go[2], done[2], st;
	struct state s;
	pid_t pid;
	char c;

	fill(p, NPAGES, 4);
	CHECK(pipe(go) == 0 && pipe(done) == 0, "pipes");
	pid = fork();
	if (!pid) {
		if (write(done[1], "r", 1) != 1 || read(go[0], &c, 1) != 1)
			_exit(2);
		_exit(!verify(p, NPAGES, 4));
	}
	CHECK(read(done[0], &c, 1) == 1, "child ready");
	CHECK(madvise(p, NPAGES * ps, T_MADV_PAGEOUT) == 0, "PAGEOUT shared");
	s = state_of(getpid(), p, NPAGES);
	CHECK(s.present == NPAGES && s.swapped == 0,
	      "shared COW pages moved: present %d swapped %d", s.present,
	      s.swapped);
	CHECK(write(go[1], "g", 1) == 1, "go");
	CHECK(waitpid(pid, &st, 0) == pid && st == 0, "child data");
	CHECK(madvise(p, NPAGES * ps, T_MADV_PAGEOUT) == 0, "PAGEOUT alone");
	s = state_of(getpid(), p, NPAGES);
	CHECK(s.swapped > NPAGES * 9 / 10, "not swapped once exclusive: %d",
	      s.swapped);
	CHECK(verify(p, NPAGES, 4), "data");
	munmap(p, NPAGES * ps);
	close(go[0]); close(go[1]); close(done[0]); close(done[1]);
}

static void test_file(void)
{
	size_t len = NPAGES * ps;
	char *p, *q, *priv;
	struct state s;
	int fd, st;
	pid_t pid;

	fd = open("/dev/ram0", O_RDWR);
	CHECK(fd >= 0, "open /dev/ram0");
	if (fd < 0)
		return;
	p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(p != MAP_FAILED, "mmap ram0");
	fill(p, NPAGES, 5);
	CHECK(msync(p, len, MS_SYNC) == 0, "msync");

	CHECK(madvise(p, len, T_MADV_COLD) == 0, "COLD file");
	s = state_of(getpid(), p, NPAGES);
	CHECK(s.active == 0 && resident(p, NPAGES) == NPAGES,
	      "COLD file: active %d", s.active);

	/* A second mapping of the same pages protects them. */
	q = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, 0);
	CHECK(q != MAP_FAILED && verify(q, NPAGES, 5), "second mapping");
	CHECK(madvise(p, len, T_MADV_PAGEOUT) == 0, "PAGEOUT mapped twice");
	CHECK(resident(p, NPAGES) == NPAGES, "shared file pages dropped: %d",
	      resident(p, NPAGES));
	munmap(q, len);

	CHECK(madvise(p, len, T_MADV_PAGEOUT) == 0, "PAGEOUT file");
	CHECK(resident(p, NPAGES) < NPAGES / 10, "still resident %d",
	      resident(p, NPAGES));
	CHECK(verify(p, NPAGES, 5), "file data after PAGEOUT");
	munmap(p, len);

	/*
	 * A caller who cannot write the file gets no say over its page cache,
	 * only over the private copies in a private mapping.
	 */
	CHECK(chmod("/dev/ram0", 0644) == 0, "chmod");
	pid = fork();
	if (!pid) {
		int ro;

		failed = 0;
		if (setgid(65534) || setuid(65534))
			_exit(3);
		prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
		ro = open("/dev/ram0", O_RDONLY);
		p = mmap(NULL, len, PROT_READ, MAP_SHARED, ro, 0);
		CHECK(p != MAP_FAILED && verify(p, NPAGES, 5), "ro mapping");
		CHECK(madvise(p, len, T_MADV_PAGEOUT) == 0, "ro PAGEOUT");
		CHECK(resident(p, NPAGES) == NPAGES,
		      "read-only shared mapping was paged out: %d",
		      resident(p, NPAGES));
		priv = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE,
			    ro, 0);
		CHECK(priv != MAP_FAILED && verify(priv, NPAGES, 5), "private");
		/* copy the first half, leave the second half as file pages */
		fill(priv, NPAGES / 2, 6);
		munmap(p, len);
		CHECK(madvise(priv, len, T_MADV_PAGEOUT) == 0, "priv PAGEOUT");
		CHECK(vm_swap_kb() >= (long)(NPAGES / 4 * ps / 1024),
		      "private copies not swapped: VmSwap %ld kB",
		      vm_swap_kb());
		CHECK(resident(priv + NPAGES / 2 * ps, NPAGES / 2) ==
		      NPAGES / 2, "file pages of the private mapping dropped");
		CHECK(verify(priv, NPAGES / 2, 6), "private data");
		_exit(!!failed);
	}
	CHECK(waitpid(pid, &st, 0) == pid && st == 0, "read-only child %#x", st);
	chmod("/dev/ram0", 0600);

	/* Private copies in a private file mapping go to swap. */
	priv = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	fill(priv, NPAGES, 7);
	CHECK(madvise(priv, len, T_MADV_PAGEOUT) == 0, "PAGEOUT private file");
	s = state_of(getpid(), priv, NPAGES);
	CHECK(s.swapped > NPAGES * 9 / 10, "private copies swapped %d",
	      s.swapped);
	CHECK(verify(priv, NPAGES, 7), "private file data");
	munmap(priv, len);
	close(fd);
}

static void test_self_errors(void)
{
	char *p = anon(4);
	int fd = pidfd_open_(getpid());
	struct iovec v = { p, 4 * ps };

	fill(p, 4, 8);
	CHECK_ERR(madvise(p + 1, ps, T_MADV_COLD), EINVAL);
	CHECK_ERR(madvise(p + 1, ps, T_MADV_PAGEOUT), EINVAL);
	CHECK(madvise(p, 0, T_MADV_PAGEOUT) == 0, "empty range");
#ifdef __LP64__
	/* the range wraps; a 32-bit length cannot do that in this kernel */
	CHECK_ERR(madvise(p, (size_t)-ps, T_MADV_PAGEOUT), EINVAL);
#endif
	CHECK(mlock(p, ps) == 0, "mlock");
	CHECK_ERR(madvise(p, ps, T_MADV_COLD), EINVAL);
	CHECK_ERR(madvise(p, ps, T_MADV_PAGEOUT), EINVAL);
	CHECK_ERR(pmadvise(fd, &v, 1, T_MADV_PAGEOUT, 0), EINVAL);
	CHECK(munlock(p, ps) == 0, "munlock");
	/* A hole: the mapped parts are done, the call still says ENOMEM. */
	CHECK(munmap(p + ps, ps) == 0, "punch");
	CHECK_ERR(madvise(p, 4 * ps, T_MADV_PAGEOUT), ENOMEM);
	CHECK(state_of(getpid(), p + 2 * ps, 2).swapped == 2,
	      "part after the hole");
	CHECK(state_of(getpid(), p, 1).swapped == 1, "part before the hole");

	CHECK_ERR(pmadvise(fd, &v, 1, T_MADV_PAGEOUT, 1), EINVAL);
	CHECK_ERR(pmadvise(-1, &v, 1, T_MADV_PAGEOUT, 0), EBADF);
	CHECK_ERR(pmadvise(0x7000, &v, 1, T_MADV_PAGEOUT, 0), EBADF);
	CHECK_ERR(pmadvise(2, &v, 1, T_MADV_PAGEOUT, 0), EBADF);
	{
		char path[64];
		int dir;

		snprintf(path, sizeof(path), "/proc/%d", getpid());
		dir = open(path, O_RDONLY | O_DIRECTORY);
		CHECK_ERR(pmadvise(dir, &v, 1, T_MADV_PAGEOUT, 0), EBADF);
		close(dir);
	}
	CHECK_ERR(pmadvise(fd, &v, 1, MADV_DONTNEED, 0), EINVAL);
	CHECK_ERR(pmadvise(fd, &v, 1, 8 /* MADV_FREE */, 0), EINVAL);
	CHECK_ERR(pmadvise(fd, &v, 1, MADV_NORMAL, 0), EINVAL);
	CHECK_ERR(pmadvise(fd, &v, 1, 100 /* HWPOISON */, 0), EINVAL);
	CHECK_ERR(pmadvise(fd, &v, 1, 1234, 0), EINVAL);
	CHECK_ERR(pmadvise(fd, (void *)8, 1, T_MADV_COLD, 0), EFAULT);
	CHECK_ERR(pmadvise(fd, &v, 1025, T_MADV_COLD, 0), EINVAL);
	CHECK(pmadvise(fd, &v, 0, T_MADV_COLD, 0) == 0, "no segments");
	CHECK(pmadvise(fd, NULL, 0, T_MADV_COLD, 0) == 0, "NULL, 0");
	v.iov_len = (size_t)-1;
	CHECK_ERR(pmadvise(fd, &v, 1, T_MADV_COLD, 0), EINVAL);
	munmap(p, 4 * ps);
	close(fd);
}

struct shared {
	volatile int state;
	volatile int result;
};

static void wait_for(volatile int *what, int v)
{
	int i;

	for (i = 0; *what != v && i < 4000; i++)
		usleep(2000);
}

/*
 * A forked worker at the same addresses as the caller: it fills three
 * regions (its own exclusive copies), and checks them when told to.
 */
#define RN 64
static pid_t worker(char *r[3], struct shared *sh)
{
	pid_t pid = fork();
	int i;

	if (pid)
		return pid;
	prctl(PR_SET_PDEATHSIG, SIGKILL);
	for (i = 0; i < 3; i++)
		fill(r[i], RN, 20 + i);
	sh->state = 1;
	wait_for(&sh->state, 2);
	/* report residency while the data is still untouched */
	sh->result = resident(r[0], RN);
	sh->state = 3;
	wait_for(&sh->state, 4);
	for (i = 0; i < 3; i++)
		if (!verify(r[i], RN, 20 + i))
			_exit(1);
	_exit(0);
}

static void test_remote(void)
{
	struct shared *sh = mmap(NULL, ps, PROT_READ | PROT_WRITE,
				 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	char *base = anon(RN * 4), *r[3], *hole;
	struct iovec v[4];
	int fd, st, i;
	pid_t pid;

	r[0] = base;
	hole = base + RN * ps;
	r[1] = base + 2 * RN * ps;
	r[2] = base + 3 * RN * ps;
	CHECK(munmap(hole, RN * ps) == 0, "hole");
	sh->state = 0;
	pid = worker(r, sh);
	wait_for(&sh->state, 1);
	fd = pidfd_open_(pid);
	CHECK(fd >= 0, "pidfd_open");

	for (i = 0; i < 3; i++) {
		v[i].iov_base = r[i];
		v[i].iov_len = RN * ps;
	}
	CHECK(pmadvise(fd, v, 3, T_MADV_COLD, 0) == (long)(3 * RN * ps),
	      "remote COLD");
	CHECK(state_of(pid, r[0], RN).present == RN, "COLD dropped pages");

	CHECK(pmadvise(fd, v, 2, T_MADV_PAGEOUT, 0) == (long)(2 * RN * ps),
	      "remote PAGEOUT");
	CHECK(state_of(pid, r[0], RN).swapped > RN * 9 / 10, "r0 swapped %d",
	      state_of(pid, r[0], RN).swapped);
	CHECK(state_of(pid, r[1], RN).swapped > RN * 9 / 10, "r1 swapped");
	CHECK(state_of(pid, r[2], RN).swapped == 0, "r2 not asked for");

	CHECK(pmadvise(fd, v, 1, MADV_WILLNEED, 0) == (long)(RN * ps),
	      "remote WILLNEED");
	sh->state = 2;
	wait_for(&sh->state, 3);
	CHECK(sh->result > RN * 9 / 10, "WILLNEED brought back %d", sh->result);

	/* Partial progress: stop at the first bad segment, count the rest. */
	v[0].iov_base = r[0];
	v[1].iov_base = hole;
	v[2].iov_base = r[2];
	CHECK(pmadvise(fd, v, 3, T_MADV_PAGEOUT, 0) == (long)(RN * ps),
	      "stop at a hole");
	CHECK(state_of(pid, r[2], RN).swapped == 0, "went past the hole");
	CHECK_ERR(pmadvise(fd, v + 1, 2, T_MADV_PAGEOUT, 0), ENOMEM);
	v[1].iov_base = r[1] + 1;
	CHECK(pmadvise(fd, v, 3, T_MADV_COLD, 0) == (long)(RN * ps),
	      "stop at a misaligned segment");
	CHECK_ERR(pmadvise(fd, v + 1, 2, T_MADV_COLD, 0), EINVAL);
	/* Empty segments are skipped, lengths are reported as given. */
	v[1].iov_len = 0;
	v[2].iov_len = ps + 1;
	CHECK(pmadvise(fd, v, 3, T_MADV_COLD, 0) == (long)(RN * ps + ps + 1),
	      "byte count");

	sh->state = 4;
	CHECK(waitpid(pid, &st, 0) == pid && st == 0, "worker data %#x", st);
	CHECK_ERR(pmadvise(fd, v, 1, T_MADV_COLD, 0), ESRCH);
	close(fd);

	/* zombie: the pid exists but there is no address space left */
	pid = fork();
	if (!pid)
		_exit(0);
	fd = pidfd_open_(pid);
	usleep(100000);
	CHECK_ERR(pmadvise(fd, v, 1, T_MADV_COLD, 0), ESRCH);
	waitpid(pid, NULL, 0);
	close(fd);
	/* a kernel thread has none either */
	fd = pidfd_open_(2);
	CHECK(fd >= 0, "pidfd_open kthreadd");
	CHECK_ERR(pmadvise(fd, v, 1, T_MADV_COLD, 0), ESRCH);
	close(fd);
	munmap(r[0], RN * ps);
	munmap(r[1], 2 * RN * ps);
}

static int set_caps(uint64_t mask)
{
	struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct d[2] = { { 0 }, { 0 } };

	d[0].effective = d[0].permitted = (uint32_t)mask;
	d[1].effective = d[1].permitted = (uint32_t)(mask >> 32);
	return syscall(__NR_capset, &h, d);
}

/* target: 0 root, 1 our uid, 2 our uid and not dumpable */
static void as_user(int sys_nice, char *p, pid_t tgt[3], int fd[3])
{
	struct iovec v = { p, 4 * ps };
	int self;

	CHECK(prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) == 0, "keepcaps");
	CHECK(setgid(65534) == 0 && setuid(65534) == 0, "drop uid");
	CHECK(set_caps(sys_nice ? 1ULL << CAP_SYS_NICE : 0) == 0, "capset");
	prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
	self = pidfd_open_(getpid());
	(void)tgt;

	/* Your own memory needs no capability. */
	fill(p, 4, 9);
	CHECK(pmadvise(self, &v, 1, T_MADV_PAGEOUT, 0) == (long)(4 * ps),
	      "self");
	CHECK_ERR(pmadvise(fd[0], &v, 1, T_MADV_COLD, 0), EACCES);
	if (sys_nice)
		CHECK(pmadvise(fd[1], &v, 1, T_MADV_COLD, 0) ==
		      (long)(4 * ps), "same uid with CAP_SYS_NICE");
	else
		CHECK_ERR(pmadvise(fd[1], &v, 1, T_MADV_COLD, 0), EPERM);
	CHECK_ERR(pmadvise(fd[2], &v, 1, T_MADV_COLD, 0), EACCES);
}

static void test_permissions(void)
{
	struct shared *sh = mmap(NULL, ps, PROT_READ | PROT_WRITE,
				 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	char *p = anon(4);
	pid_t tgt[3], pid;
	int fd[3], i, st, n;

	fill(p, 4, 9);
	sh->state = 0;
	for (i = 0; i < 3; i++) {
		tgt[i] = fork();
		if (!tgt[i]) {
			prctl(PR_SET_PDEATHSIG, SIGKILL);
			if (i && (setgid(65534) || setuid(65534)))
				_exit(1);
			prctl(PR_SET_DUMPABLE, i == 1, 0, 0, 0);
			__sync_add_and_fetch(&sh->state, 1);
			pause();
			_exit(0);
		}
		fd[i] = pidfd_open_(tgt[i]);
	}
	wait_for(&sh->state, 3);
	for (n = 0; n < 2; n++) {
		pid = fork();
		if (!pid) {
			failed = 0;
			as_user(n, p, tgt, fd);
			_exit(!!failed);
		}
		CHECK(waitpid(pid, &st, 0) == pid && st == 0,
		      "unprivileged %s CAP_SYS_NICE: %#x",
		      n ? "with" : "without", st);
	}
	for (i = 0; i < 3; i++) {
		kill(tgt[i], SIGKILL);
		waitpid(tgt[i], NULL, 0);
		close(fd[i]);
	}
	munmap(p, 4 * ps);
}

static void test_dying(void)
{
	static const int advice[] = { T_MADV_PAGEOUT, T_MADV_COLD,
				      MADV_WILLNEED };
	struct shared *sh = mmap(NULL, ps, PROT_READ | PROT_WRITE,
				 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	int n = 512, round, i, fd, st;
	char *p = anon(n);
	struct iovec v = { p, n * ps };

	for (round = 0; round < 24; round++) {
		pid_t pid, killer;
		long r = 0;

		sh->state = 0;
		pid = fork();
		if (!pid) {
			fill(p, n, round);
			sh->state = 1;
			for (;;)
				memset(p + (rand() % n) * ps, 1, ps);
		}
		wait_for(&sh->state, 1);
		fd = pidfd_open_(pid);
		killer = fork();
		if (!killer) {
			usleep(round * 150);
			syscall(424, fd, SIGKILL, NULL, 0);
			_exit(0);
		}
		for (i = 0; i < 2000; i++) {
			errno = 0;
			r = pmadvise(fd, &v, 1, advice[i % 3], 0);
			if (r != (long)(n * ps))
				break;
		}
		CHECK(r == -1 && errno == ESRCH, "dying target: %ld", r);
		waitpid(killer, NULL, 0);
		CHECK(waitpid(pid, &st, 0) == pid && WIFSIGNALED(st), "victim");
		close(fd);
	}
	munmap(p, n * ps);
}

static double now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static volatile int stop;
static char *race_area;
#define RACE_PAGES 512

static void *race_writer(void *arg)
{
	unsigned int id = (uintptr_t)arg, n = 0;
	unsigned int *cnt = calloc(RACE_PAGES, sizeof(*cnt));
	long bad = 0;
	int i;

	while (!stop) {
		for (i = id; i < RACE_PAGES; i += 3) {
			volatile unsigned int *w = (void *)(race_area + i * ps);

			if (cnt[i] && (w[0] != cnt[i] || w[100] != cnt[i] + 1))
				bad++;
			cnt[i] = ++n;
			w[0] = n;
			w[100] = n + 1;
			if (!(n % 64))
				sched_yield();
		}
	}
	free(cnt);
	return (void *)bad;
}

static void *race_churn(void *arg)
{
	(void)arg;
	while (!stop) {
		/* change the vma layout underneath the advisers */
		mprotect(race_area + 100 * ps, 50 * ps, PROT_READ | PROT_WRITE |
			 PROT_EXEC);
		mprotect(race_area + 100 * ps, 50 * ps, PROT_READ | PROT_WRITE);
		mlock(race_area + 300 * ps, 8 * ps);
		munlock(race_area + 300 * ps, 8 * ps);
		if (!fork())
			_exit(0);
		wait(NULL);
		usleep(1000);
	}
	return NULL;
}

/* Concurrent faults, forks and vma changes against all three advices. */
static void test_races(void)
{
	static const int advice[] = { T_MADV_PAGEOUT, T_MADV_COLD,
				      T_MADV_PAGEOUT, MADV_WILLNEED };
	pthread_t w[3], churn;
	int i, self = pidfd_open_(getpid()), pfd[2];
	struct iovec v;
	double worst[4] = { 0 }, t;
	long calls, out;
	time_t end;

	race_area = anon(RACE_PAGES);
	v.iov_base = race_area;
	v.iov_len = RACE_PAGES * ps;
	stop = 0;
	for (i = 0; i < 3; i++)
		pthread_create(&w[i], NULL, race_writer, (void *)(uintptr_t)i);
	pthread_create(&churn, NULL, race_churn, NULL);
	out = vmstat("pswpout");
	end = time(NULL) + 5;
	for (i = 0; time(NULL) < end; i++) {
		t = now();
		if (i & 1)
			madvise(race_area, RACE_PAGES * ps, advice[i / 2 % 4]);
		else
			pmadvise(self, &v, 1, advice[i / 2 % 4], 0);
		t = now() - t;
		if (t > worst[i / 2 % 4])
			worst[i / 2 % 4] = t;
	}
	calls = i;
	stop = 1;
	for (i = 0; i < 3; i++) {
		void *bad;

		pthread_join(w[i], &bad);
		CHECK(!bad, "writer %d saw %ld wrong values", i, (long)bad);
	}
	pthread_join(churn, NULL);
	out = vmstat("pswpout") - out;
	CHECK(calls > 8 && out > RACE_PAGES, "race barely ran: %ld %ld",
	      calls, out);
	printf("note: %ld pages swapped out while writers ran\n", out);
	printf("note: %ld advice calls against writers, worst ms: pageout %.0f cold %.0f pageout %.0f willneed %.0f\n",
	       calls, worst[0] * 1e3, worst[1] * 1e3, worst[2] * 1e3,
	       worst[3] * 1e3);

	/* A page with an extra reference (held by a pipe) must survive. */
	fill(race_area, 8, 11);
	CHECK(pipe(pfd) == 0, "pipe");
	{
		struct iovec io = { race_area, 4 * ps };
		char *copy = anon(4);

		CHECK(syscall(__NR_vmsplice, pfd[1], &io, 1, 0) ==
		      (long)(4 * ps), "vmsplice");
		CHECK(madvise(race_area, 8 * ps, T_MADV_PAGEOUT) == 0,
		      "PAGEOUT pinned");
		CHECK(verify(race_area, 8, 11), "pinned data in place");
		CHECK(read(pfd[0], copy, 4 * ps) == (ssize_t)(4 * ps) &&
		      verify(copy, 4, 11), "pinned data in the pipe");
		munmap(copy, 4 * ps);
	}
	close(pfd[0]);
	close(pfd[1]);
	close(self);
	munmap(race_area, RACE_PAGES * ps);
}

static long read_long(const char *path)
{
	FILE *f = fopen(path, "r");
	long v = -1;

	if (!f || fscanf(f, "%ld", &v) != 1)
		v = -1;
	if (f)
		fclose(f);
	return v;
}

/* The same in a memory cgroup, which has LRU lists of its own. */
static void test_memcg(void)
{
	const char *dir = "/tmp/madvise-memcg";
	char path[96], buf[32];
	int st, n = 1024;
	long full, low;
	pid_t pid;

	mkdir(dir, 0700);
	if (mount("none", dir, "cgroup", 0, "memory")) {
		printf("note: no memory cgroup, skipped: %s\n",
		       strerror(errno));
		return;
	}
	snprintf(path, sizeof(path), "%s/t", dir);
	CHECK(mkdir(path, 0700) == 0, "mkdir cgroup");
	pid = fork();
	if (!pid) {
		char *p;

		failed = 0;
		snprintf(path, sizeof(path), "%s/t/tasks", dir);
		snprintf(buf, sizeof(buf), "%d", getpid());
		write_str(path, buf);
		p = anon(n);
		fill(p, n, 13);
		snprintf(path, sizeof(path), "%s/t/memory.usage_in_bytes",
			 dir);
		full = read_long(path);
		CHECK(madvise(p, n * ps, T_MADV_COLD) == 0, "memcg COLD");
		CHECK(madvise(p, n * ps, T_MADV_PAGEOUT) == 0, "memcg PAGEOUT");
		low = read_long(path);
		CHECK(full - low > (long)(n * ps / 2),
		      "memcg usage %ld -> %ld", full, low);
		CHECK(verify(p, n, 13), "memcg data");
		_exit(!!failed);
	}
	CHECK(waitpid(pid, &st, 0) == pid && st == 0, "memcg child %#x", st);
	snprintf(path, sizeof(path), "%s/t", dir);
	CHECK(rmdir(path) == 0, "rmdir cgroup");
	CHECK(umount(dir) == 0, "umount cgroup");
}

int main(void)
{
	long r;

	ps = sysconf(_SC_PAGESIZE);
	alarm(50);

	r = pmadvise(-1, NULL, 0, T_MADV_COLD, 0);
	if (r == -1 && errno == ENOSYS) {
		char *p = anon(1);

		CHECK_ERR(madvise(p, ps, T_MADV_COLD), EINVAL);
		CHECK_ERR(madvise(p, ps, T_MADV_PAGEOUT), EINVAL);
		printf("FAIL: talkman-process-madvise, not built in (ENOSYS, EINVAL%s)\n",
		       failed ? " NOT as expected" : " as expected");
		return 1;
	}

	/* Without swap, PAGEOUT must keep anonymous data where it is. */
	{
		char *p = anon(16);

		fill(p, 16, 12);
		CHECK(madvise(p, 16 * ps, T_MADV_PAGEOUT) == 0, "no swap");
		CHECK(state_of(getpid(), p, 16).present == 16 &&
		      verify(p, 16, 12), "data without swap");
		munmap(p, 16 * ps);
	}
	if (swap_up()) {
		printf("FAIL: cannot set up zram swap: %s\n", strerror(errno));
		return 1;
	}
	test_cold();
	test_pageout_anon();
	test_shared_anon();
	test_file();
	test_self_errors();
	test_remote();
	test_permissions();
	test_dying();
	test_races();
	test_memcg();
	/* every page taken off the LRU has been put back or freed */
	sleep(2);	/* per-CPU counter deltas are folded every second */
	CHECK(vmstat("nr_isolated_anon") == 0 &&
	      vmstat("nr_isolated_file") == 0,
	      "isolated counters: anon %ld file %ld",
	      vmstat("nr_isolated_anon"), vmstat("nr_isolated_file"));
	swap_down();
	printf("%s: talkman-process-madvise, %d failures (%zu-bit)\n",
	       failed ? "FAIL" : "PASS", failed, sizeof(long) * 8);
	return !!failed;
}
