/* GPL-2.0-only. Ordinary v8 Binder request/reply in a disposable QEMU guest. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/types.h>
#include <linux/types.h>
#include <linux/android/binder.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define REQ 0x13572468U
#define RESP 0x87654321U
#define CODE 41U
#define RINGSZ 131072U

static void logit(const char *msg)
{
	int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		dprintf(fd, "<5>BINDER-ABI %s\n", msg);
		close(fd);
	} else {
		dprintf(STDERR_FILENO, "BINDER-ABI %s\n", msg);
	}
}

static void die(const char *where)
{
	char line[216];
	snprintf(line, sizeof(line), "FAIL %zu-bit %s (errno=%d)",
		 sizeof(void *)*8, where, errno);
	logit(line);
	_exit(1);
}

static binder_uintptr_t binder_addr(const void *p)
{
	return (binder_uintptr_t)(uintptr_t)p;
}

static int safe_open(const char *path)
{
	struct binder_version v = {0};
	int fd = open(path, O_RDWR | O_CLOEXEC);
	if (fd < 0 || ioctl(fd, BINDER_VERSION, &v) || v.protocol_version != 8)
		die(path);
	return fd;
}

static void io(int fd, const unsigned char *wr, size_t wn,
	       unsigned char *rd, size_t rn, size_t *got)
{
	struct binder_write_read b = {
		.write_buffer = binder_addr(wr), .write_size = wn,
		.read_buffer = binder_addr(rd), .read_size = rn
	};
	int r;
	do {
		r = ioctl(fd, BINDER_WRITE_READ, &b);
	} while (r < 0 && errno == EINTR);
	if (r < 0 || b.write_consumed != wn || b.read_consumed > rn)
		die("BINDER_WRITE_READ");
	if (got)
		*got = b.read_consumed;
}

static void write_cmd(int fd, uint32_t cmd, const void *p, size_t n)
{
	unsigned char wr[4 + sizeof(struct binder_transaction_data)];
	if (n > sizeof(wr) - 4)
		die("oversized command");
	memcpy(wr, &cmd, 4);
	if (n)
		memcpy(wr + 4, p, n);
	io(fd, wr, 4 + n, NULL, 0, NULL);
}

static void tx(int fd, uint32_t cmd, uint32_t payload)
{
	struct binder_transaction_data t;
	memset(&t, 0, sizeof(t));
	t.code = CODE;
	t.data_size = sizeof(payload);
	t.data.ptr.buffer = binder_addr(&payload);
	write_cmd(fd, cmd, &t, sizeof(t));
}

static void read_msg(int fd, uint32_t want, uint32_t expected, const void *ring)
{
	for (int retry = 0; retry < 10; ++retry) {
		unsigned char rd[256];
		size_t n, pos = 0;
		io(fd, NULL, 0, rd, sizeof(rd), &n);
		while (pos < n) {
			uint32_t cmd;
			struct binder_transaction_data t;
			uint32_t payload;
			uint64_t offset;
			if (n - pos < sizeof(cmd))
				die("short command");
			memcpy(&cmd, rd + pos, sizeof(cmd));
			pos += sizeof(cmd);
			switch (cmd) {
			case BR_NOOP: case BR_SPAWN_LOOPER: case BR_TRANSACTION_COMPLETE:
				continue;
			case BR_TRANSACTION: case BR_REPLY:
				if (cmd != want || n - pos < sizeof(t))
					die("unexpected message");
				memcpy(&t, rd + pos, sizeof(t));
				if (t.data.ptr.buffer < binder_addr(ring))
					die("mapped response starts too low");
				offset = t.data.ptr.buffer - binder_addr(ring);
				if (offset > RINGSZ - sizeof(payload) ||
				    t.data_size != sizeof(payload) || t.offsets_size != 0 ||
				    (cmd == BR_TRANSACTION && t.code != CODE))
					die("malformed response");
				memcpy(&payload, (const unsigned char *)ring + offset, sizeof(payload));
				if (payload != expected)
					die("request/reply content mismatch");
				write_cmd(fd, BC_FREE_BUFFER, &t.data.ptr.buffer, sizeof(t.data.ptr.buffer));
				return;
			default:
				die("unexpected binder return code");
			}
		}
	}
	die("message not observed");
}

static int open_ring(void **ring)
{
	int fd = safe_open("/dev/vndbinder");
	*ring = mmap(NULL, RINGSZ, PROT_READ, MAP_PRIVATE, fd, 0);
	if (*ring == MAP_FAILED)
		die("binder mmap");
	return fd;
}

int main(int argc, char **argv)
{
	/* Restrict even accidental execution to this disposable harness. */
	struct utsname uts;
	pid_t child;
	void *ring;
	int fd, status, zero = 0;
	if (uname(&uts) || strcmp(uts.release, "3.10.108-qemu-stacked") ||
	    sizeof(struct binder_write_read) != 48 ||
	    sizeof(struct binder_transaction_data) != 64)
		return 78;
	alarm(15);
	if (sizeof(void *) == 4) {
		if (argc != 2 || strcmp(argv[1], "binder-guest-client"))
			return 78;
		close(safe_open("/dev/binder"));
		close(safe_open("/dev/hwbinder"));
		fd = open_ring(&ring);
		tx(fd, BC_TRANSACTION, REQ);
		read_msg(fd, BR_REPLY, RESP, ring);
		munmap(ring, RINGSZ);
		close(fd);
		logit("32-bit three devices protocol=8 and exact 64-bit reply PASS");
		return 0;
	}
	if (getpid() != 1)
		return 78;
	if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) && errno != EBUSY)
		die("mount devtmpfs");
	close(safe_open("/dev/binder"));
	close(safe_open("/dev/hwbinder"));
	fd = open_ring(&ring);
	logit("64-bit three devices protocol=8 PASS");
	if (ioctl(fd, BINDER_SET_CONTEXT_MGR, &zero))
		die("test-only context manager");
	write_cmd(fd, BC_ENTER_LOOPER, NULL, 0);
	child = fork();
	if (child < 0)
		die("fork");
	if (!child) {
		execl("/arm-client", "arm-client", "binder-guest-client", (char *)NULL);
		die("exec ARM");
	}
	read_msg(fd, BR_TRANSACTION, REQ, ring);
	tx(fd, BC_REPLY, RESP);
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status))
		die("32-bit client failed");
	munmap(ring, RINGSZ);
	close(fd);
	logit("RESULT PASS real ARM32-to-ARM64 request and reply");
	sync();
	reboot(RB_POWER_OFF);
	pause();
	return 0;
}
