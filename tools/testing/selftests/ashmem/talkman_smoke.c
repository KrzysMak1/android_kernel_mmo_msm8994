/* SPDX-License-Identifier: GPL-2.0 */
/* A valid caller-owned ashmem lifecycle, not an Android or SELinux test. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/ashmem.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__aarch64__)
#define ABI "ARM64"
#elif defined(__arm__)
#define ABI "ARM32"
#else
#error "Run on ARM64 or AArch32"
#endif

static int fail(const char *where)
{
	fprintf(stderr, "VMTEST RESULT FAIL ASHMEM " ABI " %s: %s\n",
		where, errno ? strerror(errno) : "mismatch");
	return 1;
}

static int check_child(pid_t pid, const char *where)
{
	int status;
	pid_t ret;

	do {
		ret = waitpid(pid, &status, 0);
	} while (ret == -1 && errno == EINTR);

	if (ret != pid || !WIFEXITED(status) || WEXITSTATUS(status)) {
		if (ret == pid)
			errno = 0;
		return fail(where);
	}
	return 0;
}

static int check_owned_region(void)
{
	char name[ASHMEM_NAME_LEN] = "talkman-ashmem-smoke";
	long page_size = sysconf(_SC_PAGESIZE);
	unsigned char *writer;
	long mask;
	pid_t child;
	int fd;

	if (page_size <= 0)
		return fail("page size");
	fd = open("/dev/ashmem", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return fail("open plain generic node");
	if (ioctl(fd, ASHMEM_SET_NAME, name) < 0 ||
	    ioctl(fd, ASHMEM_SET_SIZE, (size_t)page_size) < 0)
		return fail("name or size");
	if (ioctl(fd, ASHMEM_GET_SIZE) != page_size)
		return fail("get size");

	writer = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE,
		      MAP_SHARED, fd, 0);
	if (writer == MAP_FAILED)
		return fail("map existing shared writer");
	writer[0] = 0x52;
	writer[1] = 0;

	if (ioctl(fd, ASHMEM_SET_PROT_MASK, (unsigned long)PROT_READ) < 0)
		return fail("reduce protection to read-only");
	mask = ioctl(fd, ASHMEM_GET_PROT_MASK);
	if (mask < 0 || !(mask & PROT_READ) || (mask & PROT_WRITE))
		return fail("read protection mask");

	/* This mapping existed before the public monotonic transition. */
	writer[1] = 0x32;
	child = fork();
	if (child < 0)
		return fail("fork read-only consumer");
	if (!child) {
		const unsigned char *reader;

		/* Do not use the inherited writer as the read-only consumer. */
		if (munmap(writer, (size_t)page_size) < 0)
			_exit(fail("consumer unmap inherited writer"));
		reader = mmap(NULL, (size_t)page_size, PROT_READ, MAP_SHARED, fd, 0);
		if (reader == MAP_FAILED)
			_exit(fail("map shared read-only consumer"));
		if (reader[0] != 0x52 || reader[1] != 0x32) {
			errno = 0;
			_exit(fail("read-only consumer value"));
		}
		if (munmap((void *)reader, (size_t)page_size) < 0)
			_exit(fail("consumer unmap"));
		close(fd);
		_exit(0);
	}
	if (check_child(child, "read-only consumer status"))
		return 1;
	if (munmap(writer, (size_t)page_size) < 0 || close(fd) < 0)
		return fail("release owned region");
	puts("ASHMEM " ABI " PASS: valid region, old writer, new read-only child");
	return 0;
}

int main(void)
{
	pid_t child;
	int ret;

	/* The generic kernel can boot with only the early printk console. */
	if (getpid() == 1 && fcntl(STDOUT_FILENO, F_GETFD) < 0) {
		int kmsg = open("/dev/kmsg", O_WRONLY);
		if (kmsg >= 0) {
			dup2(kmsg, STDOUT_FILENO);
			dup2(kmsg, STDERR_FILENO);
			if (kmsg != STDOUT_FILENO && kmsg != STDERR_FILENO)
				close(kmsg);
		}
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	if (getpid() != 1)
		return check_owned_region();

	if (mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, NULL) < 0) {
		fail("QEMU devtmpfs mount");
		goto park;
	}
	ret = check_owned_region();
	if (ret)
		goto park;

	child = fork();
	if (child < 0) {
		fail("fork AArch32 fixture");
		goto park;
	}
	if (!child) {
		execl("/arm-client", "arm-client", (char *)NULL);
		_exit(fail("execute AArch32 fixture"));
	}
	if (!check_child(child, "AArch32 fixture status"))
		puts("ASHMEM ABI PAIR PASS");

park:
	for (;;)
		pause();
}
