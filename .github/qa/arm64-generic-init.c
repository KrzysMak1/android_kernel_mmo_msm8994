/* SPDX-License-Identifier: GPL-2.0-only */
/* Neutral PID 1 for the isolated generic ARM64 boot QA guest only. */
#include <asm/unistd.h>
#include <linux/reboot.h>

#ifndef QA_BOOT_MARKER
#error "Provide the exact per-build marker"
#endif

static long call4(long number, long a, long b, long c, long d)
{
	register long x0 asm("x0") = a;
	register long x1 asm("x1") = b;
	register long x2 asm("x2") = c;
	register long x3 asm("x3") = d;
	register long x8 asm("x8") = number;

	asm volatile("svc 0" : "+r" (x0)
		     : "r" (x1), "r" (x2), "r" (x3), "r" (x8)
		     : "memory", "cc");
	return x0;
}

static __attribute__((noreturn)) void stop(void)
{
	call4(__NR_exit_group, 1, 0, 0, 0);
	for (;;)
		;
}

__attribute__((noreturn)) void _start(void)
{
	static const char message[] = "\n" QA_BOOT_MARKER "\n";
	unsigned long sent = 0;

	if (call4(__NR_getpid, 0, 0, 0, 0) != 1)
		stop();
	while (sent < sizeof(message) - 1) {
		long n = call4(__NR_write, 1, (long)(message + sent),
			       sizeof(message) - 1 - sent, 0);

		if (n <= 0)
			stop();
		sent += (unsigned long)n;
	}
	/* This runs only as PID 1 inside the diskless disposable guest. */
	call4(__NR_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
	      LINUX_REBOOT_CMD_POWER_OFF, 0);
	stop();
}
