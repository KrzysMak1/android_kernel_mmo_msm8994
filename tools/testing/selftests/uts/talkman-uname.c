/* SPDX-License-Identifier: GPL-2.0 */
/* Selected tasks see the configured version; writes still reach the kernel. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", \
	__FILE__, __LINE__, #x); exit(1); } } while (0)
#define FAKE "4.9.337-"

static void as(const char *comm)
{
	CHECK(prctl(PR_SET_NAME, comm) == 0);
}

int main(void)
{
	static const char * const fake[] = {
		"init", "zygote", "system_server", "bpfloader", "perfetto" };
	struct utsname real, u;
	char old[65];
	int i, j, st;

	as("other");
	CHECK(uname(&real) == 0 && !strncmp(real.release, "3.10.", 5));
	strcpy(old, real.nodename);
	for (i = 0; i < 5; i++) {
		as(fake[i]);
		CHECK(uname(&u) == 0 && !strncmp(u.release, FAKE, strlen(FAKE)));
		CHECK(!strcmp(u.release + strlen(FAKE), real.release));
		CHECK(!strcmp(u.version, real.version) && !strcmp(u.machine, real.machine));
	}
	/* The name set by init must be visible to everybody. */
	as("init");
	CHECK(sethostname("talkman-test", 12) == 0);
	as("other");
	CHECK(uname(&u) == 0 && !strcmp(u.nodename, "talkman-test"));
	CHECK(sethostname(old, strlen(old)) == 0);
	/* Mixed readers never see each other's answer. */
	for (i = 0; i < 4; i++)
		if (!fork()) {
			as(i & 1 ? "zygote" : "other");
			for (j = 0; j < 50000; j++) {
				CHECK(uname(&u) == 0);
				CHECK(!strncmp(u.release, FAKE, strlen(FAKE)) == (i & 1));
			}
			_exit(0);
		}
	for (i = 0; i < 4; i++)
		CHECK(wait(&st) > 0 && st == 0);
	puts("PASS: uname version and hostname");
	return 0;
}
