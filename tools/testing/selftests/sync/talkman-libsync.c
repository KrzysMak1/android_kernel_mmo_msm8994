/* SPDX-License-Identifier: Apache-2.0 */
/* Standalone normal-path smoke test of exact libsync in a disposable VM. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <android/sync.h>

/* Existing libsync fixture functions (not part of public NDK API). */
int sw_sync_timeline_create(void);
int sw_sync_timeline_inc(int fd, unsigned count);
int sw_sync_fence_create(int fd, const char *name, unsigned value);

static int check_info(int fd, const char *name, unsigned count, int signaled)
{
	struct sync_file_info *info = sync_file_info(fd);
	if (!info)
		return -1;
	int ok = info->num_fences == count &&
	         strcmp(info->name, name) == 0 &&
	         info->status == (int)(count == (unsigned)signaled);
	unsigned ready = 0;
	if (ok) {
		const struct sync_fence_info *fences = sync_get_fence_info(info);
		for (unsigned i = 0; i < count; ++i) {
			const struct sync_fence_info *f = &fences[i];
			if (strcmp(f->driver_name, "sw_sync") != 0 ||
			    (f->status != 0 && f->status != 1) ||
			    (f->status == 1 && f->timestamp_ns == 0)) {
				ok = 0;
				break;
			}
			ready += (unsigned)f->status;
		}
	}
	sync_file_info_free(info);
	return ok && ready == (unsigned)signaled ? 0 : -1;
}

#define REQUIRE(x) do { \
	if (!(x)) { \
		fprintf(stderr, "SYNC FENCE FAIL line=%d errno=%d: %s\n", \
		        __LINE__, errno, #x); \
		goto done; \
	} \
} while (0)

int main(int argc, char **argv)
{
	int t1 = -1, t2 = -1, f1 = -1, f2 = -1, merged = -1, rc = 1;
	int info_first = argc == 2 && strcmp(argv[1], "info-first") == 0;
	const char *order = info_first ? "info-first" : "merge-first";
	const unsigned bits = (unsigned)(sizeof(void *) * 8);

	REQUIRE(argc == 1 || info_first);
	REQUIRE((t1 = sw_sync_timeline_create()) >= 0);
	REQUIRE((t2 = sw_sync_timeline_create()) >= 0);
	REQUIRE((f1 = sw_sync_fence_create(t1, "own-first", 1)) >= 0);
	REQUIRE((f2 = sw_sync_fence_create(t2, "own-second", 1)) >= 0);
	if (info_first)
		REQUIRE(check_info(f1, "own-first", 1, 0) == 0);
	REQUIRE((merged = sync_merge("own-merged", f1, f2)) >= 0);
	REQUIRE(check_info(merged, "own-merged", 2, 0) == 0);
	REQUIRE(sync_wait(merged, 0) == -1 && errno == ETIME);
	printf("SYNC FENCE bits=%u %s pending points=0/2\n", bits, order);

	REQUIRE(sw_sync_timeline_inc(t1, 1) == 0);
	REQUIRE(sync_wait(f1, 50) == 0);
	REQUIRE(sync_wait(f2, 0) == -1 && errno == ETIME);
	REQUIRE(check_info(merged, "own-merged", 2, 1) == 0);
	REQUIRE(sync_wait(merged, 0) == -1 && errno == ETIME);
	printf("SYNC FENCE bits=%u %s pending points=1/2\n", bits, order);

	REQUIRE(sw_sync_timeline_inc(t2, 1) == 0);
	REQUIRE(sync_wait(f2, 50) == 0);
	REQUIRE(sync_wait(merged, 50) == 0);
	REQUIRE(check_info(merged, "own-merged", 2, 2) == 0);
	printf("SYNC FENCE bits=%u %s signaled points=2/2 PASS\n", bits, order);
	rc = 0;

done:
	if (merged >= 0) close(merged);
	if (f2 >= 0) close(f2);
	if (f1 >= 0) close(f1);
	if (t2 >= 0) close(t2);
	if (t1 >= 0) close(t1);
	return rc;
}
