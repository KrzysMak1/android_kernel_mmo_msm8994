/*
 * talkman: ext4 encryption with the filesystem keyring and v2 policies.
 * Needs root and an empty ext4 image with the encrypt feature in /fs.img
 * (mke2fs -O encrypt,^64bit,^metadata_csum -b 4096 -I 256). The image is
 * modified; use it only in a throw-away guest.
 *
 * Section "legacy" uses only the old interface and must pass on the base
 * kernel as well. All other sections need CONFIG_TALKMAN_EXT4_FSCRYPT_KEYRING.
 */
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include "fscrypt-lib.h"

#define IMG "/fs.img"
#define M "/mnt"
#define XTS FSCRYPT_MODE_AES_256_XTS
#define CTS FSCRYPT_MODE_AES_256_CTS
#define ADIANTUM FSCRYPT_MODE_ADIANTUM

union spec_u { uint8_t d[8]; uint8_t id[16]; };

static int root_fd(void)
{
	int fd = open(M, O_RDONLY);

	if (fd < 0)
		die("open mount point");
	return fd;
}
static void spec_desc(struct fscrypt_key_specifier *s, const uint8_t *d)
{
	memset(s, 0, sizeof(*s));
	s->type = FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR;
	memcpy(s->u.descriptor, d, 8);
}
static void spec_id(struct fscrypt_key_specifier *s, const uint8_t *id)
{
	memset(s, 0, sizeof(*s));
	s->type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
	memcpy(s->u.identifier, id, 16);
}
/* the key bytes follow the fixed part of the argument */
struct add_arg { struct fscrypt_add_key_arg a; uint8_t raw[80]; };
static void fill_add(struct add_arg *x, const uint8_t *desc, const uint8_t *key,
		     int size)
{
	memset(x, 0, sizeof(*x));
	if (desc)
		spec_desc(&x->a.key_spec, desc);
	else
		x->a.key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
	x->a.raw_size = size;
	memcpy(x->raw, key, size > 80 ? 80 : size);
}
static int add_desc(const uint8_t *desc, const uint8_t *key)
{
	struct add_arg x;
	int fd = root_fd(), r, e;

	fill_add(&x, desc, key, 64);
	r = ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, &x);
	e = errno; close(fd); errno = e;
	return r;
}
static int add_id(const uint8_t *key, uint8_t *id)
{
	struct add_arg x;
	int fd = root_fd(), r, e;

	fill_add(&x, NULL, key, 64);
	r = ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, &x);
	e = errno; close(fd); errno = e;
	if (!r)
		memcpy(id, x.a.key_spec.u.identifier, 16);
	return r;
}
/* returns removal flags, or -1 */
static int remove_key(const struct fscrypt_key_specifier *s, int all)
{
	struct fscrypt_remove_key_arg a = { .key_spec = *s };
	int fd = root_fd(), r, e;

	a.removal_status_flags = 0xffffffff;
	r = ioctl(fd, all ? FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS :
		  FS_IOC_REMOVE_ENCRYPTION_KEY, &a);
	e = errno; close(fd); errno = e;
	return r ? -1 : (int)a.removal_status_flags;
}
/* The removal must succeed with exactly these status flags. */
#define EXPECT_REMOVE(s, all, want) do { \
	errno = 0; int f_ = remove_key(s, all); int e_ = errno; \
	if (f_ != (int)(want)) \
		printf("note: removal flags %d errno %d\n", f_, e_); \
	EXPECT(f_ == (int)(want)); \
} while (0)
static int key_status(const struct fscrypt_key_specifier *s,
		      struct fscrypt_get_key_status_arg *a)
{
	int fd = root_fd(), r;

	memset(a, 0, sizeof(*a));
	a->key_spec = *s;
	r = ioctl(fd, FS_IOC_GET_ENCRYPTION_KEY_STATUS, a);
	close(fd);
	return r ? -1 : (int)a->status;
}
static int status_of(const struct fscrypt_key_specifier *s)
{
	struct fscrypt_get_key_status_arg a;

	return key_status(s, &a);
}
static int set_policy_v2(const char *dir, const uint8_t *id, int contents,
			 int names, int flags)
{
	struct fscrypt_policy_v2 p = { .version = FSCRYPT_POLICY_V2,
		.contents_encryption_mode = contents,
		.filenames_encryption_mode = names, .flags = flags };
	int fd = open(dir, O_RDONLY), r, e;

	if (fd < 0)
		return -1;
	memcpy(p.master_key_identifier, id, 16);
	r = ioctl(fd, FS_IOC_SET_ENCRYPTION_POLICY, &p);
	e = errno; close(fd); errno = e;
	return r;
}
static int get_policy_ex(const char *path, struct fscrypt_get_policy_ex_arg *a)
{
	int fd = open(path, O_RDONLY), r, e;

	if (fd < 0)
		return -1;
	a->policy_size = sizeof(a->policy);
	r = ioctl(fd, FS_IOC_GET_ENCRYPTION_POLICY_EX, a);
	e = errno; close(fd); errno = e;
	return r;
}
static int get_policy_old(const char *path, struct fscrypt_policy_v1 *p)
{
	int fd = open(path, O_RDONLY), r, e;

	if (fd < 0)
		return -1;
	r = ioctl(fd, FS_IOC_GET_ENCRYPTION_POLICY, p);
	e = errno; close(fd); errno = e;
	return r;
}
static void remount(void)
{
	img_umount(M);
	img_mount(IMG, M);
}
static void drop_caches(void)
{
	int fd = open("/proc/sys/vm/drop_caches", O_WRONLY);

	sync();
	if (fd < 0 || write(fd, "3", 1) != 1)
		die("drop_caches");
	close(fd);
}
/*
 * Drop unused dentries and their inodes without writing anything out first.
 * This kernel does not shrink a superblock with only a few cached objects, so
 * give it a ballast of negative dentries.
 */
static void drop_slab(void)
{
	int fd, i;

	for (i = 0; i < 4000; i++) {
		char p[64];
		struct stat sb;

		snprintf(p, sizeof(p), M "/no-such-file-%d", i);
		stat(p, &sb);
	}
	fd = open("/proc/sys/vm/drop_caches", O_WRONLY);
	/* a recently used dentry survives the first pass */
	for (i = 0; i < 4; i++)
		if (fd < 0 || pwrite(fd, "2", 1, 0) != 1)
			die("drop_caches");
	close(fd);
}
/* Run fn in a child with uid/gid 'uid'; the child's failures are ours. */
static void as_user(int uid, void (*fn)(void *), void *arg)
{
	int pfd[2], st, res[2];
	pid_t c;

	if (pipe(pfd))
		die("pipe");
	c = fork();
	if (!c) {
		if (setgid(uid) || setuid(uid))
			die("setuid");
		failures = checks = 0;
		fn(arg);
		res[0] = checks; res[1] = failures;
		if (write(pfd[1], res, sizeof(res)) != sizeof(res))
			_exit(2);
		_exit(0);
	}
	close(pfd[1]);
	if (read(pfd[0], res, sizeof(res)) == sizeof(res)) {
		checks += res[0];
		failures += res[1];
	} else {
		EXPECT(!"child died");
	}
	close(pfd[0]);
	waitpid(c, &st, 0);
}

/* ---------------------------------------------------------------- legacy */
static uint8_t kl[64], dl[8];	/* legacy logon key */

static void test_legacy(void)
{
	struct fscrypt_policy_v1 p;
	struct tree t;

	section = "legacy";
	fill_key(kl, 1);
	descriptor_of(0x10, dl);
	new_session_keyring();
	EXPECT(add_logon_key(dl, kl) > 0);
	mkdir(M "/legacy", 0755);
	EXPECT(!set_policy_v1(M "/legacy", dl, XTS, CTS, 0));
	EXPECT(!set_policy_v1(M "/legacy", dl, XTS, CTS, 0)); /* same again */
	EXPECT(set_policy_v1(M "/legacy", dl, XTS, CTS, 2) != 0);
	memset(&p, 0, sizeof(p));
	EXPECT(!get_policy_old(M "/legacy", &p));
	EXPECT(p.version == 0 && p.contents_encryption_mode == XTS &&
	       !memcmp(p.master_key_descriptor, dl, 8));
	make_tree(M "/legacy", &t, 1);
	check_tree(M "/legacy", 1);
	img_umount(M);
	verify_raw_tree(IMG, &t, kl, KDF_V1, dl, 1);
	img_mount(IMG, M);
	/* the key is still in our session keyring, so the tree is usable */
	check_tree(M "/legacy", 1);
}

/* ---------------------------------------------- v1 in the filesystem keyring */
static uint8_t kf[64], df[8];

static void test_fskey_v1(void)
{
	struct fscrypt_key_specifier s;
	struct fscrypt_get_key_status_arg st;
	struct tree t;
	int fd;

	section = "v1-fskey";
	fill_key(kf, 2);
	descriptor_of(0x20, df);
	spec_desc(&s, df);
	EXPECT(status_of(&s) == FSCRYPT_KEY_STATUS_ABSENT);
	EXPECT(!add_desc(df, kf));
	EXPECT(!add_desc(df, kf)); /* idempotent */
	EXPECT(key_status(&s, &st) == FSCRYPT_KEY_STATUS_PRESENT);
	EXPECT(st.user_count == 0 && st.status_flags == 0);
	mkdir(M "/v1", 0755);
	EXPECT(!set_policy_v1(M "/v1", df, XTS, CTS, 0));
	make_tree(M "/v1", &t, 2);
	check_tree(M "/v1", 2);
	/* remount drops the key: it lives in the superblock */
	remount();
	EXPECT(status_of(&s) == FSCRYPT_KEY_STATUS_ABSENT);
	check_locked(M "/v1");
	img_umount(M);
	verify_raw_tree(IMG, &t, kf, KDF_V1, df, 2);
	img_mount(IMG, M);
	drop_caches();
	check_locked(M "/v1");
	/* adding the key makes the already looked up tree readable */
	EXPECT(!add_desc(df, kf));
	check_tree(M "/v1", 2);
	/* and removing it locks it again, without a remount */
	EXPECT_REMOVE(&s, 0, 0);
	EXPECT(status_of(&s) == FSCRYPT_KEY_STATUS_ABSENT);
	check_locked(M "/v1");
	EXPECT_ERR(remove_key(&s, 0), ENOKEY);
	EXPECT(!add_desc(df, kf));
	check_tree(M "/v1", 2);
	EXPECT_REMOVE(&s, 1, 0);
	check_locked(M "/v1");

	/* a legacy tree also works with its key added to the filesystem */
	section = "v1-fskey-on-legacy-tree";
	new_session_keyring();
	remount();
	check_locked(M "/legacy");
	spec_desc(&s, dl);
	EXPECT(!add_desc(dl, kl));
	check_tree(M "/legacy", 1);
	/* rewrite one file through the new path; contents must not change */
	{
		uint8_t data[DLEN], ctx[64], disk[BS], want[BS];
		uint32_t ino = ino_of(M "/legacy/file");

		fill_data(data, DLEN, 1);
		fd = open(M "/legacy/file", O_WRONLY);
		EXPECT(fd >= 0 && write(fd, data, DLEN) == DLEN);
		close(fd);
		img_umount(M);
		raw_fd = open(IMG, O_RDONLY);
		EXPECT(raw_context(ino, ctx, sizeof(ctx)) == 28);
		raw_read(raw_bmap(ino, 1) * BS, disk, BS);
		expected_crypt(kl, KDF_V1, ctx, 0, 1, data + BS, want, BS);
		EXPECT(!memcmp(disk, want, BS));
		close(raw_fd);
		img_mount(IMG, M);
	}
	/* a key of the wrong bytes under the same name gives other plaintext */
	{
		uint8_t bad[64];

		fill_key(bad, 99);
		spec_desc(&s, dl);
		EXPECT(!add_desc(dl, bad));
		EXPECT(access(M "/legacy/file", F_OK) != 0);
		EXPECT_REMOVE(&s, 0, 0);
	}
}

/* ----------------------------------------------------------------------- v2 */
static uint8_t k2[64], id2[16];

static void test_v2(void)
{
	struct fscrypt_key_specifier s;
	struct fscrypt_get_key_status_arg st;
	struct fscrypt_get_policy_ex_arg ex;
	struct fscrypt_policy_v1 p1;
	uint8_t want_id[16], id[16], vec[64];
	struct tree t;

	section = "hkdf";
	/* Computed with Python hmac/hashlib for the key bytes 0, 1 .. 63. */
	{
		static const uint8_t py_id[16] = {
			0x86, 0x99, 0xc2, 0xc5, 0x37, 0x07, 0x40, 0x5d,
			0xa5, 0xab, 0xa5, 0xae, 0x4d, 0x85, 0x83, 0xc0 };
		int i;

		for (i = 0; i < 64; i++)
			vec[i] = i;
		fs_hkdf(vec, 64, 1, NULL, 0, want_id, 16);
		EXPECT(!memcmp(want_id, py_id, 16));
		EXPECT(!add_id(vec, id));
		EXPECT(!memcmp(id, py_id, 16));
		spec_id(&s, id);
		EXPECT_REMOVE(&s, 0, 0);
	}

	section = "v2";
	fill_key(k2, 3);
	fs_hkdf(k2, 64, 1, NULL, 0, want_id, 16);
	mkdir(M "/v2", 0755);
	/* without the key only CAP_FOWNER may set the policy; see "users" */
	EXPECT(!add_id(k2, id2));
	EXPECT(!memcmp(id2, want_id, 16));
	spec_id(&s, id2);
	EXPECT(key_status(&s, &st) == FSCRYPT_KEY_STATUS_PRESENT);
	EXPECT(st.user_count == 1 &&
	       st.status_flags == FSCRYPT_KEY_STATUS_FLAG_ADDED_BY_SELF);
	EXPECT(!set_policy_v2(M "/v2", id2, XTS, CTS, 2 /* PAD_16 */));
	EXPECT(!set_policy_v2(M "/v2", id2, XTS, CTS, 2));
	EXPECT_ERR(set_policy_v2(M "/v2", id2, XTS, CTS, 3), EEXIST);
	EXPECT_ERR(set_policy_v1(M "/v2", id2, XTS, CTS, 2), EEXIST);
	EXPECT_ERR(set_policy_v2(M "/v1", id2, XTS, CTS, 0), EEXIST);
	memset(&ex, 0, sizeof(ex));
	EXPECT(!get_policy_ex(M "/v2", &ex));
	EXPECT(ex.policy_size == sizeof(ex.policy.v2) && ex.policy.version == 2 &&
	       ex.policy.v2.flags == 2 &&
	       ex.policy.v2.contents_encryption_mode == XTS &&
	       ex.policy.v2.filenames_encryption_mode == CTS &&
	       !memcmp(ex.policy.v2.master_key_identifier, id2, 16));
	/* libfscrypt relies on EINVAL here to mean "encrypted, newer policy" */
	EXPECT_ERR(get_policy_old(M "/v2", &p1), EINVAL);
	memset(&ex, 0, sizeof(ex));
	EXPECT(!get_policy_ex(M "/v1", &ex));
	EXPECT(ex.policy_size == sizeof(ex.policy.v1) && ex.policy.version == 0 &&
	       !memcmp(ex.policy.v1.master_key_descriptor, df, 8));
	make_tree(M "/v2", &t, 3);
	check_tree(M "/v2", 3);
	EXPECT(!get_policy_ex(M "/v2/file", &ex) && ex.policy.version == 2);
	EXPECT_REMOVE(&s, 0, 0);
	EXPECT(status_of(&s) == FSCRYPT_KEY_STATUS_ABSENT);
	check_locked(M "/v2");
	img_umount(M);
	verify_raw_tree(IMG, &t, k2, KDF_V2, id2, 3);
	img_mount(IMG, M);
	check_locked(M "/v2");
	EXPECT(!get_policy_ex(M "/v2", &ex) && ex.policy.version == 2);
	/* the v1 descriptor interface must not unlock a v2 tree */
	EXPECT(!add_desc(id2, k2));
	EXPECT(add_logon_key(id2, k2) > 0);
	EXPECT(access(M "/v2/file", F_OK) != 0);
	spec_desc(&s, id2);
	EXPECT_REMOVE(&s, 0, 0);
	new_session_keyring();
	EXPECT(!add_id(k2, id));
	check_tree(M "/v2", 3);

	/* moving files between trees with different policies is refused */
	EXPECT(!add_desc(df, kf));
	EXPECT_ERR(rename(M "/v1/file", M "/v2/moved"), EPERM);
	EXPECT_ERR(rename(M "/v2/file", M "/v1/moved"), EPERM);
	EXPECT_ERR(link(M "/v2/file", M "/v1/linked"), EPERM);
	EXPECT(!rename(M "/v2/file", M "/v2/sub/moved"));
	EXPECT(!rename(M "/v2/sub/moved", M "/v2/file"));
	spec_desc(&s, df);
	EXPECT_REMOVE(&s, 0, 0);
	spec_id(&s, id2);
	EXPECT_REMOVE(&s, 0, 0);
}

/* ------------------------------------------------------------------ direct */
static void test_direct(void)
{
	uint8_t k[64], d[8];
	struct fscrypt_key_specifier s;
	struct tree t;

	uint8_t id[16];

	section = "v2-adiantum-direct";
	fill_key(k, 4);
	EXPECT(!add_id(k, id));
	spec_id(&s, id);
	mkdir(M "/ad2", 0755);
	EXPECT_ERR(set_policy_v2(M "/ad2", id, XTS, CTS, FSCRYPT_POLICY_FLAG_DIRECT_KEY), EINVAL);
	EXPECT(!set_policy_v2(M "/ad2", id, ADIANTUM, ADIANTUM,
			      FSCRYPT_POLICY_FLAG_DIRECT_KEY | 3));
	make_tree(M "/ad2", &t, 4);
	check_tree(M "/ad2", 4);
	EXPECT_REMOVE(&s, 0, 0);
	check_locked(M "/ad2");
	img_umount(M);
	verify_raw_tree(IMG, &t, k, KDF_V2_DIRECT, id, 4);
	img_mount(IMG, M);


	section = "v1-adiantum-direct";
	fill_key(k, 5);
	descriptor_of(0x50, d);
	spec_desc(&s, d);
	EXPECT(!add_desc(d, k));
	mkdir(M "/ad1", 0755);
	EXPECT(!set_policy_v1(M "/ad1", d, ADIANTUM, ADIANTUM,
			      FSCRYPT_POLICY_FLAG_DIRECT_KEY | 3));
	make_tree(M "/ad1", &t, 5);
	check_tree(M "/ad1", 5);
	EXPECT_REMOVE(&s, 0, 0);
	check_locked(M "/ad1");
	img_umount(M);
	verify_raw_tree(IMG, &t, k, KDF_V1_DIRECT, d, 5);
	img_mount(IMG, M);
}

/* ------------------------------------------ keys of either policy version */
static void add_ver(int ver, const uint8_t *k, uint8_t *id,
		    struct fscrypt_key_specifier *s)
{
	if (ver == 1) {
		EXPECT(!add_desc(id, k));
		spec_desc(s, id);
	} else {
		EXPECT(!add_id(k, id));
		spec_id(s, id);
	}
}
static int readd(int ver, const uint8_t *k, uint8_t *id)
{
	if (ver == 2)
		return add_id(k, id);
	return add_desc(id, k);
}
static void set_policy_ver(int ver, const char *dir, const uint8_t *id)
{
	if (ver == 1)
		EXPECT(!set_policy_v1(dir, id, XTS, CTS, 2));
	else
		EXPECT(!set_policy_v2(dir, id, XTS, CTS, 2));
}

/* ------------------------------------------------- files busy at removal */
static void test_busy(int ver)
{
	uint8_t k[64], id[16], data[DLEN], data2[DLEN], buf[DLEN], *map;
	struct fscrypt_key_specifier s;
	struct fscrypt_get_key_status_arg st;
	struct tree t;
	int fd, wfd, mfd, pfd[2];
	pid_t c;

	section = ver == 1 ? "v1-busy" : "v2-busy";
	fill_key(k, 6 + ver);
	descriptor_of(0x60, id);
	add_ver(ver, k, id, &s);
	mkdir(M "/busy", 0755);
	set_policy_ver(ver, M "/busy", id);
	make_tree(M "/busy", &t, 6);
	EXPECT(!write_file(M "/busy/mapped", "0123456789", 10));
	fill_data(data, DLEN, 6);
	fill_data(data2, DLEN, 7);

	fd = open(M "/busy/file", O_RDWR);
	EXPECT(fd >= 0);
	EXPECT(remove_key(&s, 0) == FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY);
	EXPECT(key_status(&s, &st) == FSCRYPT_KEY_STATUS_INCOMPLETELY_REMOVED);
	EXPECT(st.user_count == 0);
	/* the open file keeps working */
	EXPECT(pread(fd, buf, DLEN, 0) == DLEN && !memcmp(buf, data, DLEN));
	/* nothing new can be created or opened */
	EXPECT_ERR(open(M "/busy/created", O_WRONLY | O_CREAT, 0600), ENOKEY);
	EXPECT_ERR(mkdir(M "/busy/newdir", 0700), ENOKEY);
	EXPECT_ERR(symlink("x", M "/busy/newlink"), ENOKEY);
	EXPECT(open(M "/busy/sub/inner", O_RDONLY) < 0);
	/* dirtied after the removal: must reach the disk, not be discarded */
	EXPECT(pwrite(fd, data2, DLEN, 0) == DLEN);
	EXPECT(!close(fd));
	drop_slab();
	EXPECT(!readd(ver, k, id));
	EXPECT(status_of(&s) == FSCRYPT_KEY_STATUS_PRESENT);
	EXPECT(!check_file(M "/busy/file", data2, DLEN));

	/* the same through a shared mapping */
	mfd = open(M "/busy/mapped", O_RDWR);
	map = mmap(NULL, BS, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
	EXPECT(map != MAP_FAILED);
	close(mfd);
	EXPECT(remove_key(&s, 0) == FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY);
	memcpy(map, "abcdefghij", 10);
	EXPECT(!munmap(map, BS));
	drop_slab();
	EXPECT_REMOVE(&s, 0, 0);
	EXPECT(status_of(&s) == FSCRYPT_KEY_STATUS_ABSENT);
	EXPECT(!readd(ver, k, id));
	EXPECT(!check_file(M "/busy/mapped", "abcdefghij", 10));

	/* a working directory keeps it busy; a second removal finishes it */
	if (pipe(pfd))
		die("pipe");
	c = fork();
	if (!c) {
		char x;

		close(pfd[1]);
		if (chdir(M "/busy/sub"))
			_exit(1);
		if (read(pfd[0], &x, 1) < 0)
			_exit(1);
		_exit(0);
	}
	close(pfd[0]);
	usleep(200000);
	EXPECT(remove_key(&s, 0) == FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY);
	EXPECT(open(M "/busy/file", O_RDONLY) < 0);
	close(pfd[1]);
	waitpid(c, NULL, 0);
	EXPECT_REMOVE(&s, 0, 0);
	EXPECT(status_of(&s) == FSCRYPT_KEY_STATUS_ABSENT);
	EXPECT(access(M "/busy/file", F_OK) != 0);
	EXPECT(access(M "/busy/sub", F_OK) != 0);

	/* unmount while files are cached and the key is present */
	EXPECT(!readd(ver, k, id));
	wfd = open(M "/busy/file", O_RDONLY);
	EXPECT(wfd >= 0 && read(wfd, buf, 16) == 16);
	EXPECT_ERR(umount(M), EBUSY);
	close(wfd);
	remount();
	EXPECT(status_of(&s) == FSCRYPT_KEY_STATUS_ABSENT);
	EXPECT(access(M "/busy/file", F_OK) != 0);
	/* out of the way of the next run */
	EXPECT(!rename(M "/busy", ver == 1 ? M "/busy-v1" : M "/busy-v2"));
}

/* ------------------------------------------------------- users and quota */
struct uargs { uint8_t k[64], id[16]; };

static void user_checks_before(void *arg)
{
	struct uargs *u = arg;
	struct fscrypt_key_specifier s;
	struct fscrypt_get_key_status_arg st;
	uint8_t d[8] = { 1 }, id[16];

	spec_id(&s, u->id);
	/* descriptor keys are root only */
	EXPECT_ERR(add_desc(d, u->k), EACCES);
	spec_desc(&s, d);
	EXPECT_ERR(remove_key(&s, 0), EACCES);
	spec_id(&s, u->id);
	EXPECT_ERR(remove_key(&s, 1), EACCES);
	/* added by someone else: may not use it for a policy or remove it */
	EXPECT(key_status(&s, &st) == FSCRYPT_KEY_STATUS_PRESENT);
	EXPECT(st.user_count == 1 && st.status_flags == 0);
	EXPECT_ERR(remove_key(&s, 0), ENOKEY);
	EXPECT_ERR(set_policy_v2(M "/mine", u->id, XTS, CTS, 2), ENOKEY);
	EXPECT_ERR(set_policy_v2(M "/notmine", u->id, XTS, CTS, 2), EACCES);
	/* proving knowledge of the key gives this user a claim */
	EXPECT(!add_id(u->k, id));
	EXPECT(key_status(&s, &st) == FSCRYPT_KEY_STATUS_PRESENT);
	EXPECT(st.user_count == 2 &&
	       st.status_flags == FSCRYPT_KEY_STATUS_FLAG_ADDED_BY_SELF);
	EXPECT(!set_policy_v2(M "/mine", u->id, XTS, CTS, 2));
	EXPECT(!write_file(M "/mine/f", "mine", 4));
}
static void user_checks_remove(void *arg)
{
	struct uargs *u = arg;
	struct fscrypt_key_specifier s;

	spec_id(&s, u->id);
	EXPECT(remove_key(&s, 0) == FSCRYPT_KEY_REMOVAL_STATUS_FLAG_OTHER_USERS);
	EXPECT_ERR(remove_key(&s, 0), ENOKEY);
}
static void user_quota(void *arg)
{
	uint8_t k[64], id[16];
	int i, r = 0;

	(void)arg;
	for (i = 0; i < 4000; i++) {
		fill_key(k, 1000);
		memcpy(k, &i, sizeof(i));
		r = add_id(k, id);
		if (r)
			break;
	}
	EXPECT(r && errno == EDQUOT);
	EXPECT(i > 10 && i < 1000);
	printf("note: an unprivileged user got %d keys before EDQUOT\n", i);
}

static void test_users(void)
{
	struct uargs u;
	struct fscrypt_key_specifier s;
	struct fscrypt_get_key_status_arg st;
	uint8_t none[16] = { 7 };

	section = "users";
	fill_key(u.k, 8);
	EXPECT(!add_id(u.k, u.id));
	spec_id(&s, u.id);
	mkdir(M "/mine", 0700);
	EXPECT(!chown(M "/mine", 1000, 1000));
	mkdir(M "/notmine", 0755);
	chmod(M, 0755);
	as_user(1000, user_checks_before, &u);
	EXPECT(key_status(&s, &st) == FSCRYPT_KEY_STATUS_PRESENT && st.user_count == 2);
	as_user(1000, user_checks_remove, &u);
	EXPECT(key_status(&s, &st) == FSCRYPT_KEY_STATUS_PRESENT && st.user_count == 1);
	EXPECT(!check_file(M "/mine/f", "mine", 4));
	/* root's REMOVE_ALL_USERS drops every claim */
	as_user(1001, user_quota, NULL);
	EXPECT_REMOVE(&s, 1, 0);
	EXPECT(status_of(&s) == FSCRYPT_KEY_STATUS_ABSENT);
	/* CAP_FOWNER may set a policy for a key that was never added */
	mkdir(M "/later", 0755);
	EXPECT(!set_policy_v2(M "/later", none, XTS, CTS, 2));
	/* nothing can be created without the key */
	EXPECT(open(M "/later/f", O_WRONLY | O_CREAT, 0600) < 0);
	remount();
}

/* ------------------------------------------------------- invalid requests */
static void unprivileged_v1(void *arg)
{
	uint8_t k[64];
	const uint8_t *d = arg;
	struct fscrypt_key_specifier sp;

	fill_key(k, 12);
	spec_desc(&sp, d);
	EXPECT_ERR(add_desc(d, k), EACCES);
	EXPECT_ERR(remove_key(&sp, 0), EACCES);
	EXPECT_ERR(remove_key(&sp, 1), EACCES);
}

static void test_invalid(void)
{
	struct add_arg x;
	struct fscrypt_key_specifier s;
	struct fscrypt_remove_key_arg rm;
	struct fscrypt_get_key_status_arg st;
	uint8_t k[64], d[8] = { 3 };
	int fd = root_fd();
	struct fscrypt_get_policy_ex_arg ex;
	struct fscrypt_policy_v2 p2;
	uint8_t id[16];
	int i, v2dir;

	section = "invalid";
	fill_key(k, 9);
#define ADD_BAD(change, err) do { fill_add(&x, d, k, 64); change; \
	EXPECT_ERR(ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, &x), err); } while (0)
	ADD_BAD(x.a.raw_size = 15, EINVAL);
	ADD_BAD(x.a.raw_size = 0, EINVAL);
	ADD_BAD(x.a.raw_size = 65, EINVAL);
	ADD_BAD(x.a.key_spec.type = 0, EINVAL);
	ADD_BAD(x.a.key_spec.type = 3, EINVAL);
	ADD_BAD(x.a.key_spec.__reserved = 1, EINVAL);
	ADD_BAD(x.a.key_id = 1, EINVAL);
	ADD_BAD(x.a.__reserved[6] = 1, EINVAL);
	ADD_BAD(x.a.__flags = __FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED, EINVAL);
	EXPECT_ERR(ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, NULL), EFAULT);

	memset(&rm, 0, sizeof(rm));
	spec_desc(&rm.key_spec, d);
	rm.__reserved[4] = 1;
	EXPECT_ERR(ioctl(fd, FS_IOC_REMOVE_ENCRYPTION_KEY, &rm), EINVAL);
	memset(&st, 0, sizeof(st));
	spec_desc(&st.key_spec, d);
	st.__reserved[5] = 1;
	EXPECT_ERR(ioctl(fd, FS_IOC_GET_ENCRYPTION_KEY_STATUS, &st), EINVAL);
	spec_desc(&s, d);
	EXPECT_ERR(remove_key(&s, 0), ENOKEY);

	/* a short key is accepted but too small for AES-256-XTS */
	fill_add(&x, d, k, 32);
	EXPECT(!ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, &x));
	mkdir(M "/short", 0755);
	EXPECT(!set_policy_v1(M "/short", d, XTS, CTS, 0));
	EXPECT_ERR(open(M "/short/f", O_WRONLY | O_CREAT, 0600), ENOKEY);
	EXPECT(remove_key(&s, 0) >= 0);

	/* descriptors are chosen by the caller: root only */
	as_user(1000, unprivileged_v1, d);

	EXPECT(!add_id(k, id));
	mkdir(M "/inv", 0755);
	v2dir = open(M "/inv", O_RDONLY);
#define SET_BAD(change) do { memset(&p2, 0, sizeof(p2)); p2.version = 2; \
	p2.contents_encryption_mode = XTS; p2.filenames_encryption_mode = CTS; \
	memcpy(p2.master_key_identifier, id, 16); change; \
	EXPECT_ERR(ioctl(v2dir, FS_IOC_SET_ENCRYPTION_POLICY, &p2), EINVAL); } while (0)
	SET_BAD(p2.version = 1);
	SET_BAD(p2.version = 3);
	SET_BAD(p2.__reserved[0] = 1);
	SET_BAD(p2.__reserved[2] = 1);
	SET_BAD(p2.log2_data_unit_size = 12);
	SET_BAD(p2.flags = FSCRYPT_POLICY_FLAG_IV_INO_LBLK_64);
	SET_BAD(p2.flags = FSCRYPT_POLICY_FLAG_IV_INO_LBLK_32);
	SET_BAD(p2.flags = 0x80);
	SET_BAD(p2.contents_encryption_mode = 0);
	SET_BAD(p2.contents_encryption_mode = 42);
	SET_BAD(p2.filenames_encryption_mode = XTS);
	SET_BAD(p2.contents_encryption_mode = ADIANTUM);
	EXPECT(!get_policy_ex(M "/inv", &ex) ? 0 : errno == ENODATA);
	EXPECT_ERR(get_policy_ex(M "/inv", &ex), ENODATA);
	close(v2dir);
	EXPECT(!write_file(M "/inv/plain", "x", 1));
	EXPECT_ERR(set_policy_v2(M "/inv", id, XTS, CTS, 2), ENOTEMPTY);
	EXPECT_ERR(set_policy_v2(M "/inv/plain", id, XTS, CTS, 2), ENOTDIR);
	ex.policy_size = 11;
	mkdir(M "/ovf", 0755);
	EXPECT(!set_policy_v2(M "/ovf", id, XTS, CTS, 2));
	i = open(M "/ovf", O_RDONLY);
	EXPECT_ERR(ioctl(i, FS_IOC_GET_ENCRYPTION_POLICY_EX, &ex), EOVERFLOW);
	close(i);
	spec_id(&s, id);
	EXPECT_REMOVE(&s, 0, 0);
	close(fd);
}

/* -------------------------------------------------- removal against use */
#define RACE_LOOPS 100
static void test_race(int ver)
{
	uint8_t k[64], id[16], data[DLEN];
	struct fscrypt_key_specifier s;
	pid_t c[4];
	int i, j, st, busy = 0, bad = 0;
	int *stop;

	section = ver == 1 ? "v1-race" : "v2-race";
	stop = mmap(NULL, BS, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	fill_key(k, 20 + ver);
	fill_data(data, DLEN, 10);
	descriptor_of(0x70, id);
	add_ver(ver, k, id, &s);
	mkdir(M "/race", 0755);
	set_policy_ver(ver, M "/race", id);
	for (i = 0; i < 8; i++) {
		char p[64];

		snprintf(p, sizeof(p), M "/race/f%d", i);
		EXPECT(!write_file(p, data, DLEN));
	}
	for (j = 0; j < 4; j++) {
		c[j] = fork();
		if (c[j])
			continue;
		while (!*(volatile int *)stop) {
			char p[64];
			uint8_t got[DLEN];
			/* mostly the same file, to race to set it up */
			int fd, n = rand() % 4 ? stop[1] : rand() % 8;

			if (j == 3) { /* creator */
				snprintf(p, sizeof(p), M "/race/n%d", n);
				if (!write_file(p, data, BS))
					unlink(p);
				continue;
			}
			snprintf(p, sizeof(p), M "/race/f%d", n);
			fd = open(p, O_RDONLY);
			if (fd < 0)
				continue;
			if (read(fd, got, DLEN) == DLEN && memcmp(got, data, DLEN))
				_exit(1); /* wrong plaintext */
			close(fd);
		}
		_exit(0);
	}
	for (i = 0; i < RACE_LOOPS; i++) {
		int r = remove_key(&s, 0);

		if (r < 0)
			bad++;
		else if (r)
			busy++;
		((volatile int *)stop)[1] = rand() % 8;
		if (i % 5 == 0)
			drop_caches();
		usleep(rand() % 3000);
		if (readd(ver, k, id))
			bad++;
		usleep(rand() % 3000);
	}
	*stop = 1;
	for (j = 0; j < 4; j++) {
		waitpid(c[j], &st, 0);
		EXPECT(WIFEXITED(st) && !WEXITSTATUS(st));
	}
	EXPECT(!bad);
	printf("note: v%d: %d removals, %d found files busy\n", ver, RACE_LOOPS, busy);
	EXPECT_REMOVE(&s, 0, 0);
	EXPECT(!readd(ver, k, id));
	for (i = 0; i < 8; i++) {
		char p[64];

		snprintf(p, sizeof(p), M "/race/f%d", i);
		EXPECT(!check_file(p, data, DLEN));
	}
	EXPECT_REMOVE(&s, 0, 0);
	/* out of the way of the next run */
	EXPECT(!rename(M "/race", ver == 1 ? M "/race-v1" : M "/race-v2"));
	munmap(stop, BS);
}

/* ------------------------------------------------- one filesystem only */
static int copy_image(const char *from, const char *to)
{
	static char buf[1 << 16];
	int in = open(from, O_RDONLY);
	int out = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ssize_t n = -1;

	while (in >= 0 && out >= 0 && (n = read(in, buf, sizeof(buf))) > 0)
		if (write(out, buf, n) != n)
			break;
	close(in);
	close(out);
	return n == 0 ? 0 : -1;
}
static void test_two_filesystems(void)
{
	uint8_t k[64], id[16];
	struct fscrypt_key_specifier s;
	struct fscrypt_get_key_status_arg st;
	int first, fd;

	section = "two-filesystems";
	fill_key(k, 11);
	descriptor_of(0x80, id);
	EXPECT(!add_desc(id, k));
	spec_desc(&s, id);
	sync();
	EXPECT(!copy_image(IMG, "/tmp/fs2.img"));
	first = loop_fd;
	img_mount("/tmp/fs2.img", "/mnt2");
	fd = open("/mnt2", O_RDONLY);
	memset(&st, 0, sizeof(st));
	st.key_spec = s;
	EXPECT(!ioctl(fd, FS_IOC_GET_ENCRYPTION_KEY_STATUS, &st) &&
	       st.status == FSCRYPT_KEY_STATUS_ABSENT);
	close(fd);
	img_umount("/mnt2");
	loop_fd = first;
	EXPECT(status_of(&s) == FSCRYPT_KEY_STATUS_PRESENT);
}

int main(void)
{
	int fd;

	setvbuf(stdout, NULL, _IONBF, 0);
	signal(SIGPIPE, SIG_IGN);
	img_mount(IMG, M);
	test_legacy();
	printf("legacy interface: %d checks, %d failures\n", checks, failures);

	section = "probe";
	fd = root_fd();
	errno = 0;
	if (ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, NULL) != -1 || errno != EFAULT) {
		printf("FAIL: no filesystem keyring here (errno %d %s)\n",
		       errno, strerror(errno));
		failures++;
		close(fd);
	} else {
		close(fd);
		test_fskey_v1();
		test_direct();
		test_busy(1);
		test_invalid();
		test_race(1);
		test_v2();
		test_busy(2);
		test_users();
		test_race(2);
		test_two_filesystems();
	}
	img_umount(M);
	printf("%s: %d checks, %d failures\n", failures ? "FAIL" : "PASS", checks,
	       failures);
	return !!failures;
}
