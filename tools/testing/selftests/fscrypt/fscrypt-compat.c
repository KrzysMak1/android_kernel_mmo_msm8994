/*
 * Upgrade and downgrade check for v1 encryption, run as PID 1 of a guest with
 * a persistent ext4 test image on /dev/vda (empty filesystem with the encrypt
 * feature before stage 1). Boot it three times with compat=N on the command
 * line:
 *   1  old kernel: create encrypted trees with "logon" keys
 *   2  new kernel: they are unchanged and readable through both interfaces,
 *      rewriting them gives the same ciphertext; create more files
 *   3  old kernel again: everything written by the new kernel is readable
 */
#include <sys/reboot.h>
#include "fscrypt-lib.h"

#define DEV "/dev/vda"
#define M "/mnt"

static uint8_t ka[64], da[8], kd[64], dd[8], kn[64], dn[8];

static void mount_dev(void)
{
	mkdir(M, 0755);
	if (mount(DEV, M, "ext4", 0, ""))
		die("mount vda");
}
static void umount_dev(void)
{
	int fd;

	if (umount(M))
		die("umount vda");
	fd = open(DEV, O_RDONLY);
	ioctl(fd, BLKFLSBUF, 0);
	close(fd);
}
static void logon_keys(void)
{
	new_session_keyring();
	EXPECT(add_logon_key(da, ka) > 0);
	EXPECT(add_logon_key(dd, kd) > 0);
	EXPECT(add_logon_key(dn, kn) > 0);
}
/* hash of the contexts and of all data blocks of a tree, from the device */
static void tree_digest(const struct tree *t, uint8_t out[64])
{
	uint32_t ino[6] = { t->dir, t->file, t->lng, t->link, t->sub, t->inner };
	struct sha512 s;
	uint8_t ctx[64], blk[BS], in[256], name[256];
	int i, b, n;

	sha_init(&s);
	raw_fd = open(DEV, O_RDONLY);
	for (i = 0; i < 6; i++) {
		n = raw_context(ino[i], ctx, sizeof(ctx));
		sha_update(&s, ctx, n > 0 ? n : 0);
	}
	for (b = 0; b < 3; b++) {
		raw_read(raw_bmap(t->file, b) * BS, blk, BS);
		sha_update(&s, blk, BS);
	}
	raw_read(raw_bmap(t->lng, 0) * BS, blk, BS);
	sha_update(&s, blk, BS);
	raw_read(raw_bmap(t->inner, 0) * BS, blk, BS);
	sha_update(&s, blk, BS);
	for (i = 1; i < 5; i++) {
		if (i == 3)
			continue;
		n = raw_name(t->dir, ino[i], name);
		sha_update(&s, name, n > 0 ? n : 0);
	}
	raw_inode(t->link, in);
	sha_update(&s, in + 40, 60);
	close(raw_fd);
	sha_final(&s, out);
}
struct record { struct tree a, d; uint8_t ha[64], hd[64]; };

static void save(const char *p, const void *d, size_t n)
{
	EXPECT(!write_file(p, d, n));
}
static void load(const char *p, void *d, size_t n)
{
	int fd = open(p, O_RDONLY);

	if (fd < 0 || read(fd, d, n) != (ssize_t)n)
		die(p);
	close(fd);
}
static void rewrite(const char *path, int seed, size_t len)
{
	uint8_t data[DLEN];
	int fd = open(path, O_WRONLY);

	fill_data(data, len, seed);
	EXPECT(fd >= 0 && write(fd, data, len) == (ssize_t)len && !fsync(fd));
	close(fd);
}
static void fs_add(const uint8_t *desc, const uint8_t *key)
{
	struct { struct fscrypt_add_key_arg a; uint8_t raw[64]; } x;
	int fd = open(M, O_RDONLY);

	memset(&x, 0, sizeof(x));
	x.a.key_spec.type = FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR;
	memcpy(x.a.key_spec.u.descriptor, desc, 8);
	x.a.raw_size = 64;
	memcpy(x.raw, key, 64);
	EXPECT(!ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, &x));
	close(fd);
}

static void stage1(void)
{
	struct record r;

	logon_keys();
	mount_dev();
	mkdir(M "/a", 0755);
	EXPECT(!set_policy_v1(M "/a", da, 1, 4, 0));
	make_tree(M "/a", &r.a, 1);
	/* Adiantum with DIRECT_KEY, which this kernel already had */
	mkdir(M "/d", 0755);
	EXPECT(!set_policy_v1(M "/d", dd, 9, 9, 4 | 3));
	make_tree(M "/d", &r.d, 2);
	umount_dev();
	tree_digest(&r.a, r.ha);
	tree_digest(&r.d, r.hd);
	mount_dev();
	save(M "/record", &r, sizeof(r));
	umount_dev();
}
static void stage2(void)
{
	struct record r;
	uint8_t h[64];
	struct tree n;

	mount_dev();
	load(M "/record", &r, sizeof(r));
	umount_dev();
	tree_digest(&r.a, h); EXPECT(!memcmp(h, r.ha, 64));
	tree_digest(&r.d, h); EXPECT(!memcmp(h, r.hd, 64));

	/* the old interface */
	logon_keys();
	mount_dev();
	check_tree(M "/a", 1);
	check_tree(M "/d", 2);
	EXPECT(!write_file(M "/a/by-logon-key", "old path", 8));
	umount_dev();

	/* the filesystem keyring, with no logon key anywhere */
	new_session_keyring();
	mount_dev();
	EXPECT(access(M "/a/file", F_OK) != 0);
	fs_add(da, ka);
	fs_add(dd, kd);
	fs_add(dn, kn);
	check_tree(M "/a", 1);
	check_tree(M "/d", 2);
	EXPECT(!check_file(M "/a/by-logon-key", "old path", 8));
	rewrite(M "/a/file", 1, DLEN);
	rewrite(M "/a/sub/inner", 1, 100);
	rewrite(M "/d/file", 2, DLEN);
	umount_dev();
	/* same contexts and plaintext, so the ciphertext must be identical */
	tree_digest(&r.a, h); EXPECT(!memcmp(h, r.ha, 64));
	tree_digest(&r.d, h); EXPECT(!memcmp(h, r.hd, 64));

	mount_dev();
	fs_add(da, ka);
	fs_add(dd, kd);
	fs_add(dn, kn);
	EXPECT(!write_file(M "/a/by-fs-keyring", "new path", 8));
	mkdir(M "/n", 0755);
	EXPECT(!set_policy_v1(M "/n", dn, 1, 4, 0));
	make_tree(M "/n", &n, 3);
	umount_dev();
}
static void stage3(void)
{
	logon_keys();
	mount_dev();
	check_tree(M "/a", 1);
	check_tree(M "/d", 2);
	check_tree(M "/n", 3);
	EXPECT(!check_file(M "/a/by-logon-key", "old path", 8));
	EXPECT(!check_file(M "/a/by-fs-keyring", "new path", 8));
	umount_dev();
}

int main(void)
{
	const char *s = getenv("compat");
	int stage = s ? atoi(s) : 0;

	mount("none", "/dev", "devtmpfs", 0, NULL);
	mount("none", "/proc", "proc", 0, NULL);
	setvbuf(stdout, NULL, _IONBF, 0);
	fill_key(ka, 21); descriptor_of(0x21, da);
	fill_key(kd, 22); descriptor_of(0x42, dd);
	fill_key(kn, 23); descriptor_of(0x63, dn);
	section = "compat";
	if (stage == 1)
		stage1();
	else if (stage == 2)
		stage2();
	else if (stage == 3)
		stage3();
	else
		failures++;
	printf("COMPAT stage %d %s: %d checks, %d failures\n", stage,
	       failures ? "FAIL" : "PASS", checks, failures);
	sync();
	reboot(RB_POWER_OFF);
	for (;;)
		pause();
}
