/*
 * Helpers for the talkman ext4 fscrypt tests: SHA-512/HMAC/HKDF written
 * independently of the kernel, AES through AF_ALG, a loop mount of the test
 * image and a reader of the raw ext4 image, so the on-disk ciphertext and
 * encryption contexts can be compared with values computed here.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <linux/fs.h>
#include <linux/fscrypt.h>
#include <linux/if_alg.h>
#include <linux/loop.h>

#ifndef SOL_ALG
#define SOL_ALG 279
#endif
#define BS 4096

static int failures, checks;
static const char *section = "";

static void expect_(int ok, const char *what, int line)
{
	int e = errno;

	checks++;
	if (!ok) {
		failures++;
		printf("FAIL [%s] line %d: %s (errno %d %s)\n", section, line,
		       what, e, strerror(e));
	}
}
#define EXPECT(c) expect_(!!(c), #c, __LINE__)
/* The call must fail with exactly this errno. */
#define EXPECT_ERR(c, err) do { \
	errno = 0; long r_ = (long)(c); int e_ = errno; \
	expect_(r_ == -1 && e_ == (err), #c " -> " #err, __LINE__); \
} while (0)

static void die(const char *what)
{
	printf("FAIL fatal [%s]: %s: %s\n", section, what, strerror(errno));
	exit(1);
}

/* ---- SHA-512, HMAC, HKDF ---- */
struct sha512 { uint64_t h[8]; uint8_t buf[128]; uint64_t len; };
static const uint64_t sha_k[80] = {
0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,0x3956c25bf348b538ULL,
0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,0xd807aa98a3030242ULL,0x12835b0145706fbeULL,
0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,
0xc19bf174cf692694ULL,0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,0x983e5152ee66dfabULL,
0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,
0x06ca6351e003826fULL,0x142929670a0e6e70ULL,0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,
0x53380d139d95b3dfULL,0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,0xd192e819d6ef5218ULL,
0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,
0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,
0x682e6ff3d6b2b8a3ULL,0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,0xca273eceea26619cULL,
0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,
0x113f9804bef90daeULL,0x1b710b35131c471bULL,0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,
0x431d67c49c100d4cULL,0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL};

#define ROR(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
static void sha_block(struct sha512 *s, const uint8_t *p)
{
	uint64_t w[80], v[8], t1, t2;
	int i, j;

	for (i = 0; i < 16; i++)
		for (w[i] = 0, j = 0; j < 8; j++)
			w[i] = w[i] << 8 | p[8 * i + j];
	for (; i < 80; i++)
		w[i] = w[i - 16] + w[i - 7] +
		       (ROR(w[i - 15], 1) ^ ROR(w[i - 15], 8) ^ (w[i - 15] >> 7)) +
		       (ROR(w[i - 2], 19) ^ ROR(w[i - 2], 61) ^ (w[i - 2] >> 6));
	memcpy(v, s->h, sizeof(v));
	for (i = 0; i < 80; i++) {
		t1 = v[7] + (ROR(v[4], 14) ^ ROR(v[4], 18) ^ ROR(v[4], 41)) +
		     ((v[4] & v[5]) ^ (~v[4] & v[6])) + sha_k[i] + w[i];
		t2 = (ROR(v[0], 28) ^ ROR(v[0], 34) ^ ROR(v[0], 39)) +
		     ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
		memmove(v + 1, v, 7 * sizeof(v[0]));
		v[4] += t1;
		v[0] = t1 + t2;
	}
	for (i = 0; i < 8; i++)
		s->h[i] += v[i];
}
static void sha_init(struct sha512 *s)
{
	static const uint64_t iv[8] = {
		0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
		0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
		0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL };
	memcpy(s->h, iv, sizeof(iv));
	s->len = 0;
}
static void sha_update(struct sha512 *s, const void *d, size_t n)
{
	const uint8_t *p = d;

	while (n--) {
		s->buf[s->len++ % 128] = *p++;
		if (s->len % 128 == 0)
			sha_block(s, s->buf);
	}
}
static void sha_final(struct sha512 *s, uint8_t out[64])
{
	uint64_t bits = s->len * 8;
	uint8_t b = 0x80, z = 0, l[16] = {0};
	int i;

	sha_update(s, &b, 1);
	while (s->len % 128 != 112)
		sha_update(s, &z, 1);
	for (i = 0; i < 8; i++)
		l[15 - i] = bits >> (8 * i);
	sha_update(s, l, 16);
	for (i = 0; i < 64; i++)
		out[i] = s->h[i / 8] >> (8 * (7 - i % 8));
}
static void hmac_sha512(const uint8_t *key, size_t klen, const uint8_t *msg,
			size_t mlen, uint8_t out[64])
{
	struct sha512 s;
	uint8_t pad[128], inner[64];
	int i;

	if (klen > 128) {
		printf("FAIL hmac key too long\n");
		exit(1);
	}
	for (i = 0; i < 128; i++)
		pad[i] = (i < (int)klen ? key[i] : 0) ^ 0x36;
	sha_init(&s); sha_update(&s, pad, 128); sha_update(&s, msg, mlen);
	sha_final(&s, inner);
	for (i = 0; i < 128; i++)
		pad[i] ^= 0x36 ^ 0x5c;
	sha_init(&s); sha_update(&s, pad, 128); sha_update(&s, inner, 64);
	sha_final(&s, out);
}
/* fscrypt's HKDF-SHA512: no salt, info = "fscrypt\0" || context || data */
static void fs_hkdf(const uint8_t *ikm, size_t iklen, uint8_t context,
		    const void *data, size_t dlen, uint8_t *okm, size_t olen)
{
	uint8_t salt[64] = {0}, prk[64], t[64], msg[64 + 9 + 64 + 1];
	size_t done = 0, n, tlen = 0;
	uint8_t i = 1;

	hmac_sha512(salt, 64, ikm, iklen, prk);
	while (done < olen) {
		n = 0;
		memcpy(msg, t, tlen); n += tlen;
		memcpy(msg + n, "fscrypt\0", 8); n += 8;
		msg[n++] = context;
		memcpy(msg + n, data, dlen); n += dlen;
		msg[n++] = i++;
		hmac_sha512(prk, 64, msg, n, t);
		tlen = 64;
		n = olen - done < 64 ? olen - done : 64;
		memcpy(okm + done, t, n);
		done += n;
	}
}

/* ---- AES / Adiantum through AF_ALG ---- */
static int alg_crypt(const char *name, const void *key, int klen,
		     const void *iv, int ivlen, const void *in, void *out,
		     int len)
{
	struct sockaddr_alg sa = { .salg_family = AF_ALG, .salg_type = "skcipher" };
	char cbuf[CMSG_SPACE(4) + CMSG_SPACE(sizeof(struct af_alg_iv) + 32)] = {0};
	struct iovec io = { (void *)in, len };
	struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = cbuf,
			    .msg_controllen = CMSG_SPACE(4) };
	struct cmsghdr *c;
	int s, op, ok = -1;

	strcpy((char *)sa.salg_name, name);
	s = socket(AF_ALG, SOCK_SEQPACKET, 0);
	if (s < 0 || bind(s, (void *)&sa, sizeof(sa)) ||
	    setsockopt(s, SOL_ALG, ALG_SET_KEY, key, klen))
		die("AF_ALG setup");
	op = accept(s, NULL, 0);
	if (op < 0)
		die("AF_ALG accept");
	if (ivlen)
		m.msg_controllen += CMSG_SPACE(sizeof(struct af_alg_iv) + ivlen);
	c = CMSG_FIRSTHDR(&m);
	c->cmsg_level = SOL_ALG; c->cmsg_type = ALG_SET_OP;
	c->cmsg_len = CMSG_LEN(4);
	*(uint32_t *)CMSG_DATA(c) = ALG_OP_ENCRYPT;
	if (ivlen) {
		struct af_alg_iv *a;

		c = CMSG_NXTHDR(&m, c);
		c->cmsg_level = SOL_ALG; c->cmsg_type = ALG_SET_IV;
		c->cmsg_len = CMSG_LEN(sizeof(*a) + ivlen);
		a = (void *)CMSG_DATA(c);
		a->ivlen = ivlen;
		memcpy(a->iv, iv, ivlen);
	}
	if (sendmsg(op, &m, 0) == len && read(op, out, len) == len)
		ok = 0;
	close(op);
	close(s);
	if (ok)
		die("AF_ALG crypt");
	return 0;
}

/* ---- loop mount of the test image ---- */
static int loop_fd = -1;

static void img_mount(const char *img, const char *mnt)
{
	char dev[32];
	int ctl, n, fd;

	ctl = open("/dev/loop-control", O_RDWR);
	if (ctl < 0)
		die("loop-control");
	n = ioctl(ctl, LOOP_CTL_GET_FREE);
	close(ctl);
	snprintf(dev, sizeof(dev), "/dev/loop%d", n);
	loop_fd = open(dev, O_RDWR);
	fd = open(img, O_RDWR);
	if (loop_fd < 0 || fd < 0 || ioctl(loop_fd, LOOP_SET_FD, fd))
		die("loop setup");
	close(fd);
	mkdir(mnt, 0755);
	if (mount(dev, mnt, "ext4", 0, ""))
		die("mount");
}
static void img_umount(const char *mnt)
{
	int i;

	if (umount(mnt))
		die("umount");
	for (i = 0; ioctl(loop_fd, LOOP_CLR_FD, 0) && errno == EBUSY && i < 100; i++)
		usleep(10000);
	close(loop_fd);
}

/* ---- raw ext4 image (read while unmounted) ---- */
static int raw_fd = -1;
static uint32_t le32(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t le16(const void *p) { uint16_t v; memcpy(&v, p, 2); return v; }

static void raw_read(uint64_t off, void *buf, size_t len)
{
	if (pread(raw_fd, buf, len, off) != (ssize_t)len)
		die("raw read");
}
static void raw_inode(uint32_t ino, uint8_t in[256])
{
	uint8_t sb[1024], gd[64];
	uint32_t ipg, dsize, table;

	raw_read(1024, sb, sizeof(sb));
	ipg = le32(sb + 40);
	dsize = (le32(sb + 96) & 0x80) ? le16(sb + 254) : 32;
	raw_read(BS + (uint64_t)((ino - 1) / ipg) * dsize, gd, 32);
	table = le32(gd + 8);
	raw_read((uint64_t)table * BS + (uint64_t)((ino - 1) % ipg) * 256, in, 256);
}
/* physical block of logical block lblk; 0 if not mapped (depth 0 only) */
static uint64_t raw_bmap(uint32_t ino, uint32_t lblk)
{
	uint8_t in[256], *x;
	int i, n;

	raw_inode(ino, in);
	x = in + 40;
	if (le16(x) != 0xf30a || le16(x + 6) != 0)
		die("unexpected extent tree");
	n = le16(x + 2);
	for (i = 0; i < n; i++) {
		uint8_t *e = x + 12 + 12 * i;
		uint32_t first = le32(e), len = le16(e + 4);

		if (lblk >= first && lblk < first + len)
			return le32(e + 8) + (lblk - first);
	}
	return 0;
}
/* The encryption context xattr (index 9, name "c"). Returns its size. */
static int raw_context(uint32_t ino, uint8_t *out, int max)
{
	uint8_t in[256], blk[BS], *base, *e, *end;
	int where;

	raw_inode(ino, in);
	for (where = 0; where < 2; where++) {
		if (where == 0) {
			e = in + 128 + le16(in + 128);
			end = in + 256;
			if (e + 4 > end || le32(e) != 0xea020000)
				continue;
			base = e = e + 4;
		} else {
			uint32_t acl = le32(in + 104);

			if (!acl)
				continue;
			raw_read((uint64_t)acl * BS, blk, BS);
			base = blk; e = blk + 32; end = blk + BS;
		}
		while (e + 16 <= end && le32(e)) {
			int nlen = e[0];
			uint32_t size = le32(e + 8);

			if (e[1] == 9 && nlen == 1 && e[16] == 'c') {
				if ((int)size > max)
					return -1;
				memcpy(out, base + le16(e + 2), size);
				return size;
			}
			e += (16 + nlen + 3) & ~3;
		}
	}
	return 0;
}
/* The on-disk (encrypted) name of inode 'child' in directory 'dir'. */
static int raw_name(uint32_t dir, uint32_t child, uint8_t *name)
{
	uint8_t blk[BS];
	uint32_t lblk, off;

	for (lblk = 0; lblk < 8; lblk++) {
		uint64_t p = raw_bmap(dir, lblk);

		if (!p)
			continue;
		raw_read(p * BS, blk, BS);
		for (off = 0; off + 8 <= BS && le16(blk + off + 4) >= 8;
		     off += le16(blk + off + 4)) {
			if (le32(blk + off) == child) {
				memcpy(name, blk + off + 8, blk[off + 6]);
				return blk[off + 6];
			}
		}
	}
	return -1;
}

/* ---- keys and policies ---- */
static void fill_key(uint8_t *key, int seed)
{
	int i;

	for (i = 0; i < 64; i++)
		key[i] = seed * 31 + i * 7 + 1;
}
static void descriptor_of(int seed, uint8_t d[8])
{
	int i;

	for (i = 0; i < 8; i++)
		d[i] = seed + i * 17;
}
/* The pre-existing interface: a "logon" key named ext4:<descriptor>. */
static char added_logon[16][32];
static int nr_added_logon;

static long add_logon_key(const uint8_t *desc, const uint8_t *key)
{
	struct fscrypt_key k = { .mode = 1, .size = 64 };
	char name[32] = "ext4:";
	int i;

	for (i = 0; i < 8; i++)
		sprintf(name + 5 + 2 * i, "%02x", desc[i]);
	memcpy(k.raw, key, 64);
	for (i = 0; i < nr_added_logon; i++)
		if (!strcmp(added_logon[i], name))
			break;
	if (i == nr_added_logon && nr_added_logon < 16)
		strcpy(added_logon[nr_added_logon++], name);
	return syscall(__NR_add_key, "logon", name, &k, sizeof(k), -3 /* session */);
}
static void new_session_keyring(void)
{
	struct fscrypt_key unusable = { .mode = 1, .size = 0 };
	int i;

	/*
	 * Without CONFIG_KEYS_COMPAT (arm64 here) a 32-bit process gets ENOSYS
	 * from keyctl(); add_key() then uses the user's session keyring.  Old
	 * keys cannot be dropped, so make them unusable instead.
	 */
	if (syscall(__NR_keyctl, 1 /* JOIN_SESSION_KEYRING */, NULL) >= 0)
		return;
	if (errno != ENOSYS)
		die("session keyring");
	for (i = 0; i < nr_added_logon; i++)
		syscall(__NR_add_key, "logon", added_logon[i], &unusable,
			sizeof(unusable), -3);
}
static int set_policy_v1(const char *dir, const uint8_t *desc, int contents,
			 int names, int flags)
{
	struct fscrypt_policy_v1 p = { .version = 0,
		.contents_encryption_mode = contents,
		.filenames_encryption_mode = names, .flags = flags };
	int fd = open(dir, O_RDONLY), r, e;

	if (fd < 0)
		return -1;
	memcpy(p.master_key_descriptor, desc, 8);
	r = ioctl(fd, FS_IOC_SET_ENCRYPTION_POLICY, &p);
	e = errno;
	close(fd);
	errno = e;
	return r;
}
static uint32_t ino_of(const char *path)
{
	struct stat st;

	if (lstat(path, &st))
		die(path);
	return st.st_ino;
}
static int write_file(const char *path, const void *buf, size_t len)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	int ok;

	if (fd < 0)
		return -1;
	ok = write(fd, buf, len) == (ssize_t)len;
	if (close(fd))
		ok = 0;
	return ok ? 0 : -1;
}
static int check_file(const char *path, const void *buf, size_t len)
{
	uint8_t *got = malloc(len + 1);
	int fd = open(path, O_RDONLY), r = -1;

	if (fd >= 0) {
		if (read(fd, got, len + 1) == (ssize_t)len && !memcmp(got, buf, len))
			r = 0;
		close(fd);
	}
	free(got);
	return r;
}
static void fill_data(uint8_t *d, size_t len, int seed)
{
	size_t i;

	for (i = 0; i < len; i++)
		d[i] = i * 13 + seed + (i >> 8);
}

/*
 * One encrypted tree: <dir>/file (3 blocks), <dir>/a-rather-long-name...,
 * <dir>/link -> target, <dir>/sub/inner. Inode numbers are kept so that the
 * ciphertext can be located in the unmounted image.
 */
#define LONGNAME "a-rather-long-file-name-that-needs-more-than-two-aes-blocks.bin"
#define TARGET "some/symlink/target/that/is/encrypted"
#define DLEN (3 * BS)
struct tree { uint32_t dir, file, lng, link, sub, inner; };

static void make_tree(const char *dir, struct tree *t, int seed)
{
	uint8_t data[DLEN];
	char p[512];

	fill_data(data, DLEN, seed);
	snprintf(p, sizeof(p), "%s/file", dir); EXPECT(!write_file(p, data, DLEN)); t->file = ino_of(p);
	snprintf(p, sizeof(p), "%s/" LONGNAME, dir); EXPECT(!write_file(p, "long", 4)); t->lng = ino_of(p);
	snprintf(p, sizeof(p), "%s/link", dir); EXPECT(!symlink(TARGET, p)); t->link = ino_of(p);
	snprintf(p, sizeof(p), "%s/sub", dir); EXPECT(!mkdir(p, 0755)); t->sub = ino_of(p);
	snprintf(p, sizeof(p), "%s/sub/inner", dir); EXPECT(!write_file(p, data, 100)); t->inner = ino_of(p);
	t->dir = ino_of(dir);
}
static void check_tree(const char *dir, int seed)
{
	uint8_t data[DLEN];
	char p[512], l[256];
	ssize_t n;

	fill_data(data, DLEN, seed);
	snprintf(p, sizeof(p), "%s/file", dir); EXPECT(!check_file(p, data, DLEN));
	snprintf(p, sizeof(p), "%s/" LONGNAME, dir); EXPECT(!check_file(p, "long", 4));
	snprintf(p, sizeof(p), "%s/link", dir); n = readlink(p, l, sizeof(l));
	EXPECT(n == (ssize_t)strlen(TARGET) && !memcmp(l, TARGET, n));
	snprintf(p, sizeof(p), "%s/sub/inner", dir); EXPECT(!check_file(p, data, 100));
}
/* Without the key: names are not readable and files cannot be opened. */
static void check_locked(const char *dir)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	char p[768];
	int n = 0, fd;

	EXPECT(d != NULL);
	if (!d)
		return;
	while ((e = readdir(d))) {
		if (e->d_name[0] == '.')
			continue;
		n++;
		EXPECT(strcmp(e->d_name, "file") && strcmp(e->d_name, "link") &&
		       strcmp(e->d_name, "sub") && strcmp(e->d_name, LONGNAME));
		snprintf(p, sizeof(p), "%s/%s", dir, e->d_name);
		if (e->d_type == DT_REG) {
			fd = open(p, O_RDONLY);
			EXPECT(fd < 0 && errno == ENOKEY);
			if (fd >= 0)
				close(fd);
		}
	}
	closedir(d);
	EXPECT(n == 4);
	snprintf(p, sizeof(p), "%s/file", dir);
	EXPECT(access(p, F_OK) != 0);
	snprintf(p, sizeof(p), "%s/new", dir);
	EXPECT(open(p, O_WRONLY | O_CREAT, 0600) < 0);
}

/* How per-file keys and IVs are derived on disk. */
enum kdf { KDF_V1, KDF_V2, KDF_V1_DIRECT, KDF_V2_DIRECT };

/* Encrypt len bytes the way inode 'ino' must have been encrypted. */
static void expected_crypt(const uint8_t *master, enum kdf kdf, const uint8_t *ctx,
			   int is_name, uint64_t index, const void *in, void *out,
			   int len)
{
	const uint8_t *nonce = ctx + ((kdf == KDF_V2 || kdf == KDF_V2_DIRECT) ? 24 : 12);
	int mode = is_name ? ctx[2] : ctx[1];
	int keysize = mode == FSCRYPT_MODE_AES_256_XTS ? 64 : 32;
	uint8_t key[64], iv[32] = {0}, m = mode;

	switch (kdf) {
	case KDF_V1:
		alg_crypt("ecb(aes)", nonce, 16, NULL, 0, master, key, keysize);
		break;
	case KDF_V2:
		fs_hkdf(master, 64, 2 /* per-file key */, nonce, 16, key, keysize);
		break;
	case KDF_V1_DIRECT:
		memcpy(key, master, keysize);
		break;
	case KDF_V2_DIRECT:
		fs_hkdf(master, 64, 3 /* per-mode key */, &m, 1, key, keysize);
		break;
	}
	memcpy(iv, &index, 8);
	if (kdf == KDF_V1_DIRECT || kdf == KDF_V2_DIRECT) {
		memcpy(iv + 8, nonce, 16);
		alg_crypt("adiantum(xchacha12,aes)", key, 32, iv, 32, in, out, len);
	} else {
		alg_crypt(is_name ? "cts(cbc(aes))" : "xts(aes)", key, keysize,
			  iv, 16, in, out, len);
	}
}
static int padded_len(const uint8_t *ctx, int len)
{
	int pad = 4 << (ctx[3] & 3);

	if (len < 16)
		len = 16;
	len = (len + pad - 1) / pad * pad;
	return len > 255 ? 255 : len;
}
static void verify_name(const uint8_t *master, enum kdf kdf, uint32_t dir,
			uint32_t child, const char *name)
{
	uint8_t ctx[64], disk[256], plain[256] = {0}, want[256];
	int n = raw_name(dir, child, disk), len;

	EXPECT(raw_context(dir, ctx, sizeof(ctx)) > 0);
	len = padded_len(ctx, strlen(name));
	memcpy(plain, name, strlen(name));
	expected_crypt(master, kdf, ctx, 1, 0, plain, want, len);
	EXPECT(n == len && !memcmp(disk, want, len));
}
/* Everything of one tree, byte for byte, against values computed here. */
static void verify_raw_tree(const char *img, const struct tree *t,
			    const uint8_t *master, enum kdf kdf,
			    const uint8_t *ref, int seed)
{
	const int v2 = kdf == KDF_V2 || kdf == KDF_V2_DIRECT;
	uint8_t ctx[64], data[DLEN], disk[BS], want[BS], in[256], name[256] = {0};
	uint32_t ino[6] = { t->dir, t->file, t->lng, t->link, t->sub, t->inner };
	int i, len;

	raw_fd = open(img, O_RDONLY);
	if (raw_fd < 0)
		die(img);
	for (i = 0; i < 6; i++) {
		int n = raw_context(ino[i], ctx, sizeof(ctx));

		if (v2) {
			/* format 2, modes, flags, 4 reserved, identifier[16], nonce[16] */
			EXPECT(n == 40 && ctx[0] == 2 && !le32(ctx + 4));
			EXPECT(!memcmp(ctx + 8, ref, 16));
		} else {
			/* format 1, modes, flags, descriptor[8], nonce[16] */
			EXPECT(n == 28 && ctx[0] == 1);
			EXPECT(!memcmp(ctx + 4, ref, 8));
		}
		raw_inode(ino[i], in);
		EXPECT(le32(in + 32) & 0x800 /* EXT4_ENCRYPT_FL */);
	}
	fill_data(data, DLEN, seed);
	EXPECT(raw_context(t->file, ctx, sizeof(ctx)) > 0);
	for (i = 0; i < DLEN / BS; i++) {
		uint64_t p = raw_bmap(t->file, i);

		EXPECT(p != 0);
		raw_read(p * BS, disk, BS);
		expected_crypt(master, kdf, ctx, 0, i, data + i * BS, want, BS);
		EXPECT(!memcmp(disk, want, BS));
		EXPECT(memcmp(disk, data + i * BS, BS));
	}
	verify_name(master, kdf, t->dir, t->file, "file");
	verify_name(master, kdf, t->dir, t->lng, LONGNAME);
	verify_name(master, kdf, t->dir, t->sub, "sub");
	verify_name(master, kdf, t->sub, t->inner, "inner");
	/*
	 * Symlink: le16 length, then the target encrypted like a name.  In the
	 * inode if it fits, else in a data block (EXT4_EXTENTS_FL is set).
	 */
	EXPECT(raw_context(t->link, ctx, sizeof(ctx)) > 0);
	raw_inode(t->link, in);
	len = padded_len(ctx, strlen(TARGET));
	memcpy(name, TARGET, strlen(TARGET));
	expected_crypt(master, kdf, ctx, 1, 0, name, want, len);
	if (le32(in + 32) & 0x80000) {
		raw_read(raw_bmap(t->link, 0) * BS, disk, BS);
		EXPECT(le16(disk) == len && !memcmp(disk + 2, want, len));
	} else {
		EXPECT(le16(in + 40) == len && !memcmp(in + 42, want, len));
	}
	close(raw_fd);
}
