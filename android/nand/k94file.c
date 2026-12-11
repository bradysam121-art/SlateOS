/*
 * k94file -- a file's contents from iOS's Data partition under Data
 * Protection, on the tablet.
 *
 *   k94file [-t] RAWDEV FILE [OUT]
 *
 * FILE is on Data mounted read-only from k94nand's Data export (names,
 * sizes, extents and attributes are all readable there); RAWDEV is k94nand's
 * "Data:raw" export, the same partition as stored on the NAND.  A protected
 * file's blocks are not encrypted with Data's media key but with the file's
 * own key, so they are read raw:
 *
 *   - com.apple.system.cprotect (Linux: "osx." prefix) gives the protection
 *     class and the file key, AES-wrapped (RFC 3394) with the class key.
 *   - Class keys: class 4 (D, no protection) is the effaceable Dkey that
 *     `k94aes eff` unwraps to /tmp/k94dkey; class N otherwise from
 *     /tmp/k94classN.
 *   - FIBMAP gives each 4 KiB block's place in the partition.
 *
 * -t tries the candidate ciphers on the first block and says which gives a
 * known file signature; without -t the contents go to OUT (or stdout).
 * Only reads.  Prints no key bytes.
 */
#define _FILE_OFFSET_BITS 64     /* Data is 57 GiB */
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "k94crypt.h"

#define BLK 4096

static int read_all(const char *path, uint8_t *p, size_t len)
{
    FILE *f = fopen(path, "rb");
    size_t n = f ? fread(p, 1, len, f) : 0;
    if (f)
        fclose(f);
    return n == len;
}

/* the file key from its cprotect attribute: 1 ok, 0 not protected, -1 error */
static int file_key(const char *path, uint8_t fk[32], int *klen, unsigned *cls)
{
    uint8_t x[256], ck[32], out[64];
    const uint8_t *wrapped;
    unsigned major, wlen;

    ssize_t n = getxattr(path, "osx.com.apple.system.cprotect", x, sizeof(x));
    if (n < 0)
        return errno == ENODATA ? 0 : -1;
    major = x[0] | x[1] << 8;
    *cls = x[8] | x[9] << 8 | x[10] << 16 | (unsigned)x[11] << 24;
    if (major == 5 && n >= 20) {            /* iOS 9: os version, revision, u16 length */
        wlen = x[18] | x[19] << 8;
        wrapped = x + 20;
    } else if (major == 4 && n >= 36) {     /* iOS 5-8: u32 length, 20 bytes padding */
        wlen = x[12] | x[13] << 8;
        wrapped = x + 36;
    } else if (major == 2 && n >= 16) {
        wlen = x[12] | x[13] << 8;
        wrapped = x + 16;
    } else {
        fprintf(stderr, "%s: cprotect version %u not known\n", path, major);
        return -1;
    }
    if (wrapped + wlen > x + n || wlen < 24 || wlen > 72) {
        fprintf(stderr, "%s: cprotect key length %u\n", path, wlen);
        return -1;
    }
    char kp[32];
    if (*cls == 4)
        snprintf(kp, sizeof(kp), "/tmp/k94dkey");
    else
        snprintf(kp, sizeof(kp), "/tmp/k94class%u", *cls);
    if (!read_all(kp, ck, 32)) {
        fprintf(stderr, "%s: class %u, and %s is missing\n", path, *cls, kp);
        return -1;
    }
    struct aeskey kek;
    aes_expand(ck, 32, &kek);
    int ok = aes_unwrap(&kek, wrapped, wlen, out);
    memset(ck, 0, sizeof(ck));
    memset(&kek, 0, sizeof(kek));
    if (!ok) {
        fprintf(stderr, "%s: class %u key does not unwrap the file key\n", path, *cls);
        return -1;
    }
    *klen = wlen - 8;
    memcpy(fk, out, *klen > 32 ? 32 : *klen);
    memset(out, 0, sizeof(out));
    return 1;
}

/*
 * The IV of the file's 4 KiB block BLOCKNO at partition block PB, by scheme.
 * Scheme 0 is the K94's (iOS 9, verified on whole files): each 4 KiB chain
 * starts from AES-128 under SHA-1(file key)[:16] of the IOP's LFSR of the
 * block's byte offset in the file.  The others stay for -t, to tell them
 * apart on other devices.
 */
#define SCHEMES 7
static const char *scheme_name[SCHEMES] = {
    "IV = AES(SHA1(key), LFSR(byte offset in file))",
    "IV = AES(SHA1(key), LFSR(block in partition))",
    "IV = LFSR(block in file)", "IV = LFSR(block in partition)", "IV = 0",
    "IV = AES(SHA1(key), LFSR(block in file))",
    "IV = AES(SHA1(key), byte offset in file as LE u64)",
};

static void block_iv(int scheme, const struct aeskey *ivk, uint32_t blockno, uint32_t pb,
                     uint8_t iv[16])
{
    switch (scheme) {
    case 0: page_iv(blockno * BLK, iv); aes_encrypt_block(ivk, iv); break;
    case 1: page_iv(pb, iv); aes_encrypt_block(ivk, iv); break;
    case 2: page_iv(blockno, iv); break;
    case 3: page_iv(pb, iv); break;
    case 5: page_iv(blockno, iv); aes_encrypt_block(ivk, iv); break;
    case 6: {
        uint64_t off = (uint64_t)blockno * BLK;
        memset(iv, 0, 16);
        for (int i = 0; i < 8; i++)
            iv[i] = off >> (8 * i);
        aes_encrypt_block(ivk, iv);
        break;
    }
    default: memset(iv, 0, 16);
    }
}

static void decrypt_block(const struct aeskey *k, const uint8_t iv0[16], uint8_t *d)
{
    uint8_t prev[16], c[16];
    memcpy(prev, iv0, 16);
    for (int o = 0; o < BLK; o += 16) {
        memcpy(c, d + o, 16);
        aes_decrypt_block(k, d + o);
        for (int i = 0; i < 16; i++)
            d[o + i] ^= prev[i];
        memcpy(prev, c, 16);
    }
}

static const char *magic(const uint8_t *p)
{
    static const struct { const char *name; const char *m; int n; } t[] = {
        { "binary plist", "bplist00", 8 }, { "XML", "<?xml", 5 },
        { "SQLite", "SQLite format 3", 15 }, { "PNG", "\x89PNG", 4 },
        { "JPEG", "\xff\xd8\xff", 3 }, { "keybag plist", "<plist", 6 },
    };
    for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++)
        if (!memcmp(p, t[i].m, t[i].n))
            return t[i].name;
    return NULL;
}

/* ---- binary plists (bplist00), just enough for the keybag ------------- */

struct bpl {
    const uint8_t *d;
    size_t len;
    int osz, rsz;
    uint64_t nobj, top, table;
};

static uint64_t be(const uint8_t *p, int n)
{
    uint64_t v = 0;
    while (n--)
        v = v << 8 | *p++;
    return v;
}

static int bpl_open(struct bpl *b, const uint8_t *d, size_t len)
{
    if (len < 40 || memcmp(d, "bplist00", 8))
        return -1;
    const uint8_t *t = d + len - 32;
    b->d = d;
    b->len = len;
    b->osz = t[6];
    b->rsz = t[7];
    b->nobj = be(t + 8, 8);
    b->top = be(t + 16, 8);
    b->table = be(t + 24, 8);
    if (b->osz < 1 || b->osz > 8 || b->rsz < 1 || b->rsz > 8 || b->top >= b->nobj ||
        b->table + b->nobj * b->osz > len - 32)
        return -1;
    return 0;
}

/* object REF: its type nibble, count and where its contents start; -1 if bad */
static int bpl_obj(const struct bpl *b, uint64_t ref, int *type, uint64_t *count, size_t *pos)
{
    if (ref >= b->nobj)
        return -1;
    uint64_t off = be(b->d + b->table + ref * b->osz, b->osz);
    if (off < 8 || off >= b->table)
        return -1;
    uint8_t m = b->d[off];
    *type = m >> 4;
    *count = m & 15;
    *pos = off + 1;
    if (*type == 0 || *type == 1 || *type == 2 || *type == 3 || *type == 8) {
        if (*type == 1 || *type == 2)
            *count = 1u << (m & 15);
        else if (*type == 3)
            *count = 8;
        else if (*type == 8)
            *count = (m & 15) + 1;
        else
            *count = 0;
        return *pos + *count <= b->table ? 0 : -1;
    }
    if (*type != 4 && *type != 5 && *type != 6 && *type != 10 && *type != 12 && *type != 13)
        return -1;
    if (*count == 15) {                 /* the count follows as an int object */
        uint8_t im = b->d[*pos];
        if (im >> 4 != 1 || (im & 15) > 3)
            return -1;
        *count = be(b->d + *pos + 1, 1 << (im & 15));
        *pos += 1 + (1 << (im & 15));
    }
    uint64_t unit = *type == 6 ? 2 : *type >= 10 ? b->rsz * (*type == 13 ? 2 : 1) : 1;
    return *pos + *count * unit <= b->table ? 0 : -1;
}

/* every object parses and lies inside the object area: a whole-file check */
static int bpl_check(const struct bpl *b)
{
    int type;
    uint64_t count;
    size_t pos;
    for (uint64_t r = 0; r < b->nobj; r++)
        if (bpl_obj(b, r, &type, &count, &pos))
            return -1;
    return 0;
}

/* the data object under ASCII key KEY of the top dictionary */
static const uint8_t *bpl_get(const struct bpl *b, const char *key, uint64_t *len)
{
    int type;
    uint64_t n;
    size_t pos;
    if (bpl_obj(b, b->top, &type, &n, &pos) || type != 13)
        return NULL;
    for (uint64_t i = 0; i < n; i++) {
        int kt, vt;
        uint64_t kn, vn;
        size_t kp, vp;
        uint64_t kr = be(b->d + pos + i * b->rsz, b->rsz);
        uint64_t vr = be(b->d + pos + (n + i) * b->rsz, b->rsz);
        if (bpl_obj(b, kr, &kt, &kn, &kp) || kt != 5 || kn != strlen(key) ||
            memcmp(b->d + kp, key, kn))
            continue;
        if (bpl_obj(b, vr, &vt, &vn, &vp) || vt != 4)
            return NULL;
        *len = vn;
        return b->d + vp;
    }
    return NULL;
}

static uint8_t *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *p = n > 0 && n < (64 << 20) ? malloc(n) : NULL;
    if (p && fread(p, 1, n, f) != (size_t)n) {
        free(p);
        p = NULL;
    }
    fclose(f);
    *len = n;
    return p;
}

static int cmd_check(const char *path)
{
    size_t len;
    struct bpl b;
    uint8_t *d = slurp(path, &len);
    if (!d || bpl_open(&b, d, len) || bpl_check(&b)) {
        printf("%s: not a sound binary plist\n", path);
        return 1;
    }
    printf("%s: binary plist, %llu objects, all sound (%zu bytes)\n", path,
           (unsigned long long)b.nobj, len);
    free(d);
    return 0;
}

/*
 * k94file keybag SYSTEMBAG: the class keys.  systembag.kb (decrypted, class
 * D) is a plist whose _MKBPAYLOAD is AES-256-CBC (PKCS#7 padding) with the
 * BAG1 locker's key (its last 32 bytes, /tmp/k94bag1) and the plist's own
 * _MKBIV.  That gives another plist; its KeyBagKeys is the keybag:
 * tag-length-value (4-byte tag, big-endian
 * u32 length): DATA { VERS, TYPE, UUID, HMCK, WRAP, SALT, ITER, ..., then
 * per class UUID, CLAS, WRAP, KTYP, WPKY }, SIGN.  WRAP bit 2: RFC 3394
 * wrapped with the passcode key; bit 1: then AES-CBC with key 0x835 (no
 * integrity check of its own).  Keys that need no passcode go to
 * /tmp/k94classN.
 */
static int cmd_keybag(const char *path)
{
    size_t len;
    uint64_t plen;
    struct bpl b;
    uint8_t bag1[48], uid[32];
    uint8_t *d = slurp(path, &len);
    if (!d || bpl_open(&b, d, len)) {
        fprintf(stderr, "%s: not a binary plist\n", path);
        return 1;
    }
    uint64_t ivlen;
    const uint8_t *pl = bpl_get(&b, "_MKBPAYLOAD", &plen), *iv = bpl_get(&b, "_MKBIV", &ivlen);
    if (!pl || plen % 16 || plen < 48 || plen > (1 << 20) || !iv || ivlen != 16) {
        fprintf(stderr, "%s: no _MKBPAYLOAD / _MKBIV\n", path);
        return 1;
    }
    if (!read_all("/tmp/k94bag1", bag1, 48) || !read_all("/tmp/k94uid", uid, 32)) {
        fprintf(stderr, "need /tmp/k94bag1 and /tmp/k94uid (k94aes uid, eff)\n");
        return 1;
    }
    uint8_t *kb = malloc(plen), prev[16], c[16];
    struct aeskey k;
    aes_expand(bag1 + 16, 32, &k);
    memcpy(kb, pl, plen);
    memcpy(prev, iv, 16);
    for (uint64_t o = 0; o < plen; o += 16) {
        memcpy(c, kb + o, 16);
        aes_decrypt_block(&k, kb + o);
        for (int i = 0; i < 16; i++)
            kb[o + i] ^= prev[i];
        memcpy(prev, c, 16);
    }
    uint8_t pad = kb[plen - 1];
    struct bpl inner;
    uint64_t blen;
    const uint8_t *blob;
    if (pad < 1 || pad > 16 || bpl_open(&inner, kb, plen - pad) ||
        !(blob = bpl_get(&inner, "KeyBagKeys", &blen)) || blen < 8 || memcmp(blob, "DATA", 4)) {
        fprintf(stderr, "payload does not decrypt to a keybag (BAG1 wrong?)\n");
        return 1;
    }
    uint64_t dlen = be(blob + 4, 4);
    if (dlen + 8 > blen) {
        fprintf(stderr, "keybag DATA length %llu\n", (unsigned long long)dlen);
        return 1;
    }
    struct aeskey k835;
    aes_expand(uid, 16, &k835);
    int cls = -1, wrap = -1, got = 0, need = 0;
    for (uint64_t o = 8; o + 8 <= dlen + 8; ) {
        const uint8_t *t = blob + o;
        uint32_t l = be(t + 4, 4);
        const uint8_t *v = t + 8;
        if (o + 8 + l > dlen + 8)
            break;
        uint32_t num = l == 4 ? (uint32_t)be(v, 4) : 0;
        if (!memcmp(t, "VERS", 4))
            printf("keybag version %u\n", num);
        else if (!memcmp(t, "TYPE", 4))
            printf("keybag type %u\n", num);
        else if (!memcmp(t, "ITER", 4))
            printf("passcode iterations %u\n", num);
        else if (!memcmp(t, "UUID", 4))
            cls = wrap = -1;
        else if (!memcmp(t, "CLAS", 4))
            cls = num;
        else if (!memcmp(t, "WRAP", 4) && cls < 0)
            printf("keybag wrap %u\n", num);
        else if (!memcmp(t, "WRAP", 4))
            wrap = num;
        else if (!memcmp(t, "WPKY", 4) && cls >= 0) {
            uint8_t key[64];
            int ok = 0;
            if (wrap == 1 && l == 32) {     /* device only: AES-CBC, zero IV */
                uint8_t p0[16] = { 0 }, cc[16];
                memcpy(key, v, 32);
                for (int q = 0; q < 32; q += 16) {
                    memcpy(cc, key + q, 16);
                    aes_decrypt_block(&k835, key + q);
                    for (int i = 0; i < 16; i++)
                        key[q + i] ^= p0[i];
                    memcpy(p0, cc, 16);
                }
                ok = 1;
            }
            if (ok) {
                char kp[32];
                snprintf(kp, sizeof(kp), "/tmp/k94class%d", cls);
                FILE *f = fopen(kp, "wb");
                if (f) {
                    fchmod(fileno(f), 0600);
                    fwrite(key, 1, 32, f);
                    fclose(f);
                }
                printf("class %2d: decrypted with key 0x835 -> %s\n", cls, kp);
                got++;
            } else {
                printf("class %2d: wrap %d, %u bytes -- %s\n", cls, wrap, l,
                       wrap & 2 ? "needs the passcode" : "not unwrapped");
                need++;
            }
            memset(key, 0, sizeof(key));
        }
        o += 8 + l;
    }
    memset(kb, 0, plen);
    memset(&k, 0, sizeof(k));
    memset(&k835, 0, sizeof(k835));
    memset(bag1, 0, sizeof(bag1));
    memset(uid, 0, sizeof(uid));
    printf("%d class keys unwrapped, %d not\n", got, need);
    return got ? 0 : 1;
}

/* k94file census DIR: files and bytes per protection class (counts only) */
static unsigned long long cen_n[16], cen_bytes[16], cen_none, big_size;
static char big_path[512];

static void cen_one(const char *path, const struct stat *st)
{
    uint8_t x[64];
    ssize_t n = getxattr(path, "osx.com.apple.system.cprotect", x, sizeof(x));
    if (n < 12) {
        cen_none++;
        return;
    }
    unsigned c = x[8] & 15;
    cen_n[c]++;
    cen_bytes[c] += st->st_size;
    size_t l = strlen(path);
    if (c == 4 && l > 6 && !strcmp(path + l - 6, ".plist") &&
        (unsigned long long)st->st_size > big_size && st->st_size < (1 << 20) &&
        l < sizeof(big_path)) {
        big_size = st->st_size;
        memcpy(big_path, path, l + 1);
    }
}

static void cen_walk(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    if (!d)
        return;
    while ((e = readdir(d))) {
        char path[1024];
        struct stat st;
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        if (snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) >= (int)sizeof(path) ||
            lstat(path, &st))
            continue;
        if (S_ISDIR(st.st_mode))
            cen_walk(path);
        else if (S_ISREG(st.st_mode))
            cen_one(path, &st);
    }
    closedir(d);
}

static int cmd_census(const char *dir)
{
    cen_walk(dir);
    for (int c = 0; c < 16; c++)
        if (cen_n[c])
            printf("class %2d: %8llu files, %10llu MB\n", c, cen_n[c], cen_bytes[c] >> 20);
    printf("no cprotect: %llu files\n", cen_none);
    if (big_size)
        printf("largest class-4 plist under 1 MiB: %s (%llu bytes)\n", big_path, big_size);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "census"))
        return cmd_census(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "check"))
        return cmd_check(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "keybag")) {
        aes_tables();
        if (aes_selftest())
            return 1;
        return cmd_keybag(argv[2]);
    }
    int test = argc > 1 && !strcmp(argv[1], "-t");
    if (argc - test < 3) {
        fprintf(stderr, "usage: k94file [-t] RAWDEV FILE [OUT] | check BPLIST | keybag SYSTEMBAG | census DIR\n");
        return 2;
    }
    const char *rawdev = argv[1 + test], *path = argv[2 + test];
    const char *outp = argc - test > 3 ? argv[3 + test] : NULL;

    aes_tables();
    uint8_t h[20];
    sha1((const uint8_t *)"abc", 3, h);
    if (aes_selftest() || h[0] != 0xa9 || h[1] != 0x99 || h[19] != 0x9d) {
        fprintf(stderr, "k94file: crypto self-test failed\n");
        return 1;
    }

    uint8_t fk[32];
    int klen = 0;
    unsigned cls = 0;
    int r = file_key(path, fk, &klen, &cls);
    if (r < 0)
        return 1;
    if (r == 0) {
        fprintf(stderr, "%s: no cprotect attribute (not protected?)\n", path);
        return 1;
    }
    struct aeskey key, ivk;
    aes_expand(fk, klen >= 32 ? 32 : 16, &key);
    sha1(fk, klen >= 32 ? 32 : klen, h);
    aes_expand(h, 16, &ivk);
    memset(fk, 0, sizeof(fk));

    struct stat st;
    int fd = open(path, O_RDONLY), raw = open(rawdev, O_RDONLY);
    if (fd < 0 || raw < 0 || fstat(fd, &st)) {
        perror(fd < 0 ? path : rawdev);
        return 1;
    }
    uint32_t nblk = (st.st_size + BLK - 1) / BLK;
    static uint8_t b[BLK], c[BLK];

    int scheme = getenv("K94FILE_SCHEME") ? atoi(getenv("K94FILE_SCHEME")) : 0;
    if (test) {
        int pb = 0;
        if (!nblk || ioctl(fd, FIBMAP, &pb) || !pb) {
            fprintf(stderr, "%s: empty or not mapped\n", path);
            return 1;
        }
        if (pread(raw, c, BLK, (off_t)pb * BLK) != BLK) {
            perror(rawdev);
            return 1;
        }
        int found = -1;
        for (int s = 0; s < SCHEMES && found < 0; s++) {
            uint8_t iv[16];
            memcpy(b, c, BLK);
            block_iv(s, &ivk, 0, pb, iv);
            decrypt_block(&key, iv, b);
            const char *m = magic(b);
            if (m) {
                if (test)
                    printf("%s: class %u, AES-%d, %s: %s\n", path, cls, klen >= 32 ? 256 : 128,
                           scheme_name[s], m);
                found = s;
            }
        }
        if (found < 0) {
            fprintf(stderr, "%s: class %u, no scheme gives a known signature\n", path, cls);
            return 1;
        }
        /* per block: how plain the IV-independent part looks (share of
         * bytes that are 0, ASCII text or 0xff), and the same for the first
         * 16 bytes under each scheme */
        for (uint32_t i = 0; i < nblk && i < 8; i++) {
            int q = i;
            if (ioctl(fd, FIBMAP, &q) || !q || pread(raw, c, BLK, (off_t)q * BLK) != BLK)
                break;
            printf("  block %u at %d:", i, q);
            for (int sch = 0; sch < SCHEMES; sch++) {
                uint8_t iv[16];
                int plain = 0, head = 0;
                memcpy(b, c, BLK);
                block_iv(sch, &ivk, i, q, iv);
                decrypt_block(&key, iv, b);
                for (int k = 0; k < BLK; k++) {
                    int ok = !b[k] || b[k] == 0xff || (b[k] >= 0x20 && b[k] < 0x7f) || b[k] == '\n';
                    if (k >= 16)
                        plain += ok;
                    else
                        head += ok;
                }
                if (sch == 0)
                    printf(" body %d%%; head", plain * 100 / (BLK - 16));
                printf(" s%d %d/16", sch, head);
            }
            printf("\n");
        }
        return 0;
    }

    FILE *out = outp ? fopen(outp, "wb") : stdout;
    if (!out) {
        perror(outp);
        return 1;
    }
    for (uint32_t i = 0; i < nblk; i++) {
        int pb = i;
        if (ioctl(fd, FIBMAP, &pb)) {
            perror("FIBMAP");
            return 1;
        }
        uint32_t n = i + 1 < nblk ? BLK : st.st_size - (off_t)i * BLK;
        if (!pb) {                          /* a hole */
            memset(b, 0, BLK);
        } else {
            uint8_t iv[16];
            if (pread(raw, b, BLK, (off_t)pb * BLK) != BLK) {
                perror(rawdev);
                return 1;
            }
            block_iv(scheme, &ivk, i, pb, iv);
            decrypt_block(&key, iv, b);
        }
        if (fwrite(b, 1, n, out) != n) {
            perror("write");
            return 1;
        }
    }
    memset(&key, 0, sizeof(key));
    if (out != stdout)
        fclose(out);
    return 0;
}
