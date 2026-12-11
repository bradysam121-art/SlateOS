/*
 * k94aes -- the A5's (S5L8940X) hardware AES engine from Linux userspace.
 *
 * The engine sits behind the CDMA controller: channel 1 feeds memory into
 * the AES block, channel 2 writes its output back.  The register layout
 * follows iBoot's aes_hw_crypto_cmd (K94 iBEC, drivers/apple/cdma):
 *
 *   PMGR 0x3f101078       clock gate 0x1c (CDMA), low nibble on, next nibble status
 *   CDMA 0x37000000       +0 channel clock on (1 << ch), +8 off, +0x10 status
 *        0x37000000+ch*0x1000   +0 control/status, +0xc length, +0x14 descriptor
 *   AES  0x37800000       hardware keys disabled (bit 0 UID, 1 GID0, 2 GID1)
 *        0x37801000       +0 config, +0x10..0x1c IV, +0x20..0x3c key
 *
 * Config: 0x10000 encrypt, 0x20000 CBC, key size << 18 (0 = 128 bits),
 * 0x100000 user key, hardware key << 21, and 0x100 always.
 *
 * DMA descriptors and data live in one page of DRAM that Linux doesn't use
 * (above the end of its memory node, below 512 MiB), mapped uncached
 * through /dev/mem, so no cache maintenance is needed.
 *
 * Nothing here touches the flash.  The UID key never leaves the engine; the
 * keys derived from it are written only to a tmpfs file and never printed.
 *
 *   k94aes status          clocks, key-disable bits, channel state (read-only)
 *   k94aes test            AES-128-CBC with a user key: NIST SP 800-38A F.2.1
 *   k94aes uid [OUT]       derive keys 0x835 and 0x89B with the UID key into OUT
 *                          (default /tmp/k94uid, mode 0600); prints checksums only
 *   k94aes eff RAW1 RAW2   two raw copies of the effaceable page (chip 7, block 1):
 *                          unwrap Dkey with 0x835 (RFC 3394 check), LwVM locker
 *                          with 0x89B -> /tmp/k94lwvm
 *   k94aes emftest PAGE    find the Data partition's key in /tmp/k94lwvm against
 *                          Data's first page as stored -> /tmp/k94datakey
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PMGR_PAGE   0x3f101000u
#define CDMA_GATE   0x78            /* 0x3f101008 + 0x1c * 4 */
#define CDMA_BASE   0x37000000u
#define AES_BASE    0x37800000u
#define BUF_PHYS    0x9fe00000u     /* outside Linux's memory (ends 0x9f6fc000) */

#define AES_CFG     0x1000
#define AES_IV      0x1010
#define AES_KEY     0x1020

#define CH_IN       1
#define CH_OUT      2

static volatile uint32_t *pmgr, *cdma, *aes, *buf;

#define R(p, off)       ((p)[(off) / 4])
#define W(p, off, v)    ((p)[(off) / 4] = (v))

static volatile uint32_t *map(int fd, uint32_t phys, size_t len)
{
    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, phys);
    if (p == MAP_FAILED) {
        fprintf(stderr, "mmap 0x%08x: %s\n", phys, strerror(errno));
        exit(1);
    }
    return p;
}

static uint64_t now_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

static int gate_on(void)
{
    uint32_t v = R(pmgr, CDMA_GATE);
    return (v & 0xf) == 0xf && ((v >> 4) & 0xf) == 0xf;
}

static int clocks_on(void)
{
    if (!gate_on()) {
        W(pmgr, CDMA_GATE, R(pmgr, CDMA_GATE) | 0xf);
        uint64_t t0 = now_us();
        while (!gate_on())
            if (now_us() - t0 > 100000) {
                fprintf(stderr, "CDMA clock gate stays off (0x%08x)\n", R(pmgr, CDMA_GATE));
                return 0;
            }
    }
    for (int ch = CH_IN; ch <= CH_OUT; ch++)
        if (!(R(cdma, 0x10) & (1u << ch)))
            W(cdma, 0x0, 1u << ch);
    return 1;
}

/* Descriptor pair per channel: [next, flags, addr, len], then a terminator. */
static void channel(int ch, uint32_t addr, uint32_t len, int to_aes)
{
    uint32_t d = 0x40 * ch;             /* byte offset into buf */
    volatile uint32_t *c = cdma + ch * 0x1000 / 4;

    c[0] = 2;
    buf[d / 4 + 0] = BUF_PHYS + d + 0x20;
    buf[d / 4 + 1] = to_aes ? 0x2030103 : 0x2000103;
    buf[d / 4 + 2] = addr;
    buf[d / 4 + 3] = len;
    buf[d / 4 + 8] = 0;
    buf[d / 4 + 9] = 0;
    c[0xc / 4] = len;
    c[0x14 / 4] = BUF_PHYS + d;
    c[0] = 0x21c0080 | (to_aes ? 0x100 : 0);
}

static int wait_channel(int ch)
{
    volatile uint32_t *c = cdma + ch * 0x1000 / 4;
    uint64_t t0 = now_us();

    while ((c[0] & 0x30000) == 0x10000)
        if (now_us() - t0 > 200000) {
            fprintf(stderr, "CDMA channel %d timeout (0x%08x)\n", ch, c[0]);
            return 0;
        }
    return 1;
}

#define DATA_IN     0x200
#define DATA_OUT    0x600
#define DATA_MAX    0x400

/*
 * One AES-CBC/ECB operation through the engine.  hwkey < 0: user key (16
 * bytes); otherwise the hardware key index (0 = UID).
 */
static int aes_cmd_k(int encrypt, int cbc, int hwkey, const uint8_t *key, int keylen,
                     const uint8_t *iv, const uint8_t *in, uint8_t *out, uint32_t len)
{
    uint32_t w[8];

    if (len == 0 || len % 16 || len > DATA_MAX)
        return 0;
    if (hwkey < 0 && keylen != 16 && keylen != 24 && keylen != 32)
        return 0;
    if (hwkey >= 0 && (R(aes, 0) & (1u << hwkey))) {
        fprintf(stderr, "hardware key %d is disabled (0x%08x)\n", hwkey, R(aes, 0));
        return 0;
    }
    if (!clocks_on())
        return 0;

    memset(w, 0, sizeof(w));
    if (iv)
        memcpy(w, iv, 16);
    for (int i = 0; i < 4; i++)
        W(aes, AES_IV + 4 * i, w[i]);
    uint32_t size = 0;
    if (hwkey < 0) {
        memcpy(w, key, keylen);
        for (int i = 0; i < keylen / 4; i++)
            W(aes, AES_KEY + 4 * i, w[i]);
        size = (keylen - 16) / 8;       /* 0 = 128, 1 = 192, 2 = 256 bits */
        memset(w, 0, sizeof(w));
    }
    W(aes, AES_CFG, (encrypt ? 0x10000 : 0) | 0x100 | (cbc ? 0x20000 : 0) | size << 18 |
                    (hwkey < 0 ? 0x100000 : (uint32_t)hwkey << 21));

    for (uint32_t i = 0; i < len / 4; i++) {
        uint32_t v;
        memcpy(&v, in + 4 * i, 4);
        buf[DATA_IN / 4 + i] = v;
        buf[DATA_OUT / 4 + i] = 0;
    }
    channel(CH_IN, BUF_PHYS + DATA_IN, len, 1);
    channel(CH_OUT, BUF_PHYS + DATA_OUT, len, 0);
    cdma[CH_IN * 0x1000 / 4] |= 1;
    cdma[CH_OUT * 0x1000 / 4] |= 1;
    int ok = wait_channel(CH_IN) && wait_channel(CH_OUT);

    for (int i = 0; i < 8; i++)          /* clear the key registers */
        W(aes, AES_KEY + 4 * i, 0);
    if (!ok)
        return 0;
    for (uint32_t i = 0; i < len / 4; i++) {
        uint32_t v = buf[DATA_OUT / 4 + i];
        memcpy(out + 4 * i, &v, 4);
        buf[DATA_IN / 4 + i] = buf[DATA_OUT / 4 + i] = 0;
    }
    return 1;
}

static int aes_cmd(int encrypt, int cbc, int hwkey, const uint8_t *key, const uint8_t *iv,
                   const uint8_t *in, uint8_t *out, uint32_t len)
{
    return aes_cmd_k(encrypt, cbc, hwkey, key, 16, iv, in, out, len);
}

/* RFC 3394 key unwrap (n 64-bit blocks of key from n + 1 of input). */
static int aes_unwrap(const uint8_t *kek, int keklen, const uint8_t *in, int inlen, uint8_t *out)
{
    int n = inlen / 8 - 1;
    uint8_t a[8], b[16];

    if (n < 2 || n > 8 || inlen % 8)
        return 0;
    memcpy(a, in, 8);
    memcpy(out, in + 8, 8 * n);
    for (int j = 5; j >= 0; j--)
        for (int i = n; i >= 1; i--) {
            uint64_t t = (uint64_t)n * j + i;
            for (int k = 0; k < 8; k++)
                a[7 - k] ^= (uint8_t)(t >> (8 * k));
            memcpy(b, a, 8);
            memcpy(b + 8, out + 8 * (i - 1), 8);
            if (!aes_cmd_k(0, 0, -1, kek, keklen, NULL, b, b, 16))
                return 0;
            memcpy(a, b, 8);
            memcpy(out + 8 * (i - 1), b + 8, 8);
        }
    memset(b, 0, sizeof(b));
    for (int k = 0; k < 8; k++)
        if (a[k] != 0xa6)
            return -1;
    return 1;
}

static void hex(const char *label, const uint8_t *p, int n)
{
    printf("%s", label);
    for (int i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

static int unhex(const char *s, uint8_t *out, int n)
{
    for (int i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return 0;
        out[i] = v;
    }
    return 1;
}

static int cmd_status(void)
{
    uint32_t g = R(pmgr, CDMA_GATE);
    printf("CDMA gate 0x%08x (%s)\n", g, gate_on() ? "on" : "off");
    if (!gate_on())
        return 0;
    printf("channel clocks 0x%08x\n", R(cdma, 0x10));
    printf("key-disable 0x%08x: UID %s, GID0 %s, GID1 %s\n", R(aes, 0),
           R(aes, 0) & 1 ? "off" : "on", R(aes, 0) & 2 ? "off" : "on",
           R(aes, 0) & 4 ? "off" : "on");
    for (int ch = CH_IN; ch <= CH_OUT; ch++)
        printf("channel %d: 0x%08x\n", ch, cdma[ch * 0x1000 / 4]);
    return 0;
}

/* NIST SP 800-38A F.2.1 / F.2.2, first two blocks. */
static int cmd_test(void)
{
    uint8_t key[16], iv[16], pt[32], ct[32], out[32];

    unhex("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
    unhex("000102030405060708090a0b0c0d0e0f", iv, 16);
    unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51", pt, 32);
    unhex("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2", ct, 32);

    if (!aes_cmd(1, 1, -1, key, iv, pt, out, 32))
        return 1;
    hex("encrypt: ", out, 32);
    int e = !memcmp(out, ct, 32);
    if (!aes_cmd(0, 1, -1, key, iv, ct, out, 32))
        return 1;
    hex("decrypt: ", out, 32);
    int d = !memcmp(out, pt, 32);
    printf("encrypt %s, decrypt %s\n", e ? "OK" : "WRONG", d ? "OK" : "WRONG");
    return !(e && d);
}

/* FNV-1a, only to compare runs without showing the key. */
static uint32_t check(const uint8_t *p, int n)
{
    uint32_t h = 2166136261u;
    for (int i = 0; i < n; i++)
        h = (h ^ p[i]) * 16777619u;
    return h;
}

/*
 * iOS derives its device keys by encrypting fixed blocks with the UID key
 * (AES-128-CBC, zero IV): 0x835 from 16 x 0x01, 0x89B from 183e9967...
 */
static int cmd_uid(const char *path)
{
    uint8_t in835[16], in89b[16], k[32];

    memset(in835, 1, 16);
    unhex("183e99676bb03c546fa468f51c0cbd49", in89b, 16);
    if (!aes_cmd(1, 1, 0, NULL, NULL, in835, k, 16) ||
        !aes_cmd(1, 1, 0, NULL, NULL, in89b, k + 16, 16))
        return 1;
    if (!memcmp(k, in835, 16) || !memcmp(k + 16, in89b, 16)) {
        fprintf(stderr, "engine passed the data through unchanged\n");
        return 1;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, k, 32) != 32) {
        perror(path);
        return 1;
    }
    close(fd);
    printf("key 0x835 check %08x, key 0x89B check %08x -> %s\n",
           check(k, 16), check(k + 16, 16), path);
    memset(k, 0, sizeof(k));
    return 0;
}

static int read_file(const char *path, uint8_t *p, size_t len)
{
    int fd = open(path, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, p, len);
    if (fd >= 0)
        close(fd);
    if (n != (ssize_t)len) {
        fprintf(stderr, "%s: need %zu bytes\n", path, len);
        return 0;
    }
    return 1;
}

static int write_secret(const char *path, const uint8_t *p, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, p, len) != (ssize_t)len) {
        perror(path);
        return 0;
    }
    close(fd);
    return 1;
}

/*
 * The effaceable unit, from a raw boot-format page (k94raw page: 8832 bytes,
 * chunks of 512 data + 53 BCH parity).  Header: the first 16 bytes XOR the
 * next 16 give "ecaF"; lockers from byte 64: "kL", u16 length, a reversed
 * 4-byte tag (high bit of the first letter = protected), the data; "DONE"
 * ends them.
 */
#define RAW_PAGE    8832
#define UNIT        2048

struct locker { char tag[5]; const uint8_t *data; int len; };

static int lockers(const uint8_t *raw, uint8_t *unit, struct locker *l, int max)
{
    for (int k = 0; k < UNIT / 512; k++)
        memcpy(unit + 512 * k, raw + 565 * k, 512);
    for (int i = 0; i < 4; i++)
        if ((unit[i] ^ unit[16 + i]) != "ecaF"[i])
            return -1;
    int n = 0;
    for (int off = 64; off + 8 <= UNIT && unit[off] == 'k' && unit[off + 1] == 'L' && n < max; ) {
        int len = unit[off + 2] | unit[off + 3] << 8;
        if (off + 8 + len > UNIT)
            return -1;
        for (int i = 0; i < 4; i++)
            l[n].tag[i] = unit[off + 7 - i] & (i ? 0xff : 0x7f);
        l[n].tag[4] = 0;
        l[n].data = unit + off + 8;
        l[n].len = len;
        n++;
        if (!memcmp(l[n - 1].tag, "DONE", 4))
            return n;
        off += 8 + len;
    }
    return -1;
}

static const struct locker *find(const struct locker *l, int n, const char *tag)
{
    for (int i = 0; i < n; i++)
        if (!memcmp(l[i].tag, tag, 4))
            return &l[i];
    return NULL;
}

/*
 * k94aes eff RAW1 RAW2 [UID]: two copies of the effaceable page must agree;
 * unwrap Dkey with key 0x835 (RFC 3394's check proves the UID path) and
 * decrypt the LwVM locker with key 0x89B into /tmp/k94lwvm.
 */
static int cmd_eff(const char *r1, const char *r2, const char *uidpath)
{
    static uint8_t raw[2][RAW_PAGE], unit[2][UNIT];
    struct locker l[2][16];
    uint8_t uid[32], out[64];
    int n[2];

    if (!read_file(r1, raw[0], RAW_PAGE) || !read_file(r2, raw[1], RAW_PAGE) ||
        !read_file(uidpath, uid, 32))
        return 1;
    for (int c = 0; c < 2; c++)
        if ((n[c] = lockers(raw[c], unit[c], l[c], 16)) < 0) {
            fprintf(stderr, "copy %d: no effaceable unit\n", c + 1);
            return 1;
        }
    if (n[0] != n[1] || memcmp(unit[0], unit[1], l[0][n[0] - 1].data - unit[0])) {
        fprintf(stderr, "the two copies differ\n");
        return 1;
    }
    for (int i = 0; i < n[0]; i++)
        printf("locker %s, %d bytes\n", l[0][i].tag, l[0][i].len);

    const struct locker *d = find(l[0], n[0], "Dkey"), *v = find(l[0], n[0], "LwVM");
    const struct locker *bag = find(l[0], n[0], "BAG1");
    int rc = 0;
    /* BAG1 is not wrapped: magic ("1GAB" as stored), IV (16), key (32) for
     * systembag.kb's payload */
    if (bag && bag->len == 52 && (!memcmp(bag->data, "BAG1", 4) || !memcmp(bag->data, "1GAB", 4))) {
        if (write_secret("/tmp/k94bag1", bag->data + 4, 48))
            printf("BAG1 locker -> /tmp/k94bag1\n");
        else
            rc = 1;
    }
    if (d && d->len == 40) {
        int r = aes_unwrap(uid, 16, d->data, 40, out);
        printf("Dkey unwrapped with key 0x835: %s\n",
               r > 0 ? "integrity check OK -- the UID key is the device's" :
               r < 0 ? "integrity check FAILED" : "engine error");
        rc |= r <= 0;
        if (r > 0 && !write_secret("/tmp/k94dkey", out, 32))
            rc = 1;
    }
    if (v && v->len % 16 == 0 && v->len <= 64 + 16) {
        uint8_t lw[80];
        if (aes_cmd(0, 1, -1, uid + 16, NULL, v->data, lw, v->len) &&
            write_secret("/tmp/k94lwvm", lw, v->len))
            printf("LwVM locker decrypted with key 0x89B -> /tmp/k94lwvm\n");
        else
            rc = 1;
        memset(lw, 0, sizeof(lw));
    }
    memset(uid, 0, sizeof(uid));
    memset(out, 0, sizeof(out));
    return rc;
}

/*
 * k94aes emftest PAGE: which part of the decrypted LwVM locker opens Data?
 * PAGE is Data's first 8 KiB as stored.  In CBC, plaintext block 64 (byte
 * 1024, the HFS volume header) is D(C[64]) ^ C[63] whatever the IV, so only
 * the key is tested.  The key that works goes to /tmp/k94datakey.
 */
static int cmd_emftest(const char *page)
{
    static uint8_t p[8192];
    uint8_t lw[80], blk[16];
    struct stat st;

    if (!read_file(page, p, sizeof(p)) || stat("/tmp/k94lwvm", &st) ||
        !read_file("/tmp/k94lwvm", lw, st.st_size))
        return 1;
    int found = 0;
    for (int klen = 16; klen <= 32; klen += 16)
        for (int off = 0; off + klen <= st.st_size; off += 4) {
            if (!aes_cmd_k(0, 0, -1, lw + off, klen, NULL, p + 1024, blk, 16))
                return 1;
            for (int i = 0; i < 16; i++)
                blk[i] ^= p[1008 + i];
            if (blk[0] == 'H' && (blk[1] == '+' || blk[1] == 'X') && blk[2] == 0) {
                printf("AES-%d key at locker offset %d opens Data: signature %c%c version %d\n",
                       klen * 8, off, blk[0], blk[1], blk[3]);
                if (!found && !write_secret("/tmp/k94datakey", lw + off, klen))
                    return 1;
                found = 1;
            }
        }
    memset(lw, 0, sizeof(lw));
    if (!found)
        printf("no 16- or 32-byte window of the locker opens Data\n");
    return !found;
}

static void page_iv(uint32_t x, uint8_t iv[16])
{
    for (int i = 0; i < 4; i++) {
        x = x >> 1 ^ (x & 1 ? 0x80000061u : 0);
        memcpy(iv + 4 * i, &x, 4);
    }
}

/*
 * k94aes ivtest PAGE LPN PARTSTART: the IV of Data's first page.  Its first
 * 16 bytes of plaintext are zero (HFS boot blocks), so D(C[0]) is the IV.
 * Also shows whether the chain runs over 8 KiB or restarts at 4 KiB (byte
 * 4096 is the start of the allocation bitmap: mostly 0xff).
 */
static int cmd_ivtest(const char *page, uint32_t lpn, uint32_t start)
{
    static uint8_t p[8192];
    uint8_t key[32], x[16], iv[16], b[16];

    if (!read_file(page, p, sizeof(p)) || !read_file("/tmp/k94datakey", key, 32))
        return 1;
    if (!aes_cmd_k(0, 0, -1, key, 32, NULL, p, x, 16) ||
        !aes_cmd_k(0, 0, -1, key, 32, NULL, p + 4096, b, 16))
        return 1;
    static const char *name[] = { "zero", "lfsr(lpn)", "lfsr(lpn - partition start)",
                                  "lfsr(4K sector)", "lfsr(4K sector in partition)" };
    uint32_t v[] = { 0, lpn, lpn - start, lpn * 2, (lpn - start) * 2 };
    int hit = -1;
    for (int i = 0; i < 5 && hit < 0; i++) {
        if (i == 0)
            memset(iv, 0, 16);
        else
            page_iv(v[i], iv);
        if (!memcmp(iv, x, 16))
            hit = i;
    }
    printf("first block's IV: %s\n", hit < 0 ? "none of the candidates" : name[hit]);
    uint8_t chained[16], restart2[16], restart1[16];
    page_iv(lpn * 2 + 1, iv);
    for (int i = 0; i < 16; i++) {
        chained[i] = b[i] ^ p[4096 - 16 + i];
        restart2[i] = b[i] ^ iv[i];
    }
    page_iv((lpn - start) * 2 + 1, iv);
    for (int i = 0; i < 16; i++)
        restart1[i] = b[i] ^ iv[i];
    hex("byte 4096, one 8K chain:         ", chained, 8);
    hex("byte 4096, 4K restart (abs):     ", restart2, 8);
    hex("byte 4096, 4K restart (in part): ", restart1, 8);
    memset(key, 0, sizeof(key));
    return hit < 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: k94aes status | test | uid [OUT] | eff RAW1 RAW2 [UID] | emftest PAGE\n");
        return 2;
    }
    int fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) {
        perror("/dev/mem");
        return 1;
    }
    pmgr = map(fd, PMGR_PAGE, 0x1000);
    if (!strcmp(argv[1], "status")) {
        if (gate_on()) {
            cdma = map(fd, CDMA_BASE, 0x3000);
            aes = map(fd, AES_BASE, 0x2000);
        }
        return cmd_status();
    }
    cdma = map(fd, CDMA_BASE, 0x3000);
    aes = map(fd, AES_BASE, 0x2000);
    buf = map(fd, BUF_PHYS, 0x1000);
    if (!strcmp(argv[1], "test"))
        return cmd_test();
    if (!strcmp(argv[1], "uid"))
        return cmd_uid(argc > 2 ? argv[2] : "/tmp/k94uid");
    if (!strcmp(argv[1], "eff") && argc >= 4)
        return cmd_eff(argv[2], argv[3], argc > 4 ? argv[4] : "/tmp/k94uid");
    if (!strcmp(argv[1], "emftest") && argc >= 3)
        return cmd_emftest(argv[2]);
    if (!strcmp(argv[1], "ivtest") && argc >= 5)
        return cmd_ivtest(argv[2], strtoul(argv[3], NULL, 0), strtoul(argv[4], NULL, 0));
    fprintf(stderr, "k94aes: unknown command %s\n", argv[1]);
    return 2;
}
