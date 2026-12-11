/*
 * k94crypt.h -- the software crypto the K94 tools share: AES-128/256 (both
 * directions, tables built at start, checked against FIPS-197 by
 * aes_selftest), the IOP's IV (an LFSR over a page number), CBC decryption,
 * RFC 3394 key unwrap and SHA-1.  No keys in here.
 */
#ifndef K94CRYPT_H
#define K94CRYPT_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>


static uint8_t sbox[256], isbox[256], m2[256], m3[256], m9[256], m11[256], m13[256], m14[256];

static __attribute__((unused)) uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t p = 0;
    while (b) {
        if (b & 1)
            p ^= a;
        a = (uint8_t)(a << 1) ^ (a & 0x80 ? 0x1b : 0);
        b >>= 1;
    }
    return p;
}

static __attribute__((unused)) void aes_tables(void)
{
    uint8_t p = 1, q = 1;
    do {
        p = p ^ (uint8_t)(p << 1) ^ (p & 0x80 ? 0x1b : 0);
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if (q & 0x80)
            q ^= 0x09;
        uint8_t x = q ^ (uint8_t)(q << 1 | q >> 7) ^ (uint8_t)(q << 2 | q >> 6) ^
                    (uint8_t)(q << 3 | q >> 5) ^ (uint8_t)(q << 4 | q >> 4);
        sbox[p] = x ^ 0x63;
    } while (p != 1);
    sbox[0] = 0x63;
    for (int i = 0; i < 256; i++) {
        isbox[sbox[i]] = i;
        m2[i] = gmul(i, 2);
        m3[i] = gmul(i, 3);
        m9[i] = gmul(i, 9);
        m11[i] = gmul(i, 11);
        m13[i] = gmul(i, 13);
        m14[i] = gmul(i, 14);
    }
}

/* AES-128 or AES-256 (len 16 or 32): the round keys */
struct aeskey {
    int nr;
    uint8_t rk[240];
};

static __attribute__((unused)) void aes_expand(const uint8_t *key, int len, struct aeskey *k)
{
    uint8_t rcon = 1, *rk = k->rk;
    int end = len == 32 ? 240 : 176;
    k->nr = len == 32 ? 14 : 10;
    memcpy(rk, key, len);
    for (int i = len; i < end; i += 4) {
        uint8_t t[4] = { rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1] };
        if (i % len == 0) {
            uint8_t t0 = t[0];
            t[0] = sbox[t[1]] ^ rcon;
            t[1] = sbox[t[2]];
            t[2] = sbox[t[3]];
            t[3] = sbox[t0];
            rcon = (uint8_t)(rcon << 1) ^ (rcon & 0x80 ? 0x1b : 0);
        } else if (len == 32 && i % len == 16) {
            for (int j = 0; j < 4; j++)
                t[j] = sbox[t[j]];
        }
        for (int j = 0; j < 4; j++)
            rk[i + j] = rk[i - len + j] ^ t[j];
    }
}

static __attribute__((unused)) void aes_decrypt_block(const struct aeskey *k, uint8_t s[16])
{
    const uint8_t *rk = k->rk;
    uint8_t t[16];
    for (int i = 0; i < 16; i++)
        s[i] ^= rk[16 * k->nr + i];
    for (int round = k->nr - 1; ; round--) {
        /* InvShiftRows + InvSubBytes */
        for (int c = 0; c < 4; c++)
            for (int r = 0; r < 4; r++)
                t[r + 4 * c] = isbox[s[r + 4 * ((c - r + 4) % 4)]];
        for (int i = 0; i < 16; i++)
            t[i] ^= rk[16 * round + i];
        if (round == 0) {
            memcpy(s, t, 16);
            return;
        }
        for (int c = 0; c < 4; c++) {
            uint8_t *a = t + 4 * c;
            s[4 * c + 0] = m14[a[0]] ^ m11[a[1]] ^ m13[a[2]] ^ m9[a[3]];
            s[4 * c + 1] = m9[a[0]] ^ m14[a[1]] ^ m11[a[2]] ^ m13[a[3]];
            s[4 * c + 2] = m13[a[0]] ^ m9[a[1]] ^ m14[a[2]] ^ m11[a[3]];
            s[4 * c + 3] = m11[a[0]] ^ m13[a[1]] ^ m9[a[2]] ^ m14[a[3]];
        }
    }
}

static __attribute__((unused)) void aes_encrypt_block(const struct aeskey *k, uint8_t s[16])
{
    const uint8_t *rk = k->rk;
    uint8_t t[16];
    for (int i = 0; i < 16; i++)
        s[i] ^= rk[i];
    for (int round = 1; ; round++) {
        /* SubBytes + ShiftRows */
        for (int c = 0; c < 4; c++)
            for (int r = 0; r < 4; r++)
                t[r + 4 * c] = sbox[s[r + 4 * ((c + r) % 4)]];
        if (round == k->nr) {
            for (int i = 0; i < 16; i++)
                s[i] = t[i] ^ rk[16 * round + i];
            return;
        }
        for (int c = 0; c < 4; c++) {
            uint8_t *a = t + 4 * c;
            s[4 * c + 0] = m2[a[0]] ^ m3[a[1]] ^ a[2] ^ a[3];
            s[4 * c + 1] = a[0] ^ m2[a[1]] ^ m3[a[2]] ^ a[3];
            s[4 * c + 2] = a[0] ^ a[1] ^ m2[a[2]] ^ m3[a[3]];
            s[4 * c + 3] = m3[a[0]] ^ a[1] ^ a[2] ^ m2[a[3]];
        }
        for (int i = 0; i < 16; i++)
            s[i] ^= rk[16 * round + i];
    }
}

static __attribute__((unused)) int aes_selftest(void)
{
    /* FIPS-197 appendix C.1 (AES-128) and C.3 (AES-256) */
    static const uint8_t ct128[16] = { 0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                                       0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a };
    static const uint8_t ct256[16] = { 0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
                                       0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89 };
    uint8_t key[32], b[16];
    struct aeskey k;
    for (int i = 0; i < 32; i++)
        key[i] = i;
    for (int len = 16; len <= 32; len += 16) {
        aes_expand(key, len, &k);
        memcpy(b, len == 16 ? ct128 : ct256, 16);
        aes_decrypt_block(&k, b);
        for (int i = 0; i < 16; i++)
            if (b[i] != (uint8_t)(i * 0x11))
                return -1;
        aes_encrypt_block(&k, b);
        if (memcmp(b, len == 16 ? ct128 : ct256, 16))
            return -1;
    }
    return 0;
}

/* the IOP's IV: four rounds of an LFSR over the page number, LE words */
static __attribute__((unused)) void page_iv(uint32_t x, uint8_t iv[16])
{
    for (int i = 0; i < 4; i++) {
        x = x >> 1 ^ (x & 1 ? 0x80000061u : 0);
        iv[4 * i] = x;
        iv[4 * i + 1] = x >> 8;
        iv[4 * i + 2] = x >> 16;
        iv[4 * i + 3] = x >> 24;
    }
}

static __attribute__((unused)) void cbc_decrypt(const struct aeskey *k, uint32_t ivpage, uint8_t *d, size_t n)
{
    uint8_t prev[16], c[16];
    page_iv(ivpage, prev);
    for (size_t o = 0; o < n; o += 16) {
        memcpy(c, d + o, 16);
        aes_decrypt_block(k, d + o);
        for (int i = 0; i < 16; i++)
            d[o + i] ^= prev[i];
        memcpy(prev, c, 16);
    }
}

/* the inverse, for writing pages as iOS does */
static __attribute__((unused)) void cbc_encrypt(const struct aeskey *k, uint32_t ivpage, uint8_t *d, size_t n)
{
    uint8_t prev[16];
    page_iv(ivpage, prev);
    for (size_t o = 0; o < n; o += 16) {
        for (int i = 0; i < 16; i++)
            d[o + i] ^= prev[i];
        aes_encrypt_block(k, d + o);
        memcpy(prev, d + o, 16);
    }
}

/* RFC 3394 key unwrap: inlen = 8 * (n + 1) bytes -> 8 * n; 1 if the check holds */
static __attribute__((unused)) int aes_unwrap(const struct aeskey *kek, const uint8_t *in, int inlen, uint8_t *out)
{
    int n = inlen / 8 - 1;
    uint8_t a[8], b[16];
    if (n < 2 || inlen % 8)
        return 0;
    memcpy(a, in, 8);
    memcpy(out, in + 8, 8 * n);
    for (int j = 5; j >= 0; j--)
        for (int i = n; i >= 1; i--) {
            uint64_t t = (uint64_t)n * j + i;
            for (int q = 0; q < 8; q++)
                a[7 - q] ^= (uint8_t)(t >> (8 * q));
            memcpy(b, a, 8);
            memcpy(b + 8, out + 8 * (i - 1), 8);
            aes_decrypt_block(kek, b);
            memcpy(a, b, 8);
            memcpy(out + 8 * (i - 1), b + 8, 8);
        }
    for (int q = 0; q < 8; q++)
        if (a[q] != 0xa6)
            return 0;
    return 1;
}

/* SHA-1 (FIPS 180-4), for the per-file IV key */
static __attribute__((unused)) void sha1(const uint8_t *msg, size_t len, uint8_t out[20])
{
    uint32_t h[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
    uint8_t blk[64];
    uint64_t bits = (uint64_t)len * 8;
    size_t total = (len + 9 + 63) / 64 * 64;
    for (size_t off = 0; off < total; off += 64) {
        for (int i = 0; i < 64; i++) {
            size_t p = off + i;
            blk[i] = p < len ? msg[p] : p == len ? 0x80 :
                     p >= total - 8 ? (uint8_t)(bits >> (8 * (total - 1 - p))) : 0;
        }
        uint32_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 16; i++)
            w[i] = (uint32_t)blk[4 * i] << 24 | blk[4 * i + 1] << 16 | blk[4 * i + 2] << 8 | blk[4 * i + 3];
        for (int i = 16; i < 80; i++) {
            uint32_t x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
            w[i] = x << 1 | x >> 31;
        }
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20)      { f = (b & c) | (~b & d);           k = 0x5a827999; }
            else if (i < 40) { f = b ^ c ^ d;                    k = 0x6ed9eba1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d);  k = 0x8f1bbcdc; }
            else             { f = b ^ c ^ d;                    k = 0xca62c1d6; }
            uint32_t t = (a << 5 | a >> 27) + f + e + k + w[i];
            e = d; d = c; c = b << 30 | b >> 2; b = a; a = t;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }
    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 4; j++)
            out[4 * i + j] = h[i] >> (24 - 8 * j);
}

#endif /* K94CRYPT_H */
