/*
 * k94nand -- iOS's partitions on the K94's raw NAND, read-only, for Linux on
 * the tablet: raw pages (k94raw's reader) -> VSVFL -> YAFTL -> LwVM -> NBD.
 *
 *   k94nand parts                     the LwVM partitions
 *   k94nand read LPN [N]              logical pages, decrypted, to stdout
 *   k94nand row CHIP ROW [m]          one physical page (hex row) decoded as
 *                                     the FTL reads it (m: Data's media key)
 *   k94nand serve [-n FIRST] [PART...]
 *                                     /dev/nbdFIRST.. (default 4), read-only,
 *                                     System by default; TERM or INT stops it
 *
 * The same steps as k94ftl.py (K94.md has the layout and where it comes
 * from), done here so the tablet needs no computer:
 *   - VSVFL: 16 banks (8 chips x 2 dies); bad blocks from each chip's newest
 *     VFL context (blocks 18-21);
 *   - YAFTL: the newest context ("CX01") found from the first page of every
 *     virtual block, its TOC, index pages on demand, and the blocks written
 *     after it replayed;
 *   - user pages AES-128-CBC'd with the FTL's fixed filesystem key, IV from
 *     the logical page number; FTL pages whitened with the IOP's key, IV from
 *     the row;
 *   - LwVM from logical page 0.
 *
 * The three Apple constants (two keys, the metadata table) are not in this
 * file: the computer writes them from the kernelcache with
 *     k94white.py --keys KERNELCACHE k94keys
 * and they go to the tablet's /tmp (RAM), K94NAND_KEYS (default /tmp/k94keys).
 *
 * Only k94raw's read commands reach the chips (its READ_ONLY_OPS); NBD
 * writes are refused.  Nothing here writes the flash.
 */
#define K94RAW_NO_MAIN
#include "k94raw.c"
/* k94raw's other readers, unused here */
static void *const k94raw_unused[] __attribute__((unused)) = { (void *)read_page, (void *)read_id };

#include <arpa/inet.h>
#include <endian.h>
#include <errno.h>              /* EIO, ENOMEM, EPERM */
#include <linux/nbd.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>

#define CHIPS           8
#define BANKS           16
#define PAGES           128
#define BLOCKS_PER_DIE  4152
#define PPVB            (PAGES * BANKS)         /* pages a virtual block */
#define INDEX_ENTRIES   (PAGE_DATA / 4)
#define FL_DATA         0x1000                  /* YAFTL metadata flags */
#define FL_CONTEXT      0x2000

static uint32_t rd32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static uint16_t rd16(const uint8_t *p) { return p[0] | p[1] << 8; }
static uint64_t rd64(const uint8_t *p) { return rd32(p) | (uint64_t)rd32(p + 4) << 32; }

#include "k94crypt.h"      /* AES-128/256, the IOP's IV, CBC */

/* ---- keys ---------------------------------------------------------------- */

static struct aeskey k_white, k_fs;
static uint32_t meta_table[256];

static int load_keys(void)
{
    const char *path = getenv("K94NAND_KEYS") ? getenv("K94NAND_KEYS") : "/tmp/k94keys";
    uint8_t b[32 + 1024];
    FILE *f = fopen(path, "rb");
    if (!f || fread(b, 1, sizeof(b), f) != sizeof(b)) {
        fprintf(stderr, "k94nand: %s: need the 1056 bytes `k94white.py --keys` writes\n", path);
        return -1;
    }
    fclose(f);
    aes_expand(b, 16, &k_white);
    aes_expand(b + 16, 16, &k_fs);
    for (int i = 0; i < 256; i++)
        meta_table[i] = rd32(b + 32 + 4 * i);
    return 0;
}

/* ---- pages ----------------------------------------------------------------- */

static unsigned long nreads, nfails;

struct pg {
    char cls;               /* D data, E erased, U uncorrectable, F bus failure */
    uint32_t row, lpn, usn;
    uint16_t flags;
};

/* one physical page; metadata de-whitened, data as read */
static struct pg read_row(int chip, uint32_t row, uint8_t *data)
{
    struct pg p = { 'F', row, 0xffffffff, 0xffffffff, 0xffff };
    uint8_t meta[12];
    uint32_t res[SECTORS], sum;
    uint8_t st;
    for (int tries = 0; tries < 3 && p.cls == 'F'; tries++) {
        nreads++;
        if (read_page_ecc(chip % 2, chip / 2, row, data, meta, res, &sum, &st)) {
            nfails++;
            continue;
        }
        int erased = 0, uecc = 0;
        for (int s = 0; s < SECTORS; s++) {
            if (res[s] & 2)
                erased++;
            else if (res[s] & 5)
                uecc++;
        }
        p.cls = erased == SECTORS ? 'E' : uecc ? 'U' : 'D';
    }
    if (p.cls == 'D') {
        for (int i = 0; i < 3; i++) {
            uint32_t w = rd32(meta + 4 * i) ^ meta_table[(row + i) & 0xff];
            memcpy(meta + 4 * i, &w, 4);        /* ARM is little-endian */
        }
        p.lpn = rd32(meta);
        p.usn = rd32(meta + 4);
        p.flags = rd16(meta + 8);
    }
    return p;
}

/* ---- VSVFL ---------------------------------------------------------------- */

static struct { int n; uint16_t bad[512], to[512]; } remap[CHIPS];
static uint32_t usable_blocks = 0;
/* each chip's spare pool from its newest VFL context (0xfff0 = free) */
static struct { uint32_t start, slots; uint16_t slot[512]; } pool[CHIPS];

static uint32_t vpn_row(uint32_t vpn, int *chip)
{
    uint32_t bank = vpn % BANKS, vpage = vpn / BANKS;
    uint32_t vb = vpage / PAGES, page = vpage % PAGES;
    uint32_t blk = 2 * vb + bank / CHIPS;
    *chip = bank % CHIPS;
    for (int i = 0; i < remap[*chip].n; i++)
        if (remap[*chip].bad[i] == blk) {
            blk = remap[*chip].to[i];
            break;
        }
    return page | (blk % BLOCKS_PER_DIE) << 7 | (blk / BLOCKS_PER_DIE) << 20;
}

static struct pg read_vpn(uint32_t vpn, uint8_t *data)
{
    int chip;
    uint32_t row = vpn_row(vpn, &chip);
    return read_row(chip, row, data);
}

/* an FTL page (VFL/YAFTL tables): whitened data */
static struct pg read_vpn_ftl(uint32_t vpn, uint8_t *data)
{
    struct pg p = read_vpn(vpn, data);
    if (p.cls == 'D')
        cbc_decrypt(&k_white, p.row, data, PAGE_DATA);
    return p;
}

static int load_vfl(void)
{
    static uint8_t d[PAGE_DATA], best[0x800];
    for (int chip = 0; chip < CHIPS; chip++) {
        uint32_t best_usn = 0;
        int found = 0;
        for (uint32_t b = 18; b <= 21; b++)
            for (uint32_t pg = 0; pg < PAGES; pg++) {
                uint8_t meta_ok;
                struct pg p = read_row(chip, b << 7 | pg, d);
                if (p.cls == 'E')
                    break;              /* contexts are written in order */
                meta_ok = p.cls == 'D' && p.flags == 0x8000;
                if (!meta_ok)
                    continue;
                cbc_decrypt(&k_white, p.row, d, PAGE_DATA);
                if (rd32(d + 0x7f4) >= 3)
                    continue;
                if (!found || rd32(d) > best_usn) {
                    best_usn = rd32(d);
                    memcpy(best, d, sizeof(best));
                    found = 1;
                }
            }
        if (!found) {
            fprintf(stderr, "k94nand: chip %d: no VFL context in blocks 18-21\n", chip);
            return -1;
        }
        uint32_t start = rd16(best + 0x698), spare = BLOCKS_PER_DIE - start;
        if (!usable_blocks)
            usable_blocks = rd16(best + 0x696);
        if (spare == 0 || spare > 256) {
            fprintf(stderr, "k94nand: chip %d: reserved pool starts at %u?\n", chip, start);
            return -1;
        }
        remap[chip].n = 0;
        pool[chip].start = start;
        pool[chip].slots = 2 * spare;
        for (uint32_t slot = 0; slot < 2 * spare; slot++)
            pool[chip].slot[slot] = rd16(best + 0x26 + 2 * slot);
        for (uint32_t slot = 0; slot < 2 * spare; slot++) {
            uint16_t bad = rd16(best + 0x26 + 2 * slot);
            if (bad == 0xfff0 || bad == 0xfffe || bad == 0xffff)
                continue;
            if (bad % 2 != slot / spare) {
                fprintf(stderr, "k94nand: chip %d: pool slot %u holds block %u\n", chip, slot, bad);
                return -1;
            }
            remap[chip].bad[remap[chip].n] = bad;
            remap[chip].to[remap[chip].n++] = 2 * (start + slot % spare) + slot / spare;
        }
    }
    return 0;
}

/* ---- YAFTL ---------------------------------------------------------------- */

static uint32_t cxt_usn, total_pages, toc[INDEX_ENTRIES * 2];
static uint8_t *index_page[INDEX_ENTRIES * 2];
static struct ov { uint32_t lpn, vpn, usn; } *ovr;
static size_t novr;

static int by_lpn(const void *a, const void *b)
{
    const struct ov *x = a, *y = b;
    return x->lpn < y->lpn ? -1 : x->lpn > y->lpn ? 1 : x->usn < y->usn ? -1 : x->usn > y->usn;
}

static int load_yaftl(void)
{
    static uint8_t d[PAGE_DATA];
    struct pg *first = calloc(usable_blocks, sizeof(*first));
    uint32_t cxt_vb = 0, cxt_first = 0, hdr = 0, hdr_usn = 0;
    int have = 0;
    if (!first)
        return -1;
    /* the first page of each virtual block: context blocks, and for replay */
    for (uint32_t vb = 0; vb < usable_blocks && !stop; vb++) {
        first[vb] = read_vpn(vb * PPVB, d);
        if (first[vb].cls == 'D' && first[vb].flags & FL_CONTEXT &&
            (!have || first[vb].usn > cxt_first)) {
            cxt_vb = vb;
            cxt_first = first[vb].usn;
            have = 1;
        }
    }
    if (!have) {
        fprintf(stderr, "k94nand: no YAFTL context block\n");
        return -1;
    }
    have = 0;
    for (uint32_t v = cxt_vb * PPVB; v < (cxt_vb + 1) * PPVB; v++) {
        struct pg p = read_vpn_ftl(v, d);
        if (p.cls == 'E')
            break;
        if (p.cls == 'D' && !memcmp(d, "CX01", 4) && (!have || p.usn > hdr_usn)) {
            hdr = v;
            hdr_usn = p.usn;
            have = 1;
        }
    }
    if (!have) {
        fprintf(stderr, "k94nand: no CX01 header in virtual block %u\n", cxt_vb);
        return -1;
    }
    cxt_usn = hdr_usn;
    if (read_vpn_ftl(hdr, d).cls != 'D')
        return -1;
    total_pages = rd32(d + 8);
    for (int i = 0; i < 2; i++) {          /* the TOC: pages 4 and 5 after the header */
        if (read_vpn_ftl(hdr + 4 + i, d).cls != 'D')
            return -1;
        for (int j = 0; j < INDEX_ENTRIES; j++)
            toc[i * INDEX_ENTRIES + j] = rd32(d + 4 * j);
    }
    fprintf(stderr, "k94nand: YAFTL context usn %08x (virtual block %u), %u logical pages\n",
            cxt_usn, cxt_vb, total_pages);

    /* replay: blocks begun after the context, or still open at the time */
    size_t cap = 0;
    unsigned nblk = 0;
    for (uint32_t vb = 0; vb < usable_blocks && !stop; vb++) {
        if (first[vb].cls != 'D' || !(first[vb].flags & FL_DATA))
            continue;
        struct pg last = read_vpn((vb + 1) * PPVB - 1, d);
        if (!(first[vb].usn > cxt_usn || last.cls == 'E' || (last.cls == 'D' && last.usn > cxt_usn)))
            continue;
        nblk++;
        for (uint32_t v = vb * PPVB; v < (vb + 1) * PPVB; v++) {
            struct pg p = read_vpn(v, d);
            if (p.cls == 'E')
                break;
            if (p.cls != 'D' || !(p.flags & FL_DATA) || p.usn <= cxt_usn || p.lpn >= total_pages)
                continue;
            if (novr == cap) {
                cap = cap ? cap * 2 : 1024;
                if (!(ovr = realloc(ovr, cap * sizeof(*ovr))))
                    return -1;
            }
            ovr[novr++] = (struct ov){ p.lpn, v, p.usn };
        }
    }
    /* sorted by lpn, the newest last; keep only the newest of each */
    qsort(ovr, novr, sizeof(*ovr), by_lpn);
    size_t k = 0;
    for (size_t i = 0; i < novr; i++) {
        if (k && ovr[k - 1].lpn == ovr[i].lpn)
            k--;
        ovr[k++] = ovr[i];
    }
    novr = k;
    fprintf(stderr, "k94nand: replay: %u blocks, %zu logical pages newer than the context\n",
            nblk, novr);
    free(first);
    return stop ? -1 : 0;
}

#define NO_PAGE 0xffffffffu

static uint32_t lpn_vpn(uint32_t lpn)
{
    static uint8_t d[PAGE_DATA];
    size_t lo = 0, hi = novr;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (ovr[mid].lpn < lpn)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo < novr && ovr[lo].lpn == lpn)
        return ovr[lo].vpn;
    uint32_t i = lpn / INDEX_ENTRIES;
    if (lpn >= total_pages || i >= INDEX_ENTRIES * 2 || toc[i] == NO_PAGE)
        return NO_PAGE;
    if (!index_page[i]) {
        struct pg p = read_vpn_ftl(toc[i], d);
        if (p.cls != 'D') {
            fprintf(stderr, "k94nand: index page %u (vpn %u): %c\n", i, toc[i], p.cls);
            return NO_PAGE - 1;
        }
        if (!(index_page[i] = malloc(PAGE_DATA)))
            return NO_PAGE - 1;
        memcpy(index_page[i], d, PAGE_DATA);
    }
    return rd32(index_page[i] + 4 * (lpn % INDEX_ENTRIES));
}

/* a logical page, decrypted; unmapped pages read as zeros */
/*
 * A logical page, decrypted with KEY (NULL: as stored).  Pages are AES-CBC
 * with IV = LFSR(lpn): System's (and the LwVM header's) with the FTL's fixed
 * AES-128 key, Data's with its AES-256 media key from the LwVM locker.
 */
static int read_lpn(uint32_t lpn, uint8_t *out, const struct aeskey *key)
{
    static struct { uint32_t lpn; const struct aeskey *key; uint8_t d[PAGE_DATA]; } cache[64];
    static int init;
    if (!init) {
        for (int i = 0; i < 64; i++)
            cache[i].lpn = NO_PAGE;
        init = 1;
    }
    int slot = lpn % 64;
    if (cache[slot].lpn == lpn && cache[slot].key == key) {
        memcpy(out, cache[slot].d, PAGE_DATA);
        return 0;
    }
    uint32_t v = lpn_vpn(lpn);
    if (v == NO_PAGE - 1)
        return -1;
    if (v == NO_PAGE) {
        memset(out, 0, PAGE_DATA);
        return 0;
    }
    struct pg p = read_vpn(v, out);
    if (p.cls != 'D' || p.lpn != lpn) {
        fprintf(stderr, "k94nand: lpn %u -> vpn %u: %c, metadata says lpn %u\n", lpn, v, p.cls, p.lpn);
        return -1;
    }
    if (key)
        cbc_decrypt(key, lpn, out, PAGE_DATA);
    cache[slot].lpn = lpn;
    cache[slot].key = key;
    memcpy(cache[slot].d, out, PAGE_DATA);
    return 0;
}

/* ---- LwVM ----------------------------------------------------------------- */

/*
 * The media key of an encrypted partition (LwVM attributes non-zero: Data):
 * 32 bytes from K94NAND_MEDIAKEY (default /tmp/k94datakey), which
 * `k94aes emftest` writes from the LwVM effaceable locker.
 */
static const struct aeskey *media_key(void)
{
    static struct aeskey k;
    static int state;           /* 0 not tried, 1 loaded, -1 none */
    if (!state) {
        const char *path = getenv("K94NAND_MEDIAKEY") ? getenv("K94NAND_MEDIAKEY") : "/tmp/k94datakey";
        uint8_t b[32];
        FILE *f = fopen(path, "rb");
        state = -1;
        if (f && fread(b, 1, 32, f) == 32) {
            aes_expand(b, 32, &k);
            state = 1;
        }
        if (f)
            fclose(f);
        memset(b, 0, sizeof(b));
    }
    return state > 0 ? &k : NULL;
}

struct part {
    char name[40];
    uint64_t size, attr;
    uint32_t nchunks;
    uint16_t chunk[1024];
    const struct aeskey *key;   /* NULL: encrypted and no media key given */
};
static struct part parts[12];
static int nparts;
static uint64_t chunk_bytes;

static int lwvm_load(void)
{
    static uint8_t d[PAGE_DATA];
    static const uint8_t magic[4] = { 0x6a, 0x90, 0x88, 0xcf };
    if (read_lpn(0, d, &k_fs) || memcmp(d, magic, 4)) {
        fprintf(stderr, "k94nand: logical page 0 is not an LwVM header\n");
        return -1;
    }
    uint64_t media = rd64(d + 0x20);
    uint32_t n = rd32(d + 0x28);
    for (chunk_bytes = 1 << 20; media > chunk_bytes * 1024; chunk_bytes <<= 1)
        ;
    nparts = n < 12 ? n : 12;
    for (int i = 0; i < nparts; i++) {
        const uint8_t *r = d + 0x200 + i * 0x80;
        struct part *p = &parts[i];
        p->size = rd64(r + 40) - rd64(r + 32);
        p->attr = rd64(r + 48);
        p->key = p->attr ? media_key() : &k_fs;
        for (int c = 0; c < 36 && rd16(r + 56 + 2 * c); c++)
            p->name[c] = rd16(r + 56 + 2 * c) < 128 ? rd16(r + 56 + 2 * c) : '?';
        p->nchunks = 0;
        for (uint32_t want = 0; want < 1024; want++)     /* in the partition's order */
            for (int c = 0; c < 1024; c++) {
                uint16_t v = rd16(d + 0x800 + 2 * c);
                if (v != 0xf000 && v != 0xf3ff && v >> 12 == i && (v & 0xfff) == want) {
                    p->chunk[p->nchunks++] = c;
                    break;
                }
            }
        if ((uint64_t)p->nchunks * chunk_bytes < p->size) {
            fprintf(stderr, "k94nand: %s: %u chunks for %llu bytes\n", p->name, p->nchunks,
                    (unsigned long long)p->size);
            return -1;
        }
    }
    return 0;
}

static struct part *part_by_name(const char *name)
{
    for (int i = 0; i < nparts; i++)
        if (!strcmp(parts[i].name, name))
            return &parts[i];
    return NULL;
}

static int read_part(struct part *p, const struct aeskey *key, uint64_t off, uint8_t *out, uint32_t len)
{
    static uint8_t d[PAGE_DATA];
    uint64_t per = chunk_bytes / PAGE_DATA;
    while (len) {
        uint64_t c = off / chunk_bytes, in = off % chunk_bytes;
        uint32_t lpn = p->chunk[c] * per + in / PAGE_DATA, o = in % PAGE_DATA;
        uint32_t n = PAGE_DATA - o < len ? PAGE_DATA - o : len;
        if (c >= p->nchunks || read_lpn(lpn, d, key))
            return -1;
        memcpy(out, d + o, n);
        out += n;
        off += n;
        len -= n;
    }
    return 0;
}

/* ---- NBD (as k93nand serves it) ------------------------------------------ */

static int read_full(int fd, void *buf, size_t n)
{
    for (size_t got = 0; got < n; ) {
        ssize_t r = read(fd, (uint8_t *)buf + got, n - got);
        if (r <= 0)
            return -1;
        got += r;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t n)
{
    for (size_t put = 0; put < n; ) {
        ssize_t r = write(fd, (const uint8_t *)buf + put, n - put);
        if (r <= 0)
            return -1;
        put += r;
    }
    return 0;
}

/* an NBD export: an iOS partition (read-only), or another source (k94area) */
struct export {
    const char *name;
    uint64_t size;
    struct part *p;
    const struct aeskey *key;   /* NULL: NAME:raw, the pages as stored */
    int (*rd)(struct export *e, uint64_t off, uint8_t *buf, uint32_t len);
    int (*wr)(struct export *e, uint64_t off, const uint8_t *buf, uint32_t len);  /* NULL: read-only */
    int (*fl)(struct export *e);
    int (*tr)(struct export *e, uint64_t off, uint32_t len);   /* NULL: no TRIM */
    uint64_t off;               /* where a volume starts in its source */
    int nbd, sock;
    pid_t child;
    char dev[24];
};

static int part_rd(struct export *e, uint64_t off, uint8_t *buf, uint32_t len)
{
    return read_part(e->p, e->key, off, buf, len);
}

static int attach(struct export *e, int idx)
{
    int sv[2];
    char busy[48];
    snprintf(busy, sizeof(busy), "/sys/block/nbd%d/pid", idx);
    if (!access(busy, F_OK)) {
        fprintf(stderr, "k94nand: /dev/nbd%d is in use\n", idx);
        return -1;
    }
    snprintf(e->dev, sizeof(e->dev), "/dev/nbd%d", idx);
    e->nbd = open(e->dev, O_RDWR);
    if (e->nbd < 0) {
        perror(e->dev);
        return -1;
    }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) {
        perror("socketpair");
        return -1;
    }
    if (ioctl(e->nbd, NBD_SET_BLKSIZE, 4096UL) ||
        ioctl(e->nbd, NBD_SET_SIZE_BLOCKS, (unsigned long)(e->size / 4096)) ||
        ioctl(e->nbd, NBD_SET_FLAGS, (unsigned long)(NBD_FLAG_HAS_FLAGS |
              (e->wr ? NBD_FLAG_SEND_FLUSH : NBD_FLAG_READ_ONLY) |
              (e->tr ? NBD_FLAG_SEND_TRIM : 0))) ||
        ioctl(e->nbd, NBD_SET_SOCK, sv[0])) {
        perror("nbd ioctl (is the device in use?)");
        return -1;
    }
    e->child = fork();
    if (e->child == 0) {
        /* Keep only this device and its kernel-side socket.  An earlier
         * export's server-side socket inherited here would keep that
         * export's socket from ever reaching EOF, and shutdown would hang
         * (seen with System + Data). */
        for (int fd = 3; fd < 1024; fd++)
            if (fd != e->nbd && fd != sv[0])
                close(fd);
        ioctl(e->nbd, NBD_DO_IT);
        ioctl(e->nbd, NBD_CLEAR_QUE);
        ioctl(e->nbd, NBD_CLEAR_SOCK);
        _exit(0);
    }
    close(sv[0]);
    e->sock = sv[1];
    fprintf(stderr, "k94nand: %s = %s%s, %llu MB, %s\n", e->dev, e->name,
            e->p && !e->key ? " as stored" : "", (unsigned long long)(e->size >> 20),
            e->wr ? "read-write" : "read-only");
    return 0;
}

static int serve_one(struct export *e)
{
    static uint8_t sbuf[1 << 20];
    uint8_t *buf = sbuf;
    struct nbd_request rq;
    struct nbd_reply rp = { htonl(NBD_REPLY_MAGIC), 0, { 0 } };
    if (read_full(e->sock, &rq, sizeof(rq)) || ntohl(rq.magic) != NBD_REQUEST_MAGIC)
        return -1;
    memcpy(rp.handle, rq.handle, sizeof(rp.handle));
    uint32_t type = ntohl(rq.type) & 0xffff, len = ntohl(rq.len);
    uint64_t from = be64toh(rq.from);
    switch (type) {
    case NBD_CMD_READ: {
        int r = 0;
        if (len > sizeof(sbuf) && !(buf = malloc(len)))
            rp.error = htonl(ENOMEM);
        else if (from + len > e->size || e->rd(e, from, buf, len))
            rp.error = htonl(EIO);
        if (write_full(e->sock, &rp, sizeof(rp)) || (!rp.error && write_full(e->sock, buf, len)))
            r = -1;
        if (buf != sbuf)
            free(buf);
        return r;
    }
    case NBD_CMD_DISC:
        return -1;
    case NBD_CMD_WRITE:
        if (!e->wr)
            rp.error = htonl(EPERM);            /* still read the data, then refuse */
        else if (from + len > e->size)
            rp.error = htonl(EINVAL);
        for (uint32_t left = len; left; ) {
            uint32_t n = left < sizeof(sbuf) ? left : sizeof(sbuf);
            if (read_full(e->sock, buf, n))
                return -1;
            if (!rp.error && e->wr(e, from + (len - left), buf, n))
                rp.error = htonl(EIO);
            left -= n;
        }
        break;
    case NBD_CMD_FLUSH:
        if (e->fl && e->fl(e))
            rp.error = htonl(EIO);
        break;
    case NBD_CMD_TRIM:
        if (!e->tr)
            rp.error = htonl(EPERM);
        else if (from + len > e->size)
            rp.error = htonl(EINVAL);
        else if (e->tr(e, from, len))
            rp.error = htonl(EIO);
        break;
    default:
        rp.error = htonl(EPERM);
    }
    return write_full(e->sock, &rp, sizeof(rp));
}

/* exports for the named iOS partitions ("NAME" or "NAME:raw"); returns how many */
static int part_exports(struct export *ex, int max, char **names, int n)
{
    int nex = 0;
    for (int i = 0; i < n && nex < max; i++) {
        char name[48];
        snprintf(name, sizeof(name), "%s", names[i]);
        char *suffix = strstr(name, ":raw");
        int raw = suffix && !suffix[4];
        if (raw)
            *suffix = 0;
        struct part *p = part_by_name(name);
        if (!p) {
            fprintf(stderr, "k94nand: no LwVM partition %s\n", names[i]);
            continue;
        }
        if (!raw && !p->key) {
            fprintf(stderr, "k94nand: %s is encrypted and there is no media key "
                    "(k94aes eff + emftest write /tmp/k94datakey)\n", names[i]);
            continue;
        }
        ex[nex] = (struct export){ .name = p->name, .size = p->size, .p = p,
                                   .key = raw ? NULL : p->key, .rd = part_rd };
        nex++;
    }
    return nex;
}

static int serve_exports(int first, struct export *ex, int nex)
{
    for (int i = 0; i < nex; i++)
        if (attach(&ex[i], first + i))
            return 1;
    if (!nex)
        return 1;
    signal(SIGHUP, SIG_IGN);
    if (getenv("K94NAND_PIDFILE")) {
        FILE *f = fopen(getenv("K94NAND_PIDFILE"), "w");
        if (f) {
            fprintf(f, "%d\n", (int)getpid());
            fclose(f);
        }
    }
    struct pollfd pf[12];
    while (!stop) {
        for (int i = 0; i < nex; i++)
            pf[i] = (struct pollfd){ ex[i].sock, POLLIN, 0 };
        if (poll(pf, nex, 1000) < 0)
            continue;
        for (int i = 0; i < nex; i++)
            if (pf[i].revents && ex[i].sock >= 0 && serve_one(&ex[i])) {
                close(ex[i].sock);
                ex[i].sock = -1;
            }
        int alive = 0;
        for (int i = 0; i < nex; i++)
            alive += ex[i].sock >= 0;
        if (!alive)
            break;
    }
    for (int i = 0; i < nex; i++) {
        ioctl(ex[i].nbd, NBD_DISCONNECT);
        if (ex[i].sock >= 0)
            close(ex[i].sock);
        waitpid(ex[i].child, NULL, 0);
    }
    fprintf(stderr, "k94nand: stopped; %lu page reads, %lu bus failures\n", nreads, nfails);
    return 0;
}

static int serve(int first, char **names, int n)
{
    static char *deflt[] = { "System" };
    struct export ex[12];
    if (!n) {
        names = deflt;
        n = 1;
    }
    return serve_exports(first, ex, part_exports(ex, 12, names, n));
}

/* ---- main ---------------------------------------------------------------- */

#ifndef K94NAND_NO_MAIN
int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: k94nand parts | read [-r] LPN [N] | row CHIP ROW [m] | serve [-n FIRST] [PARTITION...]\n");
        return 2;
    }
    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    aes_tables();
    if (aes_selftest()) {
        fprintf(stderr, "k94nand: AES self-test failed\n");
        return 1;
    }
    if (load_keys())
        return 1;
    open_all();
    for (int bus = 0; bus < BUSES; bus++)
        if (!claim(bus))
            return 1;
    /* row CHIP ROW: one physical page decoded as the FTL would: metadata to
     * stderr; data to stdout, filesystem key (IV = lpn) for user pages,
     * whitening key (IV = row) for the rest */
    if (!strcmp(argv[1], "row") && argc >= 4) {
        static uint8_t b[PAGE_DATA];
        int chip = atoi(argv[2]);
        uint32_t row = strtoul(argv[3], NULL, 16);
        if (chip < 0 || chip >= CHIPS)
            return 2;
        struct pg p = read_row(chip, row, b);
        fprintf(stderr, "chip %d row 0x%06x: %c lpn 0x%08x usn %u flags 0x%04x\n", chip, row,
                p.cls, p.lpn, p.usn, p.flags);
        if (p.cls != 'D')
            return 1;
        if (p.flags & FL_DATA) {
            const struct aeskey *k = argc > 4 && !strcmp(argv[4], "m") ? media_key() : &k_fs;
            if (!k)
                return 1;
            cbc_decrypt(k, p.lpn, b, PAGE_DATA);
        }
        else
            cbc_decrypt(&k_white, row, b, PAGE_DATA);
        return write_full(1, b, PAGE_DATA) ? 1 : 0;
    }
    double t0 = now_us() / 1e6;
    if (load_vfl() || load_yaftl())
        return 1;
    fprintf(stderr, "k94nand: mounted in %.1f s, %lu page reads\n", now_us() / 1e6 - t0, nreads);
    if (!strcmp(argv[1], "read") && argc >= 3) {
        static uint8_t b[PAGE_DATA];
        int raw_pages = 0;
        if (!strcmp(argv[2], "-r") && argc >= 4) {
            raw_pages = 1;
            argv++;
            argc--;
        }
        uint32_t lpn = strtoul(argv[2], NULL, 0), n = argc > 3 ? strtoul(argv[3], NULL, 0) : 1;
        for (uint32_t i = 0; i < n && !stop; i++)
            if (read_lpn(lpn + i, b, raw_pages ? NULL : &k_fs) || write_full(1, b, PAGE_DATA))
                return 1;
        return 0;
    }
    if (lwvm_load())
        return 1;
    if (!strcmp(argv[1], "parts")) {
        printf("LwVM: %d partitions, chunks of %llu MiB\n", nparts,
               (unsigned long long)(chunk_bytes >> 20));
        for (int i = 0; i < nparts; i++)
            printf("%-10s %8llu MB  %4u chunks  attributes %#llx%s\n", parts[i].name,
                   (unsigned long long)(parts[i].size >> 20), parts[i].nchunks,
                   (unsigned long long)parts[i].attr,
                   !parts[i].key ? "  (encrypted: no media key)" :
                   parts[i].key != &k_fs ? "  (encrypted: media key)" : "");
        return 0;
    }
    if (!strcmp(argv[1], "serve")) {
        int first = 4, a = 2;
        if (argc > 3 && !strcmp(argv[2], "-n")) {
            first = atoi(argv[3]);
            a = 4;
        }
        return serve(first, argv + a, argc - a);
    }
    fprintf(stderr, "k94nand: unknown command %s\n", argv[1]);
    return 2;
}
#endif
