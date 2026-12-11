/*
 * k94area -- Linux's own storage on the K94's NAND (iPad2,2), next to iOS.
 *
 * The area is made of blocks from VSVFL's spare pool that iOS has not used:
 * each chip's newest VFL context lists, per half of the pool, which slots
 * replace a bad block (iOS takes them from the bottom; after years it has
 * used at most 22 of 248) and which are free (0xfff0).  Linux takes the free
 * slots SLOT_LO..SLOT_HI-1 of each half -- iOS keeps the 64 below and the
 * top 8 (bad and special blocks).  The list is rebuilt from the VFL context
 * at every start, so a slot iOS has taken in the meantime drops out (its
 * pages are reported lost).  No iOS structure is written.
 *
 * On it, a small log-structured FTL, served as one more NBD device:
 *   - logical pages of 8 KiB, written in order into one open block; each
 *     page's 10 metadata bytes: lpn, sequence number, flags 0x4c44 ("LD");
 *     data scrambled with an lpn-seeded xorshift (MLC dislikes constant
 *     patterns), not encrypted -- put dm-crypt on top for that;
 *   - a checkpoint (map, erase counts, bad blocks; flags 0x4c43, "LC") in
 *     blocks of its own, written at stop and after every CKPT_EVERY blocks;
 *     at start: page 0 of every area block, the newest complete
 *     checkpoint, then the blocks opened after it replayed in sequence order;
 *   - garbage collection from the block with the fewest valid pages; new
 *     blocks from the free one erased least; a block whose program fails is
 *     emptied and retired;
 *   - TRIM, and pages written as all zeros: dropped from the map and noted
 *     in a trim record in the log (flags 0x4c54), so they stay dropped after
 *     a crash; a page already empty costs nothing (a sparse image copies at
 *     the speed of its data);
 *   - writes go to the flash before NBD is answered (no cache), so FLUSH has
 *     nothing to do.  Not handled: MLC paired-page loss on power cut (a cut
 *     while programming a page can damage the page programmed with it).
 *
 *   k94area plan                         the area (reads only)
 *   k94area format [-f]                  erase it, write an empty checkpoint
 *   k94area stat                         mount, print the state
 *   k94area serve [-n FIRST] [PART...] [area:NAME[=SIZE]...]
 *                                        the iOS partitions read-only (as
 *                                        k94nand), then the area read-write
 *                                        on the next devices: whole, or cut
 *                                        into volumes (the last one without
 *                                        a size takes the rest)
 * Needs /tmp/k94keys (as k94nand) to read the VFL contexts.
 */
#define K94NAND_NO_MAIN
#include "k94nand.c"
#include "k94write.h"

static void *const k94nand_unused[] __attribute__((unused)) = { (void *)serve };

#define SLOT_LO     64
#define SLOT_HI     240
#define FL_LX_DATA  0x4c44
#define FL_LX_CKPT  0x4c43
#define FL_LX_TRIM  0x4c54
#define TRIM_MAGIC  0x5434394bu     /* "K94T" */
#define TRIM_MAX    ((PAGE_DATA - 8) / 8)
#define CKPT_EVERY  32
#define NONE        0xffffffffu
#define POOL_PBS    (2 * BLOCKS_PER_DIE)

enum { B_FREE, B_OPEN, B_DATA, B_CKPT, B_BAD };

struct ablk {
    uint8_t chip, state, retire;
    uint8_t trims;          /* holds a trim record newer than the checkpoint */
    uint32_t base;          /* row of page 0 */
    uint32_t erases, seq0;
    uint16_t valid;
};

static struct ablk *A;
static int nA, nfree, open_idx = -1, open_page, in_gc, ckpt_due;
static int16_t idx_of[CHIPS][POOL_PBS];
static uint32_t *l2p, L, seq_next = 1, ck_id, ck_next_seq, blocks_since_ckpt;
static int ck_blk[16], n_ck_blk, ck_blocks, gc_low;
static unsigned long n_prog, n_erase, n_gc, n_gc_copy, n_lost;

static uint32_t phys(int idx, int page) { return (uint32_t)A[idx].chip << 21 | A[idx].base | page; }

static int blk_of(uint32_t ph)
{
    uint32_t chip = ph >> 21, row = ph & 0x1fffff;
    uint32_t pb = (row >> 20 & 1) * BLOCKS_PER_DIE + (row >> 7 & 0x1fff);
    return chip < CHIPS && pb < POOL_PBS ? idx_of[chip][pb] : -1;
}

static int area_has(int bus, int ce, uint32_t base)
{
    int i = blk_of((uint32_t)(ce * 2 + bus) << 21 | base);
    return i >= 0 && A[i].base == base;
}

/* ---- the area ------------------------------------------------------------- */

static int build_area(void)
{
    memset(idx_of, 0xff, sizeof(idx_of));
    A = calloc(CHIPS * 2 * (SLOT_HI - SLOT_LO), sizeof(*A));
    if (!A)
        return -1;
    nA = 0;
    /* K94AREA_LIMIT=N: only the first N blocks (tests: garbage collection soon) */
    int limit = getenv("K94AREA_LIMIT") ? atoi(getenv("K94AREA_LIMIT")) : 1 << 30;
    for (int chip = 0; chip < CHIPS; chip++) {
        uint32_t half = pool[chip].slots / 2, hi = half - 8 < SLOT_HI ? half - 8 : SLOT_HI;
        for (uint32_t h = 0; h < 2; h++)
            for (uint32_t i = SLOT_LO; i < hi; i++) {
                if (pool[chip].slot[h * half + i] != 0xfff0 || nA >= limit)
                    continue;
                uint32_t pb = 2 * (pool[chip].start + i) + h;
                uint32_t die = pb / BLOCKS_PER_DIE, blk = pb % BLOCKS_PER_DIE;
                if (pb >= POOL_PBS || blk < 22 || (die == 1 && blk >= 4140))
                    continue;
                A[nA] = (struct ablk){ .chip = chip, .base = die << 20 | blk << 7 };
                idx_of[chip][pb] = nA++;
            }
    }
    area_allows = area_has;
    return nA ? 0 : -1;
}

static void scramble(uint32_t key, uint8_t *d)
{
    uint32_t x = key * 0x9e3779b9u ^ 0x4b393441u, w;
    if (!x)
        x = 1;
    for (int i = 0; i < PAGE_DATA; i += 4) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        memcpy(&w, d + i, 4);
        w ^= x;
        memcpy(d + i, &w, 4);
    }
}

/* one area page: 'D' (lpn, seq, flags filled in), 'E' erased, 'U', 'F' */
static char page_read(uint32_t ph, uint8_t *data, uint32_t *lpn, uint32_t *seq, uint16_t *flags)
{
    uint8_t meta[12], st;
    uint32_t res[SECTORS], sum, chip = ph >> 21;
    char cls = 'F';
    for (int tries = 0; tries < 3 && cls == 'F'; tries++) {
        nreads++;
        if (read_page_ecc(chip % 2, chip / 2, ph & 0x1fffff, data, meta, res, &sum, &st)) {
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
        cls = erased == SECTORS ? 'E' : uecc ? 'U' : 'D';
    }
    if (cls == 'D') {
        *lpn = rd32(meta);
        *seq = rd32(meta + 4);
        *flags = rd16(meta + 8);
    }
    return cls;
}

static int page_prog(int idx, int page, uint32_t lpn, uint32_t seq, uint16_t flags, const uint8_t *d)
{
    static uint8_t b[PAGE_DATA + META_BYTES];
    memcpy(b, d, PAGE_DATA);
    uint8_t *m = b + PAGE_DATA;
    for (int i = 0; i < 4; i++) {
        m[i] = lpn >> 8 * i;
        m[4 + i] = seq >> 8 * i;
    }
    m[8] = flags;
    m[9] = flags >> 8;
    n_prog++;
    return nand_program(A[idx].chip % 2, A[idx].chip / 2, A[idx].base | page, b,
                        PAGE_DATA + META_BYTES, 1);
}

/* a free block, erased; the least worn */
static int gc_one(void);

static int alloc_block(int ckpt)
{
    for (;;) {
        int best = -1;
        for (int i = 0; i < nA; i++)
            if (A[i].state == B_FREE && (best < 0 || A[i].erases < A[best].erases))
                best = i;
        if (best < 0) {
            fprintf(stderr, "k94area: no free block\n");
            return -1;
        }
        nfree--;
        n_erase++;
        A[best].erases++;
        if (nand_erase(A[best].chip % 2, A[best].chip / 2, A[best].base)) {
            fprintf(stderr, "k94area: chip %d row 0x%06x: erase failed, retired\n", A[best].chip,
                    A[best].base);
            A[best].state = B_BAD;
            continue;
        }
        A[best].state = ckpt ? B_CKPT : B_OPEN;
        A[best].valid = 0;
        A[best].retire = 0;
        A[best].seq0 = seq_next;
        return best;
    }
}

static void close_open(void)
{
    if (open_idx < 0)
        return;
    A[open_idx].state = B_DATA;
    open_idx = -1;
    if (++blocks_since_ckpt >= CKPT_EVERY)
        ckpt_due = 1;
}

/* program, and if the chip never said ready, read the page back: 0 written */
static int prog_checked(int idx, int page, uint32_t lpn, uint32_t seq, uint16_t flags,
                        const uint8_t *d)
{
    int r = page_prog(idx, page, lpn, seq, flags, d);
    if (r >= 0)
        return r;
    uint8_t back[PAGE_DATA];
    uint32_t l, q;
    uint16_t f;
    if (page_read(phys(idx, page), back, &l, &q, &f) == 'D' && l == lpn && q == seq &&
        f == flags && !memcmp(back, d, PAGE_DATA)) {
        fprintf(stderr, "k94area: chip %d row 0x%06x: no ready status, but the page reads back "
                "right\n", A[idx].chip, A[idx].base | page);
        return 0;
    }
    return -1;
}

/*
 * One logical page (8 KiB, plain) to the log.  Garbage collection runs first
 * when free blocks are short; it writes through here too (in_gc), and may
 * leave an open block that this write then goes on with.
 */
static int put_rec(uint32_t lpn, uint16_t flags, const uint8_t *plain)
{
    uint8_t d[PAGE_DATA];
    for (int tries = 0; tries < 8; tries++) {
        if (open_idx < 0 || open_page == PAGES) {
            close_open();
            while (!in_gc && nfree <= gc_low)
                if (gc_one())
                    return -1;
            if (open_idx < 0 || open_page == PAGES) {
                close_open();
                if ((open_idx = alloc_block(0)) < 0)
                    return -1;
                open_page = 0;
            }
        }
        memcpy(d, plain, PAGE_DATA);
        scramble(lpn, d);
        int page = open_page++;
        int r = prog_checked(open_idx, page, lpn, seq_next, flags, d);
        seq_next++;
        if (r) {
            fprintf(stderr, "k94area: chip %d row 0x%06x: %s\n", A[open_idx].chip,
                    A[open_idx].base | page, r > 0 ? "program failed; retiring the block" :
                    "no ready status and the page does not read back; skipping it");
            if (r > 0 || ++A[open_idx].retire > 2)
                open_page = PAGES;
            if (r > 0)
                A[open_idx].retire = 3;
            continue;
        }
        if (flags == FL_LX_TRIM) {
            A[open_idx].trims = 1;
            return 0;
        }
        if (l2p[lpn] != NONE) {
            int o = blk_of(l2p[lpn]);
            if (o >= 0 && A[o].valid)
                A[o].valid--;
        }
        l2p[lpn] = phys(open_idx, page);
        A[open_idx].valid++;
        return 0;
    }
    return -1;
}

static int put_page(uint32_t lpn, const uint8_t *plain) { return put_rec(lpn, FL_LX_DATA, plain); }

static int write_ckpt(void);

static int gc_one(void)
{
    static uint8_t d[PAGE_DATA];
    int v = -1;
    for (int i = 0; i < nA; i++)
        if (A[i].state == B_DATA &&
            (v < 0 || (A[i].retire > 2) > (A[v].retire > 2) ||
             ((A[i].retire > 2) == (A[v].retire > 2) && A[i].valid < A[v].valid)))
            v = i;
    if (v < 0 || (A[v].valid >= PAGES && A[v].retire <= 2)) {
        fprintf(stderr, "k94area: full: nothing to collect\n");
        return -1;
    }
    /* A trim record must outlive what it trims until a checkpoint holds
     * the map without it; collecting its block first takes one. */
    if (A[v].trims && write_ckpt()) {
        fprintf(stderr, "k94area: checkpoint before collecting a trim record failed\n");
        return -1;
    }
    in_gc = 1;
    n_gc++;
    for (int p = 0; p < PAGES && A[v].valid; p++) {
        uint32_t ph = phys(v, p), lpn, seq;
        uint16_t fl;
        if (page_read(ph, d, &lpn, &seq, &fl) != 'D' || fl != FL_LX_DATA || lpn >= L ||
            l2p[lpn] != ph)
            continue;
        scramble(lpn, d);
        n_gc_copy++;
        if (put_page(lpn, d)) {
            in_gc = 0;
            return -1;
        }
    }
    in_gc = 0;
    if (A[v].valid) {           /* pages that would not read: lost */
        for (uint32_t l = 0; l < L; l++)
            if (l2p[l] != NONE && blk_of(l2p[l]) == v) {
                fprintf(stderr, "k94area: lpn %u lost (unreadable in collected block)\n", l);
                l2p[l] = NONE;
                n_lost++;
            }
        A[v].valid = 0;
    }
    if (A[v].retire > 2)
        A[v].state = B_BAD;
    else {
        A[v].state = B_FREE;
        nfree++;
    }
    return 0;
}

/* ---- checkpoints ---------------------------------------------------------- */

static uint32_t crc32(uint32_t c, const uint8_t *p, size_t n)
{
    c = ~c;
    while (n--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++)
            c = c >> 1 ^ (0xedb88320u & -(c & 1));
    }
    return ~c;
}

/* header page: magic, version, id, next seq, L, nA, open phys, open page, pages */
#define CK_MAGIC "K94AREA1"

static uint32_t ck_pages_for(uint32_t l, int n)
{
    return 1 + (n * 8 + PAGE_DATA - 1) / PAGE_DATA + (l * 4 + PAGE_DATA - 1) / PAGE_DATA + 1;
}

static void wr32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = v >> 8 * i; }

static int write_ckpt(void)
{
    uint32_t np = ck_pages_for(L, nA), tab = (nA * 8 + PAGE_DATA - 1) / PAGE_DATA;
    uint8_t *b = calloc(np, PAGE_DATA);
    int nb = (np + PAGES - 1) / PAGES, blks[16], r = -1;
    if (!b || nb > 16)
        goto out;
    uint8_t *h = b;
    memcpy(h, CK_MAGIC, 8);
    wr32(h + 8, 1);
    wr32(h + 12, ck_id + 1);
    wr32(h + 16, seq_next);
    wr32(h + 20, L);
    wr32(h + 24, nA);
    wr32(h + 28, open_idx >= 0 ? phys(open_idx, 0) : NONE);
    wr32(h + 32, open_idx >= 0 ? (uint32_t)open_page : 0);
    wr32(h + 36, np);
    for (int i = 0; i < nA; i++) {
        wr32(b + PAGE_DATA + 8 * i, phys(i, 0));
        wr32(b + PAGE_DATA + 8 * i + 4, A[i].erases | (A[i].state == B_BAD) << 31);
    }
    memcpy(b + (1 + tab) * PAGE_DATA, l2p, L * 4);
    uint32_t crc = crc32(0, b, (size_t)(np - 1) * PAGE_DATA);
    uint8_t *c = b + (size_t)(np - 1) * PAGE_DATA;
    memcpy(c, "K94ACOMMIT", 10);
    wr32(c + 12, crc);
    wr32(c + 16, ck_id + 1);

    for (int i = 0; i < nb; i++)
        if ((blks[i] = alloc_block(1)) < 0) {
            while (i--) {                   /* give them back, erased */
                A[blks[i]].state = B_FREE;
                nfree++;
            }
            goto out;
        }
    for (uint32_t p = 0; p < np; p++) {
        static uint8_t d[PAGE_DATA];
        memcpy(d, b + (size_t)p * PAGE_DATA, PAGE_DATA);
        scramble(0xc0000000u | p, d);
        if (prog_checked(blks[p / PAGES], p % PAGES, p, ck_id + 1, FL_LX_CKPT, d)) {
            fprintf(stderr, "k94area: checkpoint page %u: program failed\n", p);
            for (int i = 0; i < nb; i++)
                A[blks[i]].state = B_BAD;   /* simplest: never trust them again */
            goto out;
        }
    }
    for (int i = 0; i < n_ck_blk; i++) {    /* the previous checkpoint's blocks */
        A[ck_blk[i]].state = B_FREE;
        nfree++;
    }
    for (int i = 0; i < nb; i++)
        ck_blk[i] = blks[i];
    n_ck_blk = nb;
    ck_id++;
    ck_next_seq = seq_next;
    for (int i = 0; i < nA; i++)
        A[i].trims = 0;
    blocks_since_ckpt = 0;
    ckpt_due = 0;
    r = 0;
out:
    free(b);
    return r;
}

/* checkpoint ID from blocks IDX[0..n) (page-0 lpn order); 0 if complete */
static int load_ckpt(uint32_t id, int *idx, int n)
{
    static uint8_t d[PAGE_DATA];
    uint32_t lpn, seq;
    uint16_t fl;
    uint8_t *b = NULL;
    uint32_t np = 0;
    for (uint32_t p = 0;; p++) {
        if (p / PAGES >= (uint32_t)n)
            goto bad;
        if (page_read(phys(idx[p / PAGES], p % PAGES), d, &lpn, &seq, &fl) != 'D' || lpn != p ||
            seq != id || fl != FL_LX_CKPT)
            goto bad;
        scramble(0xc0000000u | p, d);
        if (p == 0) {
            if (memcmp(d, CK_MAGIC, 8) || rd32(d + 8) != 1 || rd32(d + 12) != id)
                goto bad;
            np = rd32(d + 36);
            if (np < 3 || np > (uint32_t)n * PAGES || !(b = malloc((size_t)np * PAGE_DATA)))
                goto bad;
        }
        memcpy(b + (size_t)p * PAGE_DATA, d, PAGE_DATA);
        if (p + 1 == np)
            break;
    }
    uint8_t *c = b + (size_t)(np - 1) * PAGE_DATA;
    if (memcmp(c, "K94ACOMMIT", 10) || rd32(c + 12) != crc32(0, b, (size_t)(np - 1) * PAGE_DATA))
        goto bad;
    uint32_t l = rd32(b + 20), n_tab = rd32(b + 24), tab = (n_tab * 8 + PAGE_DATA - 1) / PAGE_DATA;
    if (np != ck_pages_for(l, n_tab))
        goto bad;
    L = l;
    ck_id = id;
    seq_next = ck_next_seq = rd32(b + 16);
    free(l2p);
    if (!(l2p = malloc(L * 4)))
        goto bad;
    memcpy(l2p, b + (size_t)(1 + tab) * PAGE_DATA, L * 4);
    for (uint32_t i = 0; i < n_tab; i++) {
        int k = blk_of(rd32(b + PAGE_DATA + 8 * i));
        uint32_t e = rd32(b + PAGE_DATA + 8 * i + 4);
        if (k < 0)
            continue;
        A[k].erases = e & 0x7fffffff;
        if (e >> 31)
            A[k].state = B_BAD;
    }
    /* the block open at the checkpoint continues after it */
    uint32_t op = rd32(b + 28);
    open_idx = op == NONE ? -1 : blk_of(op);
    open_page = rd32(b + 32);
    for (int i = 0; i < n; i++) {
        A[idx[i]].state = B_CKPT;
        ck_blk[i] = idx[i];
    }
    n_ck_blk = n;
    free(b);
    return 0;
bad:
    free(b);
    return -1;
}

/* ---- mount ---------------------------------------------------------------- */

static unsigned long mount_trims;

static int by_seq0(const void *a, const void *b)
{
    uint32_t x = A[*(const int *)a].seq0, y = A[*(const int *)b].seq0;
    return x < y ? -1 : x > y;
}

static int replay_block(int i, int from, int *end)
{
    static uint8_t d[PAGE_DATA];
    for (int p = from; p < PAGES; p++) {
        uint32_t lpn, seq;
        uint16_t fl;
        char c = page_read(phys(i, p), d, &lpn, &seq, &fl);
        if (c == 'E') {
            *end = p;
            return 0;
        }
        if (c != 'D' || (fl != FL_LX_DATA && fl != FL_LX_TRIM) || seq < ck_next_seq)
            continue;               /* a skipped or torn page: the next may be good */
        if (fl == FL_LX_TRIM) {
            scramble(NONE, d);
            uint32_t n = rd32(d + 4);
            if (rd32(d) != TRIM_MAGIC || n > TRIM_MAX)
                continue;
            for (uint32_t k = 0; k < n; k++)
                for (uint32_t l = rd32(d + 8 + 8 * k), cnt = rd32(d + 12 + 8 * k); cnt && l < L; l++, cnt--)
                    l2p[l] = NONE;
            A[i].trims = 1;
            mount_trims++;
        } else if (lpn < L)
            l2p[lpn] = phys(i, p);
        if (seq >= seq_next)
            seq_next = seq + 1;
    }
    *end = PAGES;
    return 0;
}

static unsigned long mount_replayed;

static int area_mount(void)
{
    static uint8_t d[PAGE_DATA];
    struct { uint32_t id, part; } *ck = calloc(nA, sizeof(*ck));
    int *rep = calloc(nA, sizeof(int)), nrep = 0;
    uint32_t best = 0;
    if (!ck || !rep)
        return -1;
    for (int i = 0; i < nA; i++) {
        uint32_t lpn, seq;
        uint16_t fl;
        char c = page_read(phys(i, 0), d, &lpn, &seq, &fl);
        A[i].state = B_FREE;
        A[i].seq0 = 0;
        A[i].trims = 0;
        if (c == 'D' && fl == FL_LX_CKPT && lpn % PAGES == 0) {
            ck[i].id = seq;
            ck[i].part = lpn / PAGES + 1;
            if (seq > best)
                best = seq;
        } else if (c == 'D' && (fl == FL_LX_DATA || fl == FL_LX_TRIM)) {
            A[i].state = B_DATA;
            A[i].seq0 = seq;
        } else if (c == 'D')
            fprintf(stderr, "k94area: chip %d row 0x%06x holds a page not ours (flags 0x%04x)\n",
                    A[i].chip, A[i].base, fl);
    }
    /* the newest complete checkpoint */
    int loaded = 0;
    while (best && !loaded) {
        int idx[16], n = 0;
        for (uint32_t part = 1; part <= 16; part++)
            for (int i = 0; i < nA; i++)
                if (ck[i].id == best && ck[i].part == part && n < 16)
                    idx[n++] = i;
        if (!load_ckpt(best, idx, n))
            loaded = 1;
        else {
            fprintf(stderr, "k94area: checkpoint %u incomplete, trying an older one\n", best);
            uint32_t next = 0;
            for (int i = 0; i < nA; i++)
                if (ck[i].id < best && ck[i].id > next)
                    next = ck[i].id;
            best = next;
        }
    }
    free(ck);
    if (!loaded) {
        fprintf(stderr, "k94area: no checkpoint: not formatted (k94area format)\n");
        free(rep);
        return -1;
    }
    /* replay: the block open at the checkpoint from its page, then the blocks opened later */
    int last = -1, last_end = PAGES;
    if (open_idx >= 0) {
        A[open_idx].state = B_DATA;
        replay_block(open_idx, open_page, &last_end);
        last = open_idx;
        mount_replayed++;
    }
    for (int i = 0; i < nA; i++)
        if (A[i].state == B_DATA && A[i].seq0 >= ck_next_seq)
            rep[nrep++] = i;
    qsort(rep, nrep, sizeof(int), by_seq0);
    for (int k = 0; k < nrep; k++) {
        replay_block(rep[k], 0, &last_end);
        last = rep[k];
        A[rep[k]].erases++;
        mount_replayed++;
    }
    free(rep);
    /* valid counts; blocks nothing points into are free */
    for (int i = 0; i < nA; i++)
        A[i].valid = 0;
    for (uint32_t l = 0; l < L; l++)
        if (l2p[l] != NONE) {
            int b = blk_of(l2p[l]);
            if (b < 0 || A[b].state == B_BAD || A[b].state == B_CKPT) {
                fprintf(stderr, "k94area: lpn %u was in a block no longer in the area: lost\n", l);
                l2p[l] = NONE;
                n_lost++;
                continue;
            }
            A[b].valid++;
            A[b].state = B_DATA;
        }
    open_idx = -1;
    if (last >= 0 && last_end < PAGES && A[last].state != B_BAD) {
        open_idx = last;
        open_page = last_end;
        A[last].state = B_OPEN;
    }
    nfree = 0;
    for (int i = 0; i < nA; i++) {
        if (A[i].state == B_DATA && !A[i].valid && i != open_idx &&
            !(A[i].seq0 >= ck_next_seq))
            A[i].state = B_FREE;            /* stale since before the checkpoint */
        nfree += A[i].state == B_FREE;
    }
    ck_blocks = (ck_pages_for(L, nA) + PAGES - 1) / PAGES;
    gc_low = ck_blocks + 2;
    return 0;
}

/* ---- NBD ------------------------------------------------------------------ */

/*
 * Trims.  A logical page that is trimmed, or written as all zeros, reads as
 * zeros and needs no flash -- but only a record in the log keeps the older
 * copy from coming back at the next mount, so the pages that hold data are
 * listed in a trim record (flags 0x4c54: "K94T", n, then n runs of lpn and
 * count) and dropped from the map once it is written.  Pages already empty
 * need nothing.  Garbage collection takes a checkpoint before it collects
 * a block holding a record newer than the last one.
 */
static struct { uint32_t n, r[TRIM_MAX][2]; } tl;
static unsigned long n_trim_rec, n_trim_pages;

static int trim_flush(void)
{
    static uint8_t d[PAGE_DATA];
    if (!tl.n)
        return 0;
    memset(d, 0, PAGE_DATA);
    wr32(d, TRIM_MAGIC);
    wr32(d + 4, tl.n);
    for (uint32_t k = 0; k < tl.n; k++) {
        wr32(d + 8 + 8 * k, tl.r[k][0]);
        wr32(d + 12 + 8 * k, tl.r[k][1]);
    }
    uint32_t n = tl.n;
    tl.n = 0;
    if (put_rec(NONE, FL_LX_TRIM, d))
        return -1;
    n_trim_rec++;
    for (uint32_t k = 0; k < n; k++)
        for (uint32_t l = tl.r[k][0], c = tl.r[k][1]; c; l++, c--) {
            if (l2p[l] == NONE)
                continue;
            int o = blk_of(l2p[l]);
            if (o >= 0 && A[o].valid)
                A[o].valid--;
            l2p[l] = NONE;
            n_trim_pages++;
        }
    return 0;
}

static int trim_add(uint32_t lpn)
{
    if (l2p[lpn] == NONE)
        return 0;
    if (tl.n && tl.r[tl.n - 1][0] + tl.r[tl.n - 1][1] == lpn) {
        tl.r[tl.n - 1][1]++;
        return 0;
    }
    if (tl.n == TRIM_MAX && trim_flush())
        return -1;
    tl.r[tl.n][0] = lpn;
    tl.r[tl.n][1] = 1;
    tl.n++;
    return 0;
}

static int all_zero(const uint8_t *d)
{
    for (int i = 0; i < PAGE_DATA; i += 8) {
        uint64_t w;
        memcpy(&w, d + i, 8);
        if (w)
            return 0;
    }
    return 1;
}

static int area_rd(struct export *e, uint64_t off, uint8_t *buf, uint32_t len)
{
    static uint8_t d[PAGE_DATA];
    off += e->off;
    while (len) {
        uint32_t lpn = off / PAGE_DATA, o = off % PAGE_DATA;
        uint32_t n = PAGE_DATA - o < len ? PAGE_DATA - o : len;
        if (lpn >= L)
            return -1;
        if (l2p[lpn] == NONE)
            memset(d, 0, PAGE_DATA);
        else {
            uint32_t l, seq;
            uint16_t fl;
            char c = page_read(l2p[lpn], d, &l, &seq, &fl);
            if (c != 'D' || l != lpn || fl != FL_LX_DATA) {
                fprintf(stderr, "k94area: lpn %u at 0x%08x: %c, lpn %u flags 0x%04x\n", lpn,
                        l2p[lpn], c, l, fl);
                return -1;
            }
            scramble(lpn, d);
        }
        memcpy(buf, d + o, n);
        buf += n;
        off += n;
        len -= n;
    }
    return 0;
}

static int area_wr(struct export *e, uint64_t off, const uint8_t *buf, uint32_t len)
{
    static uint8_t d[PAGE_DATA];
    struct export whole = { .off = 0 };
    off += e->off;
    while (len) {
        uint32_t lpn = off / PAGE_DATA, o = off % PAGE_DATA;
        uint32_t n = PAGE_DATA - o < len ? PAGE_DATA - o : len;
        if (lpn >= L)
            return -1;
        if (n < PAGE_DATA && area_rd(&whole, (uint64_t)lpn * PAGE_DATA, d, PAGE_DATA))
            return -1;
        memcpy(d + o, buf, n);
        if (all_zero(d) ? trim_add(lpn) : put_page(lpn, d))
            return -1;
        buf += n;
        off += n;
        len -= n;
    }
    if (trim_flush())
        return -1;
    if (ckpt_due && write_ckpt())
        fprintf(stderr, "k94area: checkpoint failed (the log still holds everything)\n");
    return 0;
}

/* whole logical pages only; a part of one is left as it is */
static int area_tr(struct export *e, uint64_t off, uint32_t len)
{
    off += e->off;
    uint64_t first = (off + PAGE_DATA - 1) / PAGE_DATA, end = (off + len) / PAGE_DATA;
    for (uint64_t l = first; l < end && l < L; l++)
        if (trim_add(l))
            return -1;
    if (trim_flush())
        return -1;
    if (ckpt_due && write_ckpt())
        fprintf(stderr, "k94area: checkpoint failed (the log still holds everything)\n");
    return 0;
}

/*
 * Volumes: "area:NAME=SIZE" (SIZE in M or G) one after another from the
 * area's start, the last "area:NAME" without a size taking the rest.  The
 * layout is the caller's to keep the same from start to start.
 */
static int area_volumes(struct export *ex, int max, char **arg, int n)
{
    uint64_t at = 0, total = (uint64_t)L * PAGE_DATA;
    int nex = 0;
    for (int i = 0; i < n && nex < max; i++) {
        char *name = strdup(arg[i] + 5), *eq = strchr(name, '=');
        uint64_t size = total - at;
        if (eq) {
            char *end;
            *eq = 0;
            size = strtoull(eq + 1, &end, 10);
            size <<= *end == 'G' || *end == 'g' ? 30 : 20;
        } else if (i != n - 1) {
            fprintf(stderr, "k94area: %s: only the last volume may leave out its size\n", arg[i]);
            return -1;
        }
        if (!size || size % PAGE_DATA || at + size > total) {
            fprintf(stderr, "k94area: %s does not fit (%llu MiB left)\n", arg[i],
                    (unsigned long long)((total - at) >> 20));
            return -1;
        }
        ex[nex++] = (struct export){ .name = name, .size = size, .off = at,
                                     .rd = area_rd, .wr = area_wr, .tr = area_tr };
        at += size;
    }
    return nex;
}

/* ---- main ----------------------------------------------------------------- */

static void print_state(const char *what)
{
    int n[5] = { 0 };
    uint32_t emin = NONE, emax = 0, used = 0;
    for (int i = 0; i < nA; i++) {
        n[A[i].state]++;
        if (A[i].state != B_BAD) {
            emin = A[i].erases < emin ? A[i].erases : emin;
            emax = A[i].erases > emax ? A[i].erases : emax;
        }
    }
    for (uint32_t l = 0; l < L; l++)
        used += l2p[l] != NONE;
    fprintf(stderr, "k94area: %s: %d blocks (%d free, %d open, %d data, %d checkpoint, %d bad); "
            "%u logical pages = %u MiB, %u written; checkpoint %u; erases %u-%u; "
            "%lu programs, %lu erases, %lu collections (%lu pages moved), %lu trim records "
            "(%lu pages), %lu lost\n",
            what, nA, n[B_FREE], n[B_OPEN], n[B_DATA], n[B_CKPT], n[B_BAD], L, L / 128, used,
            ck_id, emin, emax, n_prog, n_erase, n_gc, n_gc_copy, n_trim_rec, n_trim_pages, n_lost);
}

static int format(int force)
{
    if (!force && !area_mount()) {
        fprintf(stderr, "k94area: already formatted (checkpoint %u); -f to wipe it\n", ck_id);
        return 1;
    }
    int good = 0;
    for (int i = 0; i < nA && !stop; i++) {
        n_erase++;
        A[i].erases = 1;
        A[i].retire = 0;
        A[i].valid = 0;
        if (nand_erase(A[i].chip % 2, A[i].chip / 2, A[i].base)) {
            A[i].state = B_BAD;
            continue;
        }
        A[i].state = B_FREE;
        good++;
    }
    if (stop)
        return 1;
    /* reserve: 1/14 for garbage collection, plus checkpoints and their slack */
    ck_blocks = 2;
    for (int k = 0; k < 4; k++) {
        int reserve = good / 14 + 2 * ck_blocks + ck_blocks + 4;
        L = (uint32_t)(good - reserve) * PAGES;
        ck_blocks = (ck_pages_for(L, nA) + PAGES - 1) / PAGES;
    }
    gc_low = ck_blocks + 2;
    free(l2p);
    l2p = malloc(L * 4);
    if (!l2p)
        return 1;
    memset(l2p, 0xff, L * 4);
    nfree = good;
    open_idx = -1;
    seq_next = 1;
    ck_id = 0;
    n_ck_blk = 0;
    if (write_ckpt())
        return 1;
    print_state("formatted");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: k94area plan | format [-f] | stat | serve [-n FIRST] [PARTITION...] [area:NAME[=SIZE]...]\n");
        return 2;
    }
    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    aes_tables();
    if (aes_selftest() || load_keys())
        return 1;
    open_all();
    for (int bus = 0; bus < BUSES; bus++)
        if (!claim(bus))
            return 1;
    if (load_vfl() || build_area()) {
        fprintf(stderr, "k94area: no area\n");
        return 1;
    }
    if (!strcmp(argv[1], "plan")) {
        int per[CHIPS] = { 0 };
        for (int i = 0; i < nA; i++)
            per[A[i].chip]++;
        printf("area: %d blocks of 1 MiB from the VSVFL spare pools (slots %d-%d of each half, free only)\n",
               nA, SLOT_LO, SLOT_HI - 1);
        for (int c = 0; c < CHIPS; c++) {
            int used = 0;
            for (uint32_t s = 0; s < pool[c].slots; s++)
                used += pool[c].slot[s] < 0xfff0;
            uint32_t half = pool[c].slots / 2, top0 = 0, top1 = 0;
            for (uint32_t s = 0; s < half; s++) {
                if (pool[c].slot[s] < 0xfff0)
                    top0 = s + 1;
                if (pool[c].slot[half + s] < 0xfff0)
                    top1 = s + 1;
            }
            printf("  chip %d: %3d blocks; iOS uses %2d spares (up to slot %u / %u of the halves)\n",
                   c, per[c], used, top0, top1);
        }
        return 0;
    }
    if (!strcmp(argv[1], "format"))
        return format(argc > 2 && !strcmp(argv[2], "-f"));
    double t0 = now_us() / 1e6;
    if (area_mount())
        return 1;
    fprintf(stderr, "k94area: mounted in %.1f s (%lu blocks replayed, %lu trim records)\n",
            now_us() / 1e6 - t0, mount_replayed, mount_trims);
    if (!strcmp(argv[1], "stat")) {
        print_state("state");
        return 0;
    }
    if (!strcmp(argv[1], "serve")) {
        int first = 4, a = 2;
        if (argc > 3 && !strcmp(argv[2], "-n")) {
            first = atoi(argv[3]);
            a = 4;
        }
        struct export ex[13];
        char *parts[12], *vols[12];
        int nex = 0, np = 0, nv = 0;
        for (int i = a; i < argc; i++) {
            if (!strncmp(argv[i], "area:", 5)) {
                if (nv < 12)
                    vols[nv++] = argv[i];
            } else if (np < 12)
                parts[np++] = argv[i];
        }
        if (np) {
            if (load_yaftl() || lwvm_load())
                return 1;
            nex = part_exports(ex, 12, parts, np);
        }
        if (nv) {
            int k = area_volumes(ex + nex, 13 - nex, vols, nv);
            if (k < 0)
                return 1;
            nex += k;
        } else
            ex[nex++] = (struct export){ .name = "Linux area", .size = (uint64_t)L * PAGE_DATA,
                                         .rd = area_rd, .wr = area_wr, .tr = area_tr };
        int r = serve_exports(first, ex, nex);
        if (seq_next != ck_next_seq && write_ckpt()) {
            fprintf(stderr, "k94area: final checkpoint failed (the log still holds everything)\n");
            r = 1;
        }
        print_state("stopped");
        return r;
    }
    fprintf(stderr, "k94area: unknown command %s\n", argv[1]);
    return 2;
}
