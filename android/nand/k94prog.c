/*
 * k94prog -- erase and program the K94's raw NAND (iPad2,2) from Linux.
 *
 * The first tool here that writes.  It reuses k94raw's reader and adds the
 * three operations iOS's flash IOP firmware does (H2fmi_erase.c,
 * H2fmi_write.c), by PIO instead of CDMA:
 *
 *   erase:    CE, write protect off (FMC_IF_CTRL |= 0x200000), 60 ROW(3) D0,
 *             then status (70h) until ready; bit 0 = failed
 *   program:  80 COL(2) ROW(3), per chunk of <= 1 KiB: FMI_CONFIG, FMI +0x34,
 *             FMI_CONTROL 5, wait for FIFO (FMI +0x1c & 0x18), push words,
 *             wait done (FMI +0xc bit 1); then 10, status until ready
 *   - raw:    FMI_CONFIG 5, the 8832 bytes as they will be on the bus
 *   - ECC:    the page format iOS reads (k94raw read_page_ecc): FMI_CONFIG
 *             0xf5 (30-bit BCH), 8 x 1 KiB sectors, 10 metadata bytes
 *             through FIFO +0x18; the FMI adds the parity
 *
 * Safety:
 *   - its own opcode list: 60/D0 and 80/10 (plus k94raw's read-only ones);
 *   - every write names its block, which must equal K94PROG_ALLOW
 *     ("BUS:CE:ROWBASE", hex row of page 0);
 *   - never blocks 0-21 of any die (boot, effaceable storage, VFL
 *     contexts) or die 1 blocks 4140-4151 (Whimory special blocks),
 *     whatever K94PROG_ALLOW says;
 *   - write protect goes back on after every operation.
 *
 *   k94prog erase BUS CE ROWBASE
 *   k94prog raw   BUS CE ROW FILE     (8832 bytes)
 *   k94prog ecc   BUS CE ROW FILE     (8192 data + 10 metadata bytes)
 *   k94prog put   BUS CE ROW LPN USN FLAGS FILE
 *                                     a page in iOS's format: FILE's 8192 bytes
 *                                     encrypted/whitened, metadata whitened
 *   k94prog ecctest BUS CE ROW        one erased page: a pattern in the ECC
 *                                     format, read back through the BCH engine
 *   k94prog test  BUS CE ROWBASE      erased? -> erase -> raw page 0 -> ECC
 *                                     pages 1-127, each read back -> erase
 *
 * MLC pages are programmed in order within a block, each once per erase.
 */
#define K94RAW_NO_MAIN
#include "k94raw.c"

static void *k94raw_unused[] __attribute__((unused)) = { (void *)read_id };

#include "k94crypt.h"

#include "k94write.h"

/* every page of the block reads erased through the ECC engine? */
static int block_erased(int bus, int ce, uint32_t base, int *bad_page)
{
    static uint8_t data[PAGE_DATA];
    uint8_t meta[12], st;
    uint32_t res[SECTORS], summary;
    for (int p = 0; p < 128; p++) {
        if (read_page_ecc(bus, ce, base | p, data, meta, res, &summary, &st))
            return *bad_page = p, -1;
        for (int s = 0; s < SECTORS; s++)
            if (!(res[s] & 2))
                return *bad_page = p, 0;
    }
    return 1;
}

static uint32_t rng = 0x4b393450;   /* "K94P": a fixed pattern, so runs compare */
static uint8_t rnd(void)
{
    rng ^= rng << 13;
    rng ^= rng >> 17;
    rng ^= rng << 5;
    return rng >> 24;
}

static int cmd_test(int bus, int ce, uint32_t base)
{
    static uint8_t pat[RAW_PAGE_BYTES], back[RAW_PAGE_BYTES], data[PAGE_DATA], eccpat[PAGE_DATA + 10];
    uint8_t meta[12], st;
    uint32_t res[SECTORS], summary;
    int bad;

    if (base & 0x7f || !allowed(bus, ce, base))
        return 1;
    int e = block_erased(bus, ce, base, &bad);
    printf("1. before: %s\n", e > 0 ? "all 128 pages erased" : "NOT erased");
    if (e <= 0) {
        fprintf(stderr, "page %d is not erased: stopping, nothing written\n", bad);
        return 1;
    }
    if (nand_erase(bus, ce, base)) {
        printf("2. erase failed\n");
        return 1;
    }
    e = block_erased(bus, ce, base, &bad);
    printf("2. erased: %s\n", e > 0 ? "all 128 pages read erased" : "NOT erased");
    if (e <= 0)
        return 1;

    for (int i = 0; i < RAW_PAGE_BYTES; i++)
        pat[i] = rnd();
    int rp = nand_program(bus, ce, base | 0, pat, RAW_PAGE_BYTES, 0);
    int rr = read_page(bus, ce, base | 0, back, RAW_PAGE_BYTES, &st);
    int flips = 0, wrongbytes = 0;
    for (int i = 0; i < RAW_PAGE_BYTES; i++)
        if (pat[i] != back[i]) {
            wrongbytes++;
            flips += __builtin_popcount(pat[i] ^ back[i]);
        }
    printf("3. raw page 0: program %s, read back %s: %d of %d bytes differ (%d bits)\n",
           rp ? "FAILED" : "ok", rr ? "FAILED" : "ok", wrongbytes, RAW_PAGE_BYTES, flips);

    int pages_ok = 0, worst = 0, failed_prog = 0, uecc_pages = 0;
    uint64_t t0 = now_us(), tprog = 0;
    for (int p = 1; p < 128 && !stop; p++) {
        for (int i = 0; i < PAGE_DATA + 10; i++)
            eccpat[i] = rnd();
        uint64_t t1 = now_us();
        int ep = nand_program(bus, ce, base | p, eccpat, PAGE_DATA + 10, 1);
        tprog += now_us() - t1;
        int er = read_page_ecc(bus, ce, base | p, data, meta, res, &summary, &st);
        int uecc = 0, erased = 0;
        for (int s = 0; s < SECTORS; s++) {
            if (res[s] & 2)
                erased++;
            else if (res[s] & 5)
                uecc++;
            else if ((int)(res[s] >> 16 & 0x1f) > worst)
                worst = res[s] >> 16 & 0x1f;
        }
        failed_prog += ep != 0;
        uecc_pages += uecc || erased || er;
        if (!ep && !er && !uecc && !erased && !memcmp(data, eccpat, PAGE_DATA) &&
            !memcmp(meta, eccpat + PAGE_DATA, 10))
            pages_ok++;
        else
            fprintf(stderr, "  page %d: program %d, read %d, uncorrectable %d, erased %d\n",
                    p, ep, er, uecc, erased);
    }
    uint64_t t = now_us() - t0;
    printf("4. ECC pages 1-127: %d of 127 written and read back identical; program failures %d, "
           "bad read-backs %d, max bits corrected %d; %.1f ms per program, %.2f s in all\n",
           pages_ok, failed_prog, uecc_pages, worst, tprog / 127 / 1000.0, t / 1e6);
    int dok = pages_ok == 127, mok = 1, ep = failed_prog, uecc = uecc_pages;

    int fe = nand_erase(bus, ce, base);
    e = block_erased(bus, ce, base, &bad);
    printf("5. erase again %s: %s\n", fe ? "FAILED" : "ok",
           e > 0 ? "all 128 pages erased, as found" : "NOT erased");
    return !(rp == 0 && wrongbytes * 100 < RAW_PAGE_BYTES && ep == 0 && uecc == 0 && dok && mok &&
             fe == 0 && e > 0);
}

/* program one page (already erased) in the ECC format and read it back */
static int cmd_ecctest(int bus, int ce, uint32_t row)
{
    static uint8_t pat[PAGE_DATA + 10], data[PAGE_DATA];
    uint8_t meta[12], st;
    uint32_t res[SECTORS], summary;

    rng ^= row;
    for (int i = 0; i < PAGE_DATA + 10; i++)
        pat[i] = rnd();
    int ep = nand_program(bus, ce, row, pat, PAGE_DATA + 10, 1);
    int er = read_page_ecc(bus, ce, row, data, meta, res, &summary, &st);
    int maxbits = 0, uecc = 0, erased = 0;
    for (int s = 0; s < SECTORS; s++) {
        if (res[s] & 2)
            erased++;
        else if (res[s] & 5)
            uecc++;
        else if ((int)(res[s] >> 16 & 0x1f) > maxbits)
            maxbits = res[s] >> 16 & 0x1f;
    }
    int dok = !memcmp(data, pat, PAGE_DATA), mok = !memcmp(meta, pat + PAGE_DATA, 10);
    int dbytes = 0;
    for (int i = 0; i < PAGE_DATA; i++)
        dbytes += data[i] != pat[i];
    printf("row 0x%06x: program %s, read %s: uncorrectable %d, erased %d, max bits %d; "
           "data %s (%d bytes differ), metadata %s\n", row, ep ? "FAILED" : "ok",
           er ? "FAILED" : "ok", uecc, erased, maxbits, dok ? "match" : "DIFFER", dbytes,
           mok ? "match" : "DIFFER");
    return !(ep == 0 && uecc == 0 && erased == 0 && dok && mok);
}

/*
 * iOS's page format (K94.md, "Whitening"): the three Apple constants from
 * /tmp/k94keys (K94NAND_KEYS), as k94nand reads them.
 *   user pages (YAFTL flags 0x1000): data AES-128-CBC'd with the FTL's
 *     filesystem key, IV = LFSR(lpn) -- or with K94PROG_MEDIAKEY's AES-256
 *     key for Data -- never whitened;
 *   all other pages (VFL/YAFTL tables): data whitened, AES-128-CBC with the
 *     IOP's key, IV = LFSR(row);
 *   metadata of every page: lpn, usn, flags; words XOR table[(row + i) & 0xff].
 */
static struct aeskey k_white, k_fs, k_media;
static uint32_t meta_table[256];
static int have_media;

static int load_keys(void)
{
    const char *path = getenv("K94NAND_KEYS") ? getenv("K94NAND_KEYS") : "/tmp/k94keys";
    uint8_t b[32 + 1024];
    FILE *f = fopen(path, "rb");
    size_t n = f ? fread(b, 1, sizeof(b), f) : 0;
    if (f)
        fclose(f);
    if (n != sizeof(b)) {
        fprintf(stderr, "k94prog: %s: need the 1056 bytes `k94white.py --keys` writes\n", path);
        return -1;
    }
    aes_tables();
    if (aes_selftest()) {
        fprintf(stderr, "k94prog: AES self-test failed\n");
        return -1;
    }
    aes_expand(b, 16, &k_white);
    aes_expand(b + 16, 16, &k_fs);
    for (int i = 0; i < 256; i++)
        meta_table[i] = b[32 + 4 * i] | b[33 + 4 * i] << 8 | b[34 + 4 * i] << 16 |
                        (uint32_t)b[35 + 4 * i] << 24;
    const char *mk = getenv("K94PROG_MEDIAKEY");
    if (mk) {
        uint8_t k[32];
        f = fopen(mk, "rb");
        n = f ? fread(k, 1, 32, f) : 0;
        if (f)
            fclose(f);
        if (n != 32) {
            fprintf(stderr, "k94prog: %s: need 32 bytes\n", mk);
            return -1;
        }
        aes_expand(k, 32, &k_media);
        memset(k, 0, sizeof(k));
        have_media = 1;
    }
    return 0;
}

/* PLAIN (8192 bytes) -> the 8192 + 10 bytes k94prog ecc writes at ROW */
static void encode_page(uint32_t row, const uint8_t *plain, uint32_t lpn, uint32_t usn,
                        uint16_t flags, int media, uint8_t *out)
{
    memcpy(out, plain, PAGE_DATA);
    if (flags & 0x1000)
        cbc_encrypt(media ? &k_media : &k_fs, lpn, out, PAGE_DATA);
    else
        cbc_encrypt(&k_white, row, out, PAGE_DATA);
    uint32_t m[3] = { lpn, usn, flags };
    uint8_t *p = out + PAGE_DATA;
    for (int i = 0; i < 3; i++) {
        uint32_t w = m[i] ^ meta_table[(row + i) & 0xff];
        for (int j = 0; j < 4 && 4 * i + j < META_BYTES; j++)
            p[4 * i + j] = w >> 8 * j;      /* only 10 bytes go to the flash */
    }
}

static int read_file(const char *path, uint8_t *p, size_t len)
{
    FILE *f = fopen(path, "rb");
    size_t n = f ? fread(p, 1, len, f) : 0;
    if (f)
        fclose(f);
    if (n != len)
        fprintf(stderr, "%s: need %zu bytes\n", path, len);
    return n == len;
}

int main(int argc, char **argv)
{
    static uint8_t buf[RAW_PAGE_BYTES];
    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    if (argc < 5) {
        fprintf(stderr, "usage: k94prog erase|test BUS CE ROWBASE | raw|ecc BUS CE ROW FILE\n"
                        "       | put BUS CE ROW LPN USN FLAGS FILE\n"
                        "       (K94PROG_ALLOW=BUS:CE:ROWBASE names the one block it may touch)\n");
        return 2;
    }
    int bus = atoi(argv[2]), ce = atoi(argv[3]);
    uint32_t row = strtoul(argv[4], NULL, 16);
    if (bus < 0 || bus >= BUSES || ce < 0 || ce > 3)
        return 2;
    open_all();
    if (!claim(bus))
        return 1;
    if (!strcmp(argv[1], "test"))
        return cmd_test(bus, ce, row);
    if (!strcmp(argv[1], "put") && argc >= 9) {
        static uint8_t plain[PAGE_DATA], enc[PAGE_DATA + 10];
        uint32_t lpn = strtoul(argv[5], NULL, 0), usn = strtoul(argv[6], NULL, 0);
        uint16_t flags = strtoul(argv[7], NULL, 0);
        if (load_keys() || !read_file(argv[8], plain, PAGE_DATA))
            return 1;
        if (getenv("K94PROG_MEDIAKEY") && !(flags & 0x1000)) {
            fprintf(stderr, "k94prog: the media key is for user pages (flags 0x1000)\n");
            return 2;
        }
        encode_page(row, plain, lpn, usn, flags, have_media, enc);
        return nand_program(bus, ce, row, enc, PAGE_DATA + 10, 1) ? 1 : 0;
    }
    if (!strcmp(argv[1], "ecctest"))
        return cmd_ecctest(bus, ce, row);
    if (!strcmp(argv[1], "erase"))
        return nand_erase(bus, ce, row) ? 1 : 0;
    if (!strcmp(argv[1], "raw") && argc >= 6)
        return !read_file(argv[5], buf, RAW_PAGE_BYTES) ||
               nand_program(bus, ce, row, buf, RAW_PAGE_BYTES, 0) ? 1 : 0;
    if (!strcmp(argv[1], "ecc") && argc >= 6)
        return !read_file(argv[5], buf, PAGE_DATA + 10) ||
               nand_program(bus, ce, row, buf, PAGE_DATA + 10, 1) ? 1 : 0;
    fprintf(stderr, "k94prog: unknown command %s\n", argv[1]);
    return 2;
}
