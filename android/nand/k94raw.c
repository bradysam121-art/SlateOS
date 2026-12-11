/* k94raw.c -- READ-ONLY look at the K94 iPad 2's raw NAND, from Linux.
 *
 * The K94 (iPad2,2) has raw Samsung MLC behind the A5's two H2FMI buses
 * (READ ID ec de d5 7a 58 43), not the PPN packages ppn.c / k93nand drive.
 * Raw NAND leaves ECC to the host (the FMI's BCH engine) and, on iOS, data
 * and metadata are whitened and laid out by VSVFL + YAFTL (AppleNANDLegacyFTL
 * in the kernelcache, fmiss_raw.c in the H2FMI driver).  This tool is step one
 * of reading that: which chips answer on which chip select, and single pages
 * exactly as they come off the bus -- no ECC, no de-whitening.
 *
 *   k94raw ids                         READ ID (90h) on CE0-7 of both buses
 *   k94raw page BUS CE ROW F [LEN]     one page, raw: 00 COL ROW 30, wait
 *                                      (70h), 00, LEN bytes (default 8832 =
 *                                      8192 + 640 spare) by PIO into F
 *   k94raw scan BUS CE FIRST COUNT [STEP]  a line per page: ECC class, metadata,
 *                                      first data bytes
 *   k94raw batch                       pages listed on stdin, binary records out
 *                                      (for k94ftl.py)
 *   k94raw rawbatch                    the same, raw pages (8832 bytes, parity kept)
 *   k94raw ecc BUS CE ROW F            one page through the FMI's BCH engine
 *                                      in iOS's format: 8192 data + the
 *                                      metadata into F, ECC result per sector
 *
 * READ ONLY, structurally: every opcode goes through nand_cmd2(), whose list
 * has 90 (read ID), 70 (read status) and 00/30 (page read), nothing else --
 * no program (80/10), no erase (60/D0), not even a reset (FF).  The register
 * use is ppn.c's (iBEC's H2fmi.c), which read the K93's flash bit-for-bit;
 * only the NAND commands are the raw part's (ONFI/Samsung page read).
 *
 * The FMC is in SDR here (FMC_ON 1, as iBoot leaves it for raw NAND): data out
 * is strobed by the host, so a chip select with no chip behind it answers
 * junk rather than wedging the bus the way it does in DDR.
 *
 * One process per bus: /tmp/nandctl-busN.lock, shared with nandctl.  TERM,
 * INT and HUP are caught and acted on between NAND operations, never inside
 * one.  Never `kill -9` it.
 */
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define BUSES           2
#define FMI_BASE(b)     (0x31200000u + (b) * 0x100000u)
#define FMC_OFF         0x40000u
#define ECC_OFF         0x80000u
#define PMGR_GATES      0x3f101000u

#define FMI_CONFIG      0x00
#define FMI_CONTROL     0x04
#define FMI_STATUS      0x0c
#define FMI_INTEN       0x10
#define FMI_DATA        0x14
#define FMI_DMA_STATUS  0x1c
#define FMI_PIO_CONFIG  0x34

#define FMC_ON          0x00
#define FMC_IF_CTRL     0x08
#define FMC_CE_CTRL     0x0c
#define FMC_RW_CTRL     0x10
#define FMC_CMD         0x14
#define FMC_ADDR0       0x18
#define FMC_ADDR1       0x1c
#define FMC_ADDRNUM     0x20
#define FMC_INTMASK     0x40
#define FMC_STATUS      0x44

#define R(b, o)         ((b)[(o) / 4])
#define W(b, o, v)      ((b)[(o) / 4] = (v))

#define PAGE_DATA       8192
#define RAW_PAGE_BYTES  8832            /* 8 KiB + 640 spare as the bus gives it */
#define PAGE_SPARE      640             /* Samsung ID byte 4 = 0x7a */
#define PAGE_RAW        (PAGE_DATA + PAGE_SPARE)

static volatile uint32_t *fmi[BUSES], *fmc[BUSES], *ecc[BUSES], *pmgr;
static volatile sig_atomic_t stop;

static const uint8_t READ_ONLY_OPS[][2] = {
    { 0x90, 0 },        /* read ID */
    { 0x70, 0 },        /* read status */
    { 0x00, 0x30 },     /* page read */
    { 0x00, 0 },        /* back to data out after a status read */
};

static void on_signal(int s)
{
    (void)s;
    stop = 1;
}

static uint64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000ull + ts.tv_nsec / 1000;
}

static void *map(int fd, uint32_t pa)
{
    void *p = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, fd, pa);
    if (p == MAP_FAILED) {
        perror("mmap");
        exit(1);
    }
    return p;
}

static void open_all(void)
{
    if (access("/sys/bus/platform/drivers/apple-ppn/31200000.ppn", F_OK) == 0 ||
        access("/sys/bus/platform/drivers/apple-h2fmi/31200000.flash", F_OK) == 0) {
        fprintf(stderr, "a kernel NAND driver holds the controller; not touching it\n");
        exit(1);
    }
    int fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) {
        perror("/dev/mem");
        exit(1);
    }
    pmgr = map(fd, PMGR_GATES);
    for (int b = 0; b < BUSES; b++) {
        fmi[b] = map(fd, FMI_BASE(b));
        fmc[b] = map(fd, FMI_BASE(b) + FMC_OFF);
        ecc[b] = map(fd, FMI_BASE(b) + ECC_OFF);
    }
}

static int claim(int bus)
{
    char name[32];
    uint32_t a = R(pmgr, 0xc4 + bus * 8), b = R(pmgr, 0xc8 + bus * 8);

    if ((a & 0xf0) != 0xf0 || (b & 0xf0) != 0xf0) {
        fprintf(stderr, "FMI%d clock gates off (0x%08x 0x%08x); not touching it\n", bus, a, b);
        return 0;
    }
    if ((R(fmc[bus], FMC_ON) & 0x4) != 0) {
        fprintf(stderr, "FMI%d: FMC in DDR (FMC_ON 0x%x): PPN flash? use nandctl\n",
                bus, R(fmc[bus], FMC_ON));
        return 0;
    }
    snprintf(name, sizeof(name), "/tmp/nandctl-bus%d.lock", bus);
    int fd = open(name, O_RDWR | O_CREAT, 0644);
    if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB)) {
        fprintf(stderr, "FMI%d is busy (nandctl, another k94raw?)\n", bus);
        return 0;
    }
    return 1;       /* held until exit */
}

static int wait_done(volatile uint32_t *b, uint32_t off, uint32_t mask, uint32_t want)
{
    uint64_t t0 = now_us();
    while ((R(b, off) & mask) != want)
        if (now_us() - t0 > 100000) {
            fprintf(stderr, "timeout: reg +0x%x = 0x%08x, want 0x%x/0x%x\n",
                    off, R(b, off), mask, want);
            return -1;
        }
    W(b, off & ~3u, want);
    return 0;
}

static void nand_cmd2(int bus, uint8_t op, uint8_t op2)
{
    for (size_t i = 0; i < sizeof(READ_ONLY_OPS) / sizeof(READ_ONLY_OPS[0]); i++)
        if (READ_ONLY_OPS[i][0] == op && READ_ONLY_OPS[i][1] == op2) {
            W(fmc[bus], FMC_CMD, op | op2 << 8);
            return;
        }
    fprintf(stderr, "refusing NAND opcodes %02x %02x: not on the read-only list\n", op, op2);
    exit(2);
}

static void clear_irqs(int bus)
{
    W(fmc[bus], FMC_INTMASK, 0);
    W(fmi[bus], FMI_INTEN, 0);
    W(fmc[bus], FMC_STATUS, 0x31ffff);
    W(fmi[bus], FMI_STATUS, 0xf);
}

/* FMI back to idle, FMC config as it was, chip deselected */
static void finish(int bus, uint32_t on, uint32_t if_ctrl)
{
    W(fmi[bus], FMI_CONTROL, 6);
    W(fmc[bus], FMC_ON, on);
    W(fmc[bus], FMC_IF_CTRL, if_ctrl);
    W(fmc[bus], FMC_CE_CTRL, 0);
}

/* bytes off the bus by PIO, cfg = FMI_CONFIG; n a multiple of 4, <= 1024 */
static int pio_in(int bus, uint32_t cfg, uint32_t *dst, uint32_t n)
{
    W(fmi[bus], FMI_CONFIG, cfg);
    W(fmi[bus], FMI_PIO_CONFIG, (n << 8 & 0x7fc00) | 1);   /* bytes << 8 | 1 sector */
    W(fmi[bus], FMI_CONTROL, 3);
    for (uint64_t t0 = now_us(); !(R(fmi[bus], FMI_DMA_STATUS) & 0x18); )
        if (now_us() - t0 > 100000) {
            fprintf(stderr, "timeout: FMI+0x1c = 0x%08x\n", R(fmi[bus], FMI_DMA_STATUS));
            return -1;
        }
    for (uint32_t i = 0; i < n / 4; i++)
        dst[i] = R(fmi[bus], FMI_DATA);
    return 0;
}

static int read_id(int bus, int ce, uint8_t id[8])
{
    uint32_t on = R(fmc[bus], FMC_ON), if_ctrl = R(fmc[bus], FMC_IF_CTRL);
    uint32_t w[2] = { 0, 0 };
    int r = -1;

    W(fmc[bus], FMC_CE_CTRL, 1u << ce);
    nand_cmd2(bus, 0x90, 0);
    W(fmc[bus], FMC_ADDR0, 0);
    W(fmc[bus], FMC_ADDRNUM, 0);
    W(fmc[bus], FMC_RW_CTRL, 9);
    if (wait_done(fmc[bus], FMC_STATUS, 9, 9) == 0) {
        W(fmi[bus], FMI_CONFIG, 0);
        W(fmi[bus], FMI_PIO_CONFIG, 0x801);
        W(fmi[bus], FMI_CONTROL, 3);
        if (wait_done(fmi[bus], FMI_STATUS, 2, 2) == 0) {
            uint64_t t0 = now_us();
            while (!(R(fmi[bus], FMI_DMA_STATUS) & 0x18) && now_us() - t0 < 100000)
                ;
            if (R(fmi[bus], FMI_DMA_STATUS) & 0x18) {
                w[0] = R(fmi[bus], FMI_DATA);
                w[1] = R(fmi[bus], FMI_DATA);
                r = 0;
            }
        }
    }
    finish(bus, on, if_ctrl);
    memcpy(id, w, 8);
    return r;
}

/* 70h, one status byte (read as a 4-byte PIO word) */
static int read_status(int bus, uint8_t *st)
{
    uint32_t w;
    nand_cmd2(bus, 0x70, 0);
    W(fmc[bus], FMC_RW_CTRL, 1);
    if (wait_done(fmc[bus], FMC_STATUS, 1, 1))
        return -1;
    if (pio_in(bus, 0, &w, 4))
        return -1;
    W(fmi[bus], FMI_CONTROL, 6);
    *st = w & 0xff;
    return 0;
}

/* 00 COL(2) ROW(3) 30, ready (status bit 6), 00: the page is in the chip's
 * register and the bus is in data out.  The CE stays selected. */
static int page_start(int bus, int ce, uint32_t row, uint8_t *st)
{
    *st = 0;
    W(fmc[bus], FMC_CE_CTRL, 1u << ce);
    clear_irqs(bus);
    nand_cmd2(bus, 0x00, 0x30);
    W(fmc[bus], FMC_ADDR0, (row & 0xffff) << 16);   /* column 0 */
    W(fmc[bus], FMC_ADDR1, row >> 16 & 0xff);
    W(fmc[bus], FMC_ADDRNUM, 4);                    /* five cycles */
    W(fmc[bus], FMC_RW_CTRL, 0xb);
    if (wait_done(fmc[bus], FMC_STATUS, 0xb, 0xb))
        return -1;
    for (uint64_t t0 = now_us();;) {
        if (read_status(bus, st))
            return -1;
        if (*st & 0x40)
            break;
        if (now_us() - t0 > 10000) {
            fprintf(stderr, "page never ready: status 0x%02x\n", *st);
            return -1;
        }
    }
    nand_cmd2(bus, 0x00, 0);
    W(fmc[bus], FMC_RW_CTRL, 1);
    return wait_done(fmc[bus], FMC_STATUS, 1, 1);
}

/* The page as it comes off the bus: data, then spare, no ECC
 * (h2fmi_read_raw_page does the same, FMI_CONFIG 5 then 0). */
static int read_page(int bus, int ce, uint32_t row, uint8_t *buf, uint32_t len, uint8_t *st)
{
    uint32_t on = R(fmc[bus], FMC_ON), if_ctrl = R(fmc[bus], FMC_IF_CTRL);
    uint32_t w[256];
    int r = -1;

    if (page_start(bus, ce, row, st))
        goto out;
    for (uint32_t off = 0; off < len; ) {
        uint32_t n = len - off > 0x400 ? 0x400 : len - off;
        uint32_t nw = (n + 3) & ~3u;
        if (pio_in(bus, 5, w, nw))
            goto out;
        memcpy(buf + off, w, n);
        off += n;
    }
    r = 0;
out:
    finish(bus, on, if_ctrl);
    return r;
}

/*
 * The page through the FMI's BCH engine, in the format iOS wrote it (the IOP
 * firmware's h2fmi_set_page_format, values as iBoot leaves them on the K94):
 *   FMI_CONFIG  = ecc_bits << 3 | 5                      0xf5 (30-bit BCH)
 *   FMI +0x34   = sectors | 1 KiB << 8 | meta << 19 | meta << 25
 *                                                        0x14540008 (8 x 1 KiB, 10 meta bytes)
 *   ECC +0x08   = 1 << 31 | ecc_bits << 16 | threshold << 8   0x801e1f00
 * iOS moves the data (FIFO +0x14) and the metadata (FIFO +0x18) by DMA; here
 * it is PIO, a sector at a time.  Then one result word per sector from ECC
 * +0x0c (h2fmi_rx_check_page_ecc): bit 1 erased (with the 0-bit count in
 * 13:8), bit 0 or 2 uncorrectable, else bits 20:16 = bits corrected.
 */
#define ECC_BITS        30
#define META_BYTES      10
#define SECTORS         (PAGE_DATA / 1024)

static int read_page_ecc(int bus, int ce, uint32_t row, uint8_t *data, uint8_t meta[12],
                         uint32_t res[SECTORS], uint32_t *summary, uint8_t *st)
{
    uint32_t on = R(fmc[bus], FMC_ON), if_ctrl = R(fmc[bus], FMC_IF_CTRL);
    uint32_t cfg = R(fmi[bus], FMI_CONFIG), fmt = R(fmi[bus], FMI_PIO_CONFIG);
    uint32_t ecc8 = R(ecc[bus], 0x08);
    int r = -1;

    memset(res, 0, SECTORS * 4);
    *summary = 0;
    memset(meta, 0, 12);
    if (page_start(bus, ce, row, st))
        goto out;
    W(fmi[bus], FMI_CONFIG, ECC_BITS << 3 | 5);
    W(fmi[bus], FMI_PIO_CONFIG, SECTORS | 0x40000 | META_BYTES << 19 | META_BYTES << 25);
    W(ecc[bus], 0x08, 1u << 31 | ECC_BITS << 16 | (ECC_BITS + 1) << 8);
    W(fmi[bus], FMI_STATUS, 0xf);       /* the status read's "done" is still up */
    W(ecc[bus], 0x0c, 1);               /* empty the result FIFO (fmiss_raw does) */
    W(fmi[bus], FMI_CONTROL, 3);
    for (int s = 0; s < SECTORS; s++) {
        uint32_t *dst = (uint32_t *)(data + s * 1024);
        uint64_t t0 = now_us();
        while (!(R(fmi[bus], FMI_DMA_STATUS) & 0x18))
            if (now_us() - t0 > 100000) {
                fprintf(stderr, "sector %d: timeout, FMI+0x1c 0x%08x FMI+0xc 0x%08x\n",
                        s, R(fmi[bus], FMI_DMA_STATUS), R(fmi[bus], FMI_STATUS));
                goto out;
            }
        for (int i = 0; i < 256; i++)
            dst[i] = R(fmi[bus], FMI_DATA);
    }
    /* the metadata FIFO gives one byte per read */
    for (int i = 0; i < META_BYTES; i++)
        meta[i] = R(fmi[bus], 0x18) & 0xff;
    for (uint64_t t0 = now_us(); !(R(fmi[bus], FMI_STATUS) & 2); )
        if (now_us() - t0 > 100000) {
            fprintf(stderr, "page never done: FMI+0xc 0x%08x\n", R(fmi[bus], FMI_STATUS));
            break;
        }
    /* As h2fmi_read_bootpage does: the page summary (ECC +0x10), then a result
     * per sector.  The last one can come a moment after its data. */
    usleep(200);
    *summary = R(ecc[bus], 0x10);
    for (int s = 0; s < SECTORS; s++)
        res[s] = R(ecc[bus], 0x0c);
    r = 0;
out:
    W(fmi[bus], FMI_CONTROL, 6);
    W(fmi[bus], FMI_CONFIG, cfg);
    W(fmi[bus], FMI_PIO_CONFIG, fmt);
    W(ecc[bus], 0x08, ecc8);
    finish(bus, on, if_ctrl);
    return r;
}

#ifndef K94RAW_NO_MAIN      /* the commands; k94nand.c takes only the reader */
static int cmd_ecc(int bus, int ce, uint32_t row, const char *path)
{
    static uint8_t data[PAGE_DATA];
    uint8_t meta[12], st;
    uint32_t res[SECTORS], summary;

    if (bus < 0 || bus >= BUSES || ce < 0 || ce > 7 || !claim(bus))
        return 1;
    int r = read_page_ecc(bus, ce, row, data, meta, res, &summary, &st);
    fprintf(stderr, "FMI%d CE%d row 0x%06x: status 0x%02x%s\n  meta:", bus, ce, row, st,
            r ? " (transfer failed)" : "");
    for (int i = 0; i < 12; i++)
        fprintf(stderr, " %02x", meta[i]);
    fprintf(stderr, "\n  ecc (summary %08x):", summary);
    for (int s = 0; s < SECTORS; s++) {
        uint32_t v = res[s];
        if (v & 2)
            fprintf(stderr, " erased(%u)", v >> 8 & 0x3f);
        else if (v & 5)
            fprintf(stderr, " UECC");
        else
            fprintf(stderr, " %u", v >> 16 & 0x1f);
        fprintf(stderr, "[%08x]", v);
    }
    fprintf(stderr, "\n");
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(data, 1, PAGE_DATA, f) != PAGE_DATA || fwrite(meta, 1, 12, f) != 12) {
        perror(path);
        return 1;
    }
    fclose(f);
    return r ? 1 : 0;
}

/* One line per page: ROW CLASS META(10) DATA(first 16), CLASS = D (data,
 * max bits corrected after it), E (erased), U (an uncorrectable sector), F
 * (the read itself failed).  Rows FIRST, FIRST+STEP, ... COUNT of them. */
static int cmd_scan(int bus, int ce, uint32_t first, uint32_t count, uint32_t step)
{
    static uint8_t data[PAGE_DATA];
    uint8_t meta[12], st;
    uint32_t res[SECTORS], summary;

    if (bus < 0 || bus >= BUSES || ce < 0 || ce > 7 || step == 0 || !claim(bus))
        return 1;
    for (uint32_t i = 0; i < count && !stop; i++) {
        uint32_t row = first + i * step;
        int erased = 0, uecc = 0, maxbits = 0;
        if (read_page_ecc(bus, ce, row, data, meta, res, &summary, &st)) {
            printf("%06x F\n", row);
            continue;
        }
        for (int s = 0; s < SECTORS; s++) {
            if (res[s] & 2)
                erased++;
            else if (res[s] & 5)
                uecc++;
            else if ((int)(res[s] >> 16 & 0x1f) > maxbits)
                maxbits = res[s] >> 16 & 0x1f;
        }
        printf("%06x %c%d ", row, erased == SECTORS ? 'E' : uecc ? 'U' : 'D', uecc ? uecc : maxbits);
        for (int j = 0; j < META_BYTES; j++)
            printf("%02x", meta[j]);
        printf(" ");
        for (int j = 0; j < 16; j++)
            printf("%02x", data[j]);
        printf("\n");
    }
    fflush(stdout);
    return 0;
}

/* Pages listed on stdin, one "BUS CE ROW" a line; for each, an 8208-byte
 * record on stdout: class ('D', 'E', 'U' or 'F'), max bits corrected, the
 * number of uncorrectable sectors, 0, then 8192 data bytes and 12 metadata
 * bytes (10 used), all as read (still whitened).  For a computer-side reader
 * (k94ftl.py) to fetch many scattered pages in one ssh session. */
static int cmd_batch(void)
{
    static uint8_t rec[4 + PAGE_DATA + 12];
    uint32_t res[SECTORS], summary;
    char line[64];
    int claimed[BUSES] = { 0, 0 };

    while (!stop && fgets(line, sizeof(line), stdin)) {
        int bus, ce;
        unsigned row;
        uint8_t st;
        if (sscanf(line, "%d %d %x", &bus, &ce, &row) != 3 || bus < 0 || bus >= BUSES ||
            ce < 0 || ce > 7)
            return 1;
        if (!claimed[bus]) {
            if (!claim(bus))
                return 1;
            claimed[bus] = 1;
        }
        memset(rec, 0, sizeof(rec));
        if (read_page_ecc(bus, ce, row, rec + 4, rec + 4 + PAGE_DATA, res, &summary, &st)) {
            rec[0] = 'F';
        } else {
            int erased = 0, uecc = 0, maxbits = 0;
            for (int s = 0; s < SECTORS; s++) {
                if (res[s] & 2)
                    erased++;
                else if (res[s] & 5)
                    uecc++;
                else if ((int)(res[s] >> 16 & 0x1f) > maxbits)
                    maxbits = res[s] >> 16 & 0x1f;
            }
            rec[0] = erased == SECTORS ? 'E' : uecc ? 'U' : 'D';
            rec[1] = maxbits;
            rec[2] = uecc;
        }
        if (fwrite(rec, 1, sizeof(rec), stdout) != sizeof(rec))
            return 1;
        fflush(stdout);
    }
    return 0;
}

/* rawbatch: lines "BUS CE ROW(hex)" on stdin -> per page 4 bytes (status
 * byte, 0 ok / 1 failed, 2 pad) + the 8832 raw bytes, as k94raw page gives
 * them (no ECC: for backups that keep the parity). */
static int cmd_rawbatch(void)
{
    static uint8_t rec[4 + RAW_PAGE_BYTES];
    char line[64];
    int claimed[BUSES] = { 0, 0 };

    while (!stop && fgets(line, sizeof(line), stdin)) {
        int bus, ce;
        unsigned row;
        uint8_t st;
        if (sscanf(line, "%d %d %x", &bus, &ce, &row) != 3 || bus < 0 || bus >= BUSES ||
            ce < 0 || ce > 7)
            return 1;
        if (!claimed[bus]) {
            if (!claim(bus))
                return 1;
            claimed[bus] = 1;
        }
        memset(rec, 0, sizeof(rec));
        rec[1] = read_page(bus, ce, row, rec + 4, RAW_PAGE_BYTES, &st) ? 1 : 0;
        rec[0] = st;
        if (fwrite(rec, 1, sizeof(rec), stdout) != sizeof(rec))
            return 1;
        fflush(stdout);
    }
    return 0;
}

static int cmd_ids(void)
{
    for (int bus = 0; bus < BUSES; bus++) {
        if (!claim(bus))
            continue;
        for (int ce = 0; ce < 8 && !stop; ce++) {
            uint8_t id[8];
            if (read_id(bus, ce, id)) {
                printf("FMI%d CE%d: READ ID failed\n", bus, ce);
                continue;
            }
            printf("FMI%d CE%d:", bus, ce);
            for (int i = 0; i < 8; i++)
                printf(" %02x", id[i]);
            printf("\n");
        }
    }
    return 0;
}

static int cmd_page(int bus, int ce, uint32_t row, const char *path, uint32_t len)
{
    static uint8_t buf[16384];
    uint8_t st;

    if (bus < 0 || bus >= BUSES || ce < 0 || ce > 7 || len == 0 || len > sizeof(buf)) {
        fprintf(stderr, "bad arguments\n");
        return 1;
    }
    if (!claim(bus))
        return 1;
    if (read_page(bus, ce, row, buf, len, &st)) {
        fprintf(stderr, "FMI%d CE%d row 0x%06x: read failed (status 0x%02x)\n", bus, ce, row, st);
        return 1;
    }
    FILE *f = strcmp(path, "-") ? fopen(path, "wb") : stdout;
    if (!f || fwrite(buf, 1, len, f) != len) {
        perror(path);
        return 1;
    }
    if (f != stdout)
        fclose(f);
    fprintf(stderr, "FMI%d CE%d row 0x%06x: %u bytes, status 0x%02x\n", bus, ce, row, len, st);
    return 0;
}

int main(int argc, char **argv)
{
    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    if (argc >= 2 && !strcmp(argv[1], "ids")) {
        open_all();
        return cmd_ids();
    }
    if (argc >= 6 && !strcmp(argv[1], "page")) {
        open_all();
        return cmd_page(atoi(argv[2]), atoi(argv[3]), strtoul(argv[4], NULL, 0), argv[5],
                        argc > 6 ? strtoul(argv[6], NULL, 0) : PAGE_RAW);
    }
    if (argc >= 6 && !strcmp(argv[1], "ecc")) {
        open_all();
        return cmd_ecc(atoi(argv[2]), atoi(argv[3]), strtoul(argv[4], NULL, 0), argv[5]);
    }
    if (argc >= 2 && !strcmp(argv[1], "rawbatch")) {
        open_all();
        return cmd_rawbatch();
    }
    if (argc >= 2 && !strcmp(argv[1], "batch")) {
        open_all();
        return cmd_batch();
    }
    if (argc >= 6 && !strcmp(argv[1], "scan")) {
        open_all();
        return cmd_scan(atoi(argv[2]), atoi(argv[3]), strtoul(argv[4], NULL, 0),
                        strtoul(argv[5], NULL, 0), argc > 6 ? strtoul(argv[6], NULL, 0) : 1);
    }
    fprintf(stderr, "usage: k94raw ids | k94raw page BUS CE ROW FILE [LEN] | k94raw ecc BUS CE ROW FILE\n"
            "       k94raw scan BUS CE FIRST COUNT [STEP] | k94raw batch < \"BUS CE ROW\" lines\n");
    return 1;
}
#endif /* K94RAW_NO_MAIN */
