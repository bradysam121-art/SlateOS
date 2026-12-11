/*
 * k94write.h -- erase and program for the K94's raw NAND (iPad2,2): the flash
 * IOP firmware's sequences (h2fmi_erase_blocks, h2fmi_write_raw_page, the PIO
 * writer) by PIO.  K94.md "Writing" has the registers.  Include after
 * k94raw.c; used by k94prog (single named blocks) and k94area (Linux's area).
 */
#ifndef K94WRITE_H
#define K94WRITE_H

static const uint8_t WRITE_OPS[][2] = {
    { 0x60, 0xd0 },     /* block erase */
    { 0x80, 0x10 },     /* page program */
};

static void write_cmd(int bus, uint8_t op, uint8_t op2, int which)
{
    for (size_t i = 0; i < sizeof(WRITE_OPS) / sizeof(WRITE_OPS[0]); i++)
        if (WRITE_OPS[i][0] == op && WRITE_OPS[i][1] == op2) {
            W(fmc[bus], FMC_CMD, which == 1 ? op : which == 2 ? (uint32_t)op2 << 8 :
                                 (uint32_t)(op | op2 << 8));
            return;
        }
    fprintf(stderr, "refusing NAND opcodes %02x %02x: not on the write list\n", op, op2);
    exit(2);
}

/*
 * The block lock.  Never blocks 0-21 of a die (boot, effaceable storage, VFL
 * contexts) or die 1 blocks 4140-4151 (special blocks).  Otherwise the block
 * must be K94PROG_ALLOW's -- or, in a program that sets area_allows (k94area),
 * one that function accepts.
 */
static int (*area_allows)(int bus, int ce, uint32_t base);

static int allowed(int bus, int ce, uint32_t row)
{
    uint32_t blk = row >> 7 & 0x1fff, die = row >> 20 & 1, base = row & ~0x7fu;
    const char *a = getenv("K94PROG_ALLOW");
    int abus, ace;
    unsigned abase;

    if (blk < 22 || (die == 1 && blk >= 4140) || blk >= 4152) {
        fprintf(stderr, "refusing die %u block %u: reserved\n", die, blk);
        return 0;
    }
    if (area_allows) {
        if (area_allows(bus, ce, base))
            return 1;
        fprintf(stderr, "refusing FMI%d CE%d row 0x%06x: not in the Linux area\n", bus, ce, row);
        return 0;
    }
    if (!a || sscanf(a, "%d:%d:%x", &abus, &ace, &abase) != 3 || abus != bus || ace != ce ||
        abase != base) {
        fprintf(stderr, "refusing FMI%d CE%d row 0x%06x: K94PROG_ALLOW (%s) names another block\n",
                bus, ce, row, a ? a : "unset");
        return 0;
    }
    return 1;
}

/* 70h until ready (bit 6); returns the status byte, or -1 */
static int wait_ready(int bus, uint32_t limit_us)
{
    uint8_t st;
    for (uint64_t t0 = now_us();;) {
        if (read_status(bus, &st))
            return -1;
        if (st & 0x40)
            return st;
        if (now_us() - t0 > limit_us) {
            fprintf(stderr, "never ready: status 0x%02x\n", st);
            return -1;
        }
    }
}

static int nand_erase(int bus, int ce, uint32_t row)
{
    if (!allowed(bus, ce, row))
        return -1;
    uint32_t on = R(fmc[bus], FMC_ON), if_ctrl = R(fmc[bus], FMC_IF_CTRL);
    int r = -1;

    W(fmc[bus], FMC_CE_CTRL, 1u << ce);
    clear_irqs(bus);
    W(fmc[bus], FMC_IF_CTRL, if_ctrl | 0x200000);
    write_cmd(bus, 0x60, 0xd0, 3);
    W(fmc[bus], FMC_ADDR0, row & ~0x7fu & 0xffffff);
    W(fmc[bus], FMC_ADDRNUM, 2);                    /* three row cycles */
    W(fmc[bus], FMC_RW_CTRL, 0xb);
    if (wait_done(fmc[bus], FMC_STATUS, 0xb, 0xb) == 0) {
        W(fmc[bus], FMC_RW_CTRL, 0);
        int st = wait_ready(bus, 50000);
        if (st >= 0) {
            r = st & 1 ? 1 : 0;
            if (r)
                fprintf(stderr, "erase FMI%d CE%d row 0x%06x: FAILED (status 0x%02x)\n",
                        bus, ce, row, st);
        }
    }
    W(fmc[bus], FMC_RW_CTRL, 0);
    finish(bus, on, if_ctrl);
    return r;
}

/* push N bytes (multiple of 4, <= 1024) through the FIFO, FMI_CONFIG cfg, PIO word fmt */
static int pio_out(int bus, uint32_t cfg, uint32_t fmt, const uint32_t *src, uint32_t n,
                   int start)
{
    if (start) {
        W(fmi[bus], FMI_CONFIG, cfg);
        W(fmi[bus], FMI_PIO_CONFIG, fmt);
        W(fmi[bus], FMI_CONTROL, 5);
    }
    for (uint64_t t0 = now_us(); !(R(fmi[bus], FMI_DMA_STATUS) & 0x18); )
        if (now_us() - t0 > 100000) {
            fprintf(stderr, "write FIFO never ready: FMI+0x1c 0x%08x\n", R(fmi[bus], FMI_DMA_STATUS));
            return -1;
        }
    for (uint32_t i = 0; i < n / 4; i++)
        W(fmi[bus], FMI_DATA, src[i]);
    return 0;
}

static int wait_fmi_done(int bus)
{
    for (uint64_t t0 = now_us(); !(R(fmi[bus], FMI_STATUS) & 2); )
        if (now_us() - t0 > 100000) {
            fprintf(stderr, "transfer never done: FMI+0xc 0x%08x\n", R(fmi[bus], FMI_STATUS));
            return -1;
        }
    W(fmi[bus], FMI_STATUS, 2);
    return 0;
}

/* use_ecc = 0: LEN raw bytes; 1: 8192 data + 10 metadata bytes in iOS's format */
static int nand_program(int bus, int ce, uint32_t row, const uint8_t *buf, uint32_t len, int use_ecc)
{
    if (!allowed(bus, ce, row))
        return -1;
    uint32_t on = R(fmc[bus], FMC_ON), if_ctrl = R(fmc[bus], FMC_IF_CTRL);
    uint32_t cfg = R(fmi[bus], FMI_CONFIG), fmt = R(fmi[bus], FMI_PIO_CONFIG);
    uint32_t ecc8 = R(ecc[bus], 0x08);
    uint32_t w[256];
    int r = -1;

    W(fmc[bus], FMC_CE_CTRL, 1u << ce);
    clear_irqs(bus);
    W(fmc[bus], FMC_IF_CTRL, if_ctrl | 0x200000);
    write_cmd(bus, 0x80, 0x10, 1);
    W(fmc[bus], FMC_ADDR0, (row & 0xffff) << 16);   /* column 0 */
    W(fmc[bus], FMC_ADDR1, row >> 16 & 0xff);
    W(fmc[bus], FMC_ADDRNUM, 4);                    /* five cycles */
    W(fmc[bus], FMC_RW_CTRL, 9);
    if (wait_done(fmc[bus], FMC_STATUS, 9, 9))
        goto out;
    write_cmd(bus, 0x80, 0x10, 2);                  /* 10h staged for the confirm */

    if (!use_ecc) {
        for (uint32_t off = 0; off < len; off += 1024) {
            uint32_t n = len - off > 1024 ? 1024 : len - off;
            memset(w, 0, sizeof(w));
            memcpy(w, buf + off, n);
            n = (n + 3) & ~3u;
            if (pio_out(bus, 5, (n << 8 & 0x7fc00) | 1, w, n, 1) || wait_fmi_done(bus))
                goto out;
        }
    } else {
        W(ecc[bus], 0x08, 1u << 31 | ECC_BITS << 16 | (ECC_BITS + 1) << 8);
        W(fmi[bus], FMI_STATUS, 0xf);
        W(fmi[bus], FMI_CONFIG, ECC_BITS << 3 | 5);
        W(fmi[bus], FMI_PIO_CONFIG, SECTORS | 0x40000 | META_BYTES << 19 | META_BYTES << 25);
        /* The metadata FIFO takes a byte per write and goes with sector 0.
         * It has to be filled after the start and before the data: before
         * the start it is lost (the transfer never ends), after sector 0 or
         * at the end it is too late. */
        W(fmi[bus], FMI_CONTROL, 5);
        for (int i = 0; i < META_BYTES; i++)
            W(fmi[bus], 0x18, buf[PAGE_DATA + i]);
        for (int s = 0; s < SECTORS; s++) {
            memcpy(w, buf + s * 1024, 1024);
            if (pio_out(bus, 0, 0, w, 1024, 0)) {
                fprintf(stderr, "  (sector %d)\n", s);
                goto out;
            }
        }
        if (wait_fmi_done(bus))
            goto out;
    }

    W(fmc[bus], FMC_RW_CTRL, 2);                    /* 10h: program */
    if (wait_done(fmc[bus], FMC_STATUS, 2, 2))
        goto out;
    W(fmc[bus], FMC_RW_CTRL, 0);
    /* Empty the FIFO first: bytes left from the transfer would otherwise be
     * read as the status (seen: "fail" bytes and an early "ready" that let a
     * read-back start while the chip was still programming). */
    W(fmi[bus], FMI_CONTROL, 6);
    W(fmi[bus], FMI_STATUS, 0xf);
    int st = wait_ready(bus, 20000);
    if (st >= 0) {
        r = st & 1 ? 1 : 0;
        if (r)
            fprintf(stderr, "program FMI%d CE%d row 0x%06x: FAILED (status 0x%02x)\n",
                    bus, ce, row, st);
    }
out:
    W(fmc[bus], FMC_RW_CTRL, 0);
    W(fmi[bus], FMI_CONTROL, 6);
    W(fmi[bus], FMI_CONFIG, cfg);
    W(fmi[bus], FMI_PIO_CONFIG, fmt);
    W(ecc[bus], 0x08, ecc8);
    finish(bus, on, if_ctrl);
    return r;
}

#endif
