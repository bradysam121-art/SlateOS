#!/usr/bin/env python3
"""k94ftl.py -- the K94's raw NAND through Apple's VSVFL and YAFTL, read only.

Runs on the computer; pages come from the tablet through `k94raw batch` over
ssh (k94raw only reads), and are de-whitened here (k94white.py).  The layout
below is the K94's (K94.md has where each piece comes from):

  8 chips, 2 buses x CE0-3; Apple's chip index i = bus i % 2, CE i // 2
  (AppleIOPFMI::_fmiInitVirtToPhysMap).  2 dies a chip, 4152 blocks a die,
  128 pages a block; row = page | block-in-die << 7 | die << 20.

  VSVFL (vendor type 0x100014, 2 banks a chip): 16 banks; a virtual page vpn
  is bank vpn % 16, page (vpn // 16) % 128 of virtual block vpn // 2048; bank
  b is chip b % 8, and on that chip physical block 2 * vblock + b // 8 (the
  translation at 0x80ef7f88 in the 12H321 kernelcache).  Bad blocks: each
  chip's newest VFL context maps them to spares (parse_vfl_remap).

  User pages are AES-CBC under the FTL's fixed filesystem key with an IV from
  the logical page number (k94white.filesystem_key); right for the LwVM header
  and System, not for Data's files.

    k94ftl.py KERNELCACHE vpn VPN [COUNT]      de-whitened pages, summarised
    k94ftl.py KERNELCACHE cxt VBLOCK           the YAFTL context starting there
    k94ftl.py KERNELCACHE lpn CXT_VBLOCK LPN [COUNT] [OUT]
                                               logical pages (context only)
    k94ftl.py KERNELCACHE image CXT_VBLOCK PARTITION OUT
                                               a partition (e.g. System) as a
                                               sparse image, after replay
  CXT_VBLOCK is the virtual block holding the YAFTL contexts (1851 on the
  K94 tested).
"""
import os
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import k94white  # noqa: E402

HOST = os.environ.get('K94_HOST', 'root@10.55.0.2')
SSH = ['ssh', '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/tmp/k94-test-hosts',
       '-o', 'ConnectTimeout=10', HOST]
K94RAW = os.environ.get('K94RAW', '/tmp/k94raw')

CHIPS, BANKS_PER_CHIP, BANKS = 8, 2, 16
PAGES, BLOCKS_PER_DIE = 128, 4152
PAGES_PER_VBLOCK = PAGES * BANKS
REC = 4 + 8192 + 12


VFL_CXT_BLOCKS = (18, 19, 20, 21)    # physical blocks (die 0) on every chip
REMAP = {}                           # chip -> {bad physical block: replacement}


def vpn_to_phys(vpn):
    bank, vpage = vpn % BANKS, vpn // BANKS
    vblock, page = vpage // PAGES, vpage % PAGES
    chip = bank % CHIPS
    block = 2 * vblock + bank // CHIPS
    block = REMAP.get(chip, {}).get(block, block)
    die, blk = divmod(block, BLOCKS_PER_DIE)
    return chip % 2, chip // 2, page | blk << 7 | die << 20


def parse_vfl_remap(cxt):
    """A VSVFL context (layout of openiboot's vfl_vsvfl_context_t) -> {bad
    physical block: replacement}.  reserved_block_pool_map (u16 at 0x26) has
    a slot for each reserved virtual block, bank-in-chip slot // spare, virtual
    block pool_start + slot % spare; a slot holds the physical block it
    stands in for (0xfff0 free, 0xfffe the spare itself is bad)."""
    usable, start = struct.unpack_from('<2H', cxt, 0x696)
    spare = BLOCKS_PER_DIE - start
    pool = struct.unpack_from('<%dH' % (spare * BANKS_PER_CHIP), cxt, 0x26)
    out = {}
    for slot, bad in enumerate(pool):
        if bad in (0xfff0, 0xfffe, 0xffff):
            continue
        bank, i = divmod(slot, spare)
        if bad % BANKS_PER_CHIP != bank:
            sys.exit('VFL pool slot %d (bank %d) holds block %d' % (slot, bank, bad))
        out[bad] = BANKS_PER_CHIP * (start + i) + bank
    return out


class Page:
    def __init__(self, rec, row, key, table):
        self.cls, self.bits, self.uecc = chr(rec[0]), rec[1], rec[2]
        self.row = row
        raw, meta = rec[4:4 + 8192], rec[4 + 8192:4 + 8192 + 12]
        self.raw = raw
        if self.cls == 'D':
            self.data = k94white.dewhiten_data(key, row, raw)
            self.meta = k94white.dewhiten_meta(table, row, meta)
        else:
            self.data, self.meta = raw, meta
        self.lpn, self.usn, self.flags = struct.unpack_from('<IIH', self.meta)


class Flash:
    def __init__(self, kernelcache):
        self.key, self.table = k94white.load(kernelcache)
        self.fs_key = k94white.filesystem_key(kernelcache)
        self.load_vfl()

    def load_vfl(self):
        """The newest VSVFL context of each chip (highest usn_inc among the
        pages of blocks 18-21 whose metadata says VFL: bytes 8-9 = 00 80,
        version < 3) -> REMAP."""
        for chip in range(CHIPS):
            rows = [(chip % 2, chip // 2, b << 7 | p) for b in VFL_CXT_BLOCKS for p in range(PAGES)]
            best = None
            for p in self.read_rows(rows):
                if p.cls != 'D' or p.meta[8:10] != b'\x00\x80':
                    continue
                if struct.unpack_from('<I', p.data, 0x7f4)[0] >= 3:
                    continue
                usn = struct.unpack_from('<I', p.data, 0)[0]
                if best is None or usn > best[0]:
                    best = (usn, p.data)
            if best is None:
                sys.exit('chip %d: no VFL context in blocks %s' % (chip, VFL_CXT_BLOCKS))
            REMAP[chip] = parse_vfl_remap(best[1])

    def read_rows(self, rows):
        """rows: [(bus, ce, row)] -> [Page], one ssh session"""
        if not rows:
            return []
        inp = ''.join('%d %d %x\n' % r for r in rows).encode()
        out = subprocess.run(SSH + [K94RAW + ' batch'], input=inp, stdout=subprocess.PIPE,
                             check=True).stdout
        if len(out) != REC * len(rows):
            sys.exit('k94raw batch: %d bytes for %d pages' % (len(out), len(rows)))
        return [Page(out[i * REC:(i + 1) * REC], r[2], self.key, self.table)
                for i, r in enumerate(rows)]

    def read_vpns(self, vpns):
        return self.read_rows([vpn_to_phys(v) for v in vpns])


class YAFTL:
    """The logical-to-virtual map from the newest YAFTL context ("CX01").

    A context is consecutive virtual pages in one virtual block: a header
    (magic CX01; +0x08 total pages; +0x5c virtual blocks; +0x60 pages a
    virtual block), and among the pages after it the TOC: one 32-bit virtual
    page number per index page, 0xffffffff for none.  An index page holds 2048
    32-bit virtual page numbers, one per logical page.  Context and TOC
    position are as found on the K94 (pages 4 and 5 of the copy); pages
    written after the context: replay()."""

    TOC_OFFSET, TOC_PAGES = 4, 2

    def __init__(self, flash, cxt_vblock):
        self.flash = flash
        first = cxt_vblock * PAGES_PER_VBLOCK
        pages, vpn = [], first
        while vpn < first + PAGES_PER_VBLOCK:
            batch = flash.read_vpns(range(vpn, vpn + 64))
            pages += batch
            vpn += 64
            if any(p.cls == 'E' for p in batch):
                break
        heads = [i for i, p in enumerate(pages) if p.cls == 'D' and p.data[:4] == b'CX01']
        if not heads:
            sys.exit('no YAFTL context in virtual block %d' % cxt_vblock)
        h = max(heads, key=lambda i: pages[i].usn)
        self.header_vpn, self.usn = first + h, pages[h].usn
        hd = pages[h].data
        self.total_pages = struct.unpack_from('<I', hd, 8)[0]
        toc = b''.join(pages[h + self.TOC_OFFSET + i].data for i in range(self.TOC_PAGES))
        self.toc = struct.unpack('<%dI' % (len(toc) // 4), toc)
        self.vblocks = struct.unpack_from('<H', hd, 0x5c)[0]
        self.index_cache = {}
        self.newer = {}          # lpn -> (usn, vpn), pages written after the context

    def replay(self, log=print):
        """Pick up user pages written after the context: blocks whose first
        page is newer than it, and blocks still open at that time (last page
        erased or newer).  Within them, data pages (flags 0x1000) newer than
        the context override the index pages."""
        firsts = [vb * PAGES_PER_VBLOCK for vb in range(self.vblocks)]
        lasts = [f + PAGES_PER_VBLOCK - 1 for f in firsts]
        pf = self.flash.read_vpns(firsts)
        pl = self.flash.read_vpns(lasts)
        cand = [vb for vb in range(self.vblocks)
                if pf[vb].cls == 'D' and pf[vb].flags & 0x1000 and
                (pf[vb].usn > self.usn or pl[vb].cls == 'E' or
                 (pl[vb].cls == 'D' and pl[vb].usn > self.usn))]
        log('replay: %d virtual blocks to read' % len(cand))
        for vb in cand:
            first = vb * PAGES_PER_VBLOCK
            for at in range(0, PAGES_PER_VBLOCK, 256):
                ps = self.flash.read_vpns(range(first + at, first + at + 256))
                for i, p in enumerate(ps):
                    if (p.cls == 'D' and p.flags & 0x1000 and p.usn > self.usn and
                            p.lpn < self.total_pages and
                            p.usn >= self.newer.get(p.lpn, (0,))[0]):
                        self.newer[p.lpn] = (p.usn, first + at + i)
                if any(p.cls == 'E' for p in ps):
                    break
        log('replay: %d logical pages newer than the context' % len(self.newer))

    def lpn_to_vpn(self, lpns):
        """[lpn] -> [vpn or None]"""
        need = sorted({lpn // 2048 for lpn in lpns} - set(self.index_cache))
        need = [i for i in need if self.toc[i] != 0xffffffff]
        for i, p in zip(need, self.flash.read_vpns([self.toc[i] for i in need])):
            if p.cls != 'D':
                sys.exit('index page %d (vpn %d): %s' % (i, self.toc[i], p.cls))
            self.index_cache[i] = struct.unpack('<2048I', p.data)
        out = []
        for lpn in lpns:
            if lpn in self.newer:
                out.append(self.newer[lpn][1])
                continue
            idx = self.index_cache.get(lpn // 2048)
            v = idx[lpn % 2048] if idx else 0xffffffff
            out.append(None if v == 0xffffffff else v)
        return out

    def read_lpns(self, lpns):
        """[lpn] -> [8192 bytes] (zeros for unmapped logical pages).  User
        pages are under the FTL's fixed filesystem key (IV from the lpn), not
        the whitening: right for LwVM and System, not for Data's file contents."""
        vpns = self.lpn_to_vpn(lpns)
        mapped = [v for v in vpns if v is not None]
        got = dict(zip(mapped, self.flash.read_vpns(mapped)))
        out = []
        for lpn, v in zip(lpns, vpns):
            if v is None:
                out.append(bytes(8192))
                continue
            p = got[v]
            if p.cls != 'D' or p.lpn != lpn:
                sys.exit('lpn %d -> vpn %d: page %s, its metadata says lpn %d' % (lpn, v, p.cls, p.lpn))
            out.append(k94white.dewhiten_data(self.flash.fs_key, lpn, p.raw))
        return out


def lwvm(page0):
    """LwVM table from logical page 0 -> (chunk bytes, {name: (size, [disk chunk
    for each of the partition's chunks, in order], attributes)})"""
    if page0[:4] != bytes.fromhex('6a9088cf'):
        sys.exit('logical page 0 is not an LwVM header')
    media, = struct.unpack_from('<Q', page0, 0x20)
    n, = struct.unpack_from('<I', page0, 0x28)
    chunk = 1 << 20
    while media > chunk * 1024:
        chunk <<= 1
    cmap = struct.unpack_from('<1024H', page0, 0x800)
    parts = {}
    for i in range(n):
        r = page0[0x200 + i * 0x80:0x280 + i * 0x80]
        begin, end, attr = struct.unpack_from('<QQQ', r, 32)
        name = r[56:56 + 72].decode('utf-16le', 'replace').split('\0')[0]
        chunks = [c for _, c in sorted((v & 0xfff, c) for c, v in enumerate(cmap)
                                       if v not in (0xf000, 0xf3ff) and v >> 12 == i)]
        parts[name] = (end - begin, chunks, attr)
    return chunk, parts


def image(ftl, part, out, log=print):
    chunk, parts = lwvm(ftl.read_lpns([0])[0])
    if part not in parts:
        sys.exit('no partition %r (have %s)' % (part, ', '.join(parts)))
    size, chunks, attr = parts[part]
    per = chunk // 8192
    lpns = [c * per + i for c in chunks for i in range(per)][:(size + 8191) // 8192]
    log('%s: %.1f MiB in %d chunks of %d MiB, %d logical pages' % (
        part, size / 2**20, len(chunks), chunk >> 20, len(lpns)))
    mapped = 0
    with open(out, 'wb') as f:
        f.truncate(size)
        for at in range(0, len(lpns), 1024):
            group = lpns[at:at + 1024]
            vs = ftl.lpn_to_vpn(group)
            want = [(i, l) for i, (l, v) in enumerate(zip(group, vs)) if v is not None]
            datas = ftl.read_lpns([l for _, l in want])
            for (i, _), d in zip(want, datas):
                f.seek((at + i) * 8192)
                f.write(d[:max(0, min(8192, size - (at + i) * 8192))])
            mapped += len(want)
            if at % 16384 == 0:
                log('  %d / %d pages, %d mapped' % (at + len(group), len(lpns), mapped))
    log('wrote %s: %d of %d pages mapped' % (out, mapped, len(lpns)))


def summary(vpn, p):
    asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in p.data[:16])
    return '%8d %s row %06x %s%d lpn %08x usn %08x flags %04x  %s %s' % (
        vpn, '%d/%d' % vpn_to_phys(vpn)[:2], p.row, p.cls, p.bits, p.lpn, p.usn, p.flags,
        p.data[:16].hex(), asc)


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    fl = Flash(sys.argv[1])
    cmd, arg = sys.argv[2], int(sys.argv[3], 0)
    if cmd == 'vpn':
        n = int(sys.argv[4], 0) if len(sys.argv) > 4 else 1
        vpns = list(range(arg, arg + n))
        for v, p in zip(vpns, fl.read_vpns(vpns)):
            print(summary(v, p))
    elif cmd == 'cxt':
        vpns = list(range(arg * PAGES_PER_VBLOCK, arg * PAGES_PER_VBLOCK + 48))
        for v, p in zip(vpns, fl.read_vpns(vpns)):
            print(summary(v, p))
    elif cmd == 'lpn':
        # k94ftl.py KC lpn CXT_VBLOCK LPN [COUNT] [OUT]
        ftl = YAFTL(fl, arg)
        print('context usn %08x at vpn %d: %d logical pages' % (ftl.usn, ftl.header_vpn, ftl.total_pages))
        first = int(sys.argv[4], 0)
        n = int(sys.argv[5], 0) if len(sys.argv) > 5 else 1
        lpns = list(range(first, first + n))
        datas = ftl.read_lpns(lpns)
        for lpn, v, d in zip(lpns, ftl.lpn_to_vpn(lpns), datas):
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in d[:32])
            print('lpn %d -> vpn %s: %s %s' % (lpn, v, d[:32].hex(), asc))
        if len(sys.argv) > 6:
            open(sys.argv[6], 'wb').write(b''.join(datas))
    elif cmd == 'image' and len(sys.argv) == 6:
        # k94ftl.py KC image CXT_VBLOCK PARTITION OUT
        ftl = YAFTL(fl, arg)
        print('context usn %08x at vpn %d' % (ftl.usn, ftl.header_vpn))
        ftl.replay()
        image(ftl, sys.argv[4], sys.argv[5])
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
