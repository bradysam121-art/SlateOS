#!/usr/bin/env python3
"""Coverage-guided fuzzing of iBoot's NAND partition-table loader: the
`ndrG` table in boot block 0, page 0/1 of each CE, which iBoot (and LLB)
read before anything else on the flash.

    fuzz_ptab.py IBOOT FWAREA OUTDIR [--seconds N] [--check]

FWAREA is the voted boot area from `k94fw.py map` (fwarea.bin: 22 blocks x
128 pages x 1536 bytes; local only, never committed).  Page 0 is the seed.

iBoot's own code runs: the constructor 0x9ff0dbf4 builds the partition
object from a provider (0x32c bytes) whose helper slots hold iBoot's own
helpers (alloc, memcpy, memset, compare, properties, create/publish
partition: 0x9ff12be8...0x9ff12dac, as iBoot's caller 0x9ff129f0 sets them);
the loader at obj+4 (0x9ff0e41c) then reads and checks the table.  Only the
flash ops (slots 0xb8-0xbf, filled by the NAND driver) and the geometry are
Python: geometry from the K94 table itself (8 CEs, 8304 blocks, 128 pages,
8 KiB pages, 640 spare bytes).
"""
import os
import random
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ibootemu import Emu, DEV        # noqa: E402

CTOR, LOAD = 0x9ff0dbf4, 0x9ff0e41c
WIDTH, DEPTH = 0x9ff0f554, 0x9ff0f5f4      # CEs and blocks a partition spans
ISBAD, READ = 0x9ff0ee70, 0x9ff0eeb4       # object methods +0x10 and +0x28
BITIDX = 0x9ff10828                         # (part, ce, block) -> bit in the table's map
CODE = (0x9ff0dbf4, 0x9ff12f00)
PD, PAGES = 1536, 22 * 128
HELPERS = {0x2c0: 0x9ff12be9, 0x2c4: 0x9ff12bed, 0x2c8: 0x9ff12bf1, 0x2cc: 0x9ff12c05,
           0x2d0: 0x9ff12c11, 0x2d4: 0x9ff12c25, 0x2d8: 0x9ff12c39, 0x2dc: 0x9ff12c41,
           0x300: 0x9ff12cb9, 0x304: 0x9ff12cbd, 0x308: 0x9ff12cc1, 0x30c: 0x9ff12cc5,
           0x310: 0x9ff12cc9, 0x314: 0x9ff12ccd, 0x318: 0x9ff12cf9, 0x31c: 0x9ff12dad}
SLOT = DEV + 0x1100                  # flash op 0xb8 + i at SLOT + 0x10 * i
GEOM = {0x8: 8, 0xc: 0x2070, 0x10: 0x80, 0x14: 0x80, 0x18: 0x80, 0x1c: PD,
        0x20: 0x2000, 0x24: 0x280}


class Ptab:
    def __init__(self, iboot, area, probe=True):
        self.area = area
        self.probe = probe
        self.emu = e = Emu(iboot, cover=CODE)
        self.log = []
        for i in range(8):
            e.stub(SLOT + 0x10 * i, getattr(self, 'op_%x' % (0xb8 + i)))
        e.watch(0x9ff12ccc, self.on_create)
        # publish (slot 0xc6) starts the NVRAM / firmware / effaceable readers:
        # their own targets, so here it only records the call
        e.stub(0x9ff12cf8, self.on_publish)

    # ---- flash ops (slots 0xb8-0xbf); names follow what the callers do
    def op_b8(self, e):                       # read boot page (ctx, ce, page, buf, &blank)
        ctx, ce, page, buf, flag = e.args(5)
        self.log.append(('read', ce, page))
        if flag and e.check(flag, 1, True, 'read flag'):
            e.uc.mem_write(flag, b'\0')
        if page >= PAGES:
            return 0
        if e.check(buf, PD, True, 'boot page dst'):
            e.uc.mem_write(buf, self.disk[page * PD:(page + 1) * PD])
        return 1

    def _other(self, name, n):
        def op(e):
            self.log.append((name,) + tuple(e.args(n)[1:]))
            return 0
        return op

    def op_b9(self, e): return self._other('b9', 6)(e)
    def op_ba(self, e): return self._other('ba', 5)(e)
    def op_bb(self, e): return self._other('bb', 6)(e)
    def op_bc(self, e): return self._other('bc', 4)(e)

    def op_bd(self, e):                       # is block bad (ctx, ce, block)
        self.log.append(('bad?',) + tuple(e.args(3)[1:]))
        return 0

    def op_be(self, e):                       # substitutions (ctx, a, b, count)
        ctx, a, b, n = e.args(4)
        self.log.append(('subs', n))
        if n:
            e.check(a, 4 * n, False, 'subs a')
            e.check(b, 4 * n, False, 'subs b')
        return 1

    def op_bf(self, e):                       # write newborn table
        self.log.append(('WRITE-TABLE',) + tuple(e.args(4)[1:]))
        return 0

    def on_create(self, e):
        obj, entry, idx = e.args(3)
        name = bytes(e.uc.mem_read(entry, 4))[::-1] if e.find(entry) else b'????'
        self.log.append(('part', idx, name))

    def on_publish(self, e):
        self.log.append(('publish', e.args(2)[1]))
        return 1

    # ---- one run
    def run(self, page0):
        e = self.emu
        e.reset()
        self.log = []
        self.disk = page0 + page0 + self.area[2 * PD:]       # page 1 = same copy
        p = e.alloc(0x32c)
        prov = bytearray(0x32c)
        struct.pack_into('<I', prov, 0, p)
        for off, v in GEOM.items():
            struct.pack_into('<I', prov, off, v)
        for off, v in HELPERS.items():
            struct.pack_into('<I', prov, off, v)
        for i in range(8):
            struct.pack_into('<I', prov, 0x2e0 + 4 * i, (SLOT + 0x10 * i) | 1)
        e.uc.mem_write(p, bytes(prov))
        out = p + 0x320                     # iBoot's caller: the object lives in the provider
        r = e.call(CTOR, out, p)
        if e.stopped or r != 1:
            return 'ctor %s' % (e.stopped or r)
        obj, = struct.unpack('<I', e.read(out, 4))
        e.call(LOAD, obj)
        if e.stopped or not self.probe:
            return e.stopped or 'ok'
        # phase 2: the table also drives every later page access -- probe
        # each partition at the edges of the width and depth it declares
        # (in-range calls first: an out-of-range (ce, block) makes is-bad
        # index its bitmap with 0xffffffff before checking -- known read)
        buf, meta = e.alloc(0x2000), e.alloc(0x40)
        inside, outside = [], []
        for part in list(range(8)) + [0x20, 0x21]:
            w = e.call(WIDTH, obj, part) if part < 0x20 else 1
            d = e.call(DEPTH, obj, part) if part < 0x20 else 1
            if e.stopped:
                return e.stopped
            for ce in sorted({0, max(w, 1) - 1, w}):
                for blk in sorted({0, max(d, 1) - 1, d}):
                    ok = part < 0x20 and ce < w and blk < d
                    (inside if ok else outside).append((part, ce, blk))
        for part, ce, blk in inside + outside:
            self.log.append(('probe', part, ce, blk))
            e.call(READ, obj, part, ce, blk, stack_args=(0, buf, meta))
            # is-bad tests bit BITIDX(part, ce, block) of the table's 256-bit
            # map before any range check; the index is 0xffffffff for fsys
            # and past a partition's end (known over-read): skip those
            if e.call(BITIDX, obj, part, ce, blk, stack_args=(1,)) != 0xffffffff:
                e.call(ISBAD, obj, part, ce, blk)
            if e.stopped:
                return e.stopped
        return 'ok'


def mutate(rng, page):
    b = bytearray(page)
    hot = [(0, 0x20), (0x200, 0x230), (0x224, 0x250), (0x250, 0x35c), (0x35c, 0x3a8),
           (0x400, 0x600), (0, PD)]
    for _ in range(rng.randint(1, 6)):
        lo, hi = rng.choice(hot)
        o = rng.randrange(lo, hi)
        m = rng.randrange(5)
        if m == 0:
            b[o] ^= 1 << rng.randrange(8)
        elif m == 1:
            b[o] = rng.randrange(256)
        elif m in (2, 3):
            w = 2 if m == 2 else 4
            o = min(o & ~(w - 1), PD - w)
            v = rng.choice([0, 1, 2, 3, 7, 8, 9, 0x10, 0x1f, 0x20, 0x21, 0x3b, 0x3f, 0x40,
                            0x7f, 0x80, 0xff, 0x100, 0x101, 0x1ff, 0x600, 0x7fff, 0x8000,
                            0xffff, 0x2070, 0x2071, 0x7fffffff, 0x80000000, 0xffffffff,
                            rng.randrange(1 << 32)])
            b[o:o + w] = (v & ((1 << 8 * w) - 1)).to_bytes(w, 'little')
        else:
            s = rng.randrange(0, PD - 16)
            n = rng.randint(2, 16)
            b[o:o + n] = b[s:s + n]
            del b[PD:]
    return bytes(b)


def main():
    iboot, fwarea, outdir = sys.argv[1:4]
    secs = int(sys.argv[sys.argv.index('--seconds') + 1]) if '--seconds' in sys.argv else 60
    os.makedirs(outdir, exist_ok=True)
    area = open(fwarea, 'rb').read()
    t = Ptab(iboot, area)
    seed = area[:PD]
    end = t.run(seed)
    print('seed: %s, %d edges' % (end, len(t.emu.edges)))
    for x in t.log:
        print('   ', x)
    for f in t.emu.findings:
        print('    finding', f)
    if '--check' in sys.argv:
        return
    corpus, edges = [seed], set(t.emu.edges)
    rng = random.Random(int(time.time()))
    seen, runs, t0, ends = {}, 0, time.time(), {}
    log = open(os.path.join(outdir, 'findings-ptab.txt'), 'a')
    while time.time() - t0 < secs:
        m = mutate(rng, rng.choice(corpus))
        end = t.run(m)
        runs += 1
        k = end.split(' at ')[0].split(' (')[0]
        ends[k] = ends.get(k, 0) + 1
        new = t.emu.edges - edges
        if new:
            edges |= new
            corpus.append(m)
        events = {x[0] for x in t.log}
        if 'WRITE-TABLE' in events and ('WRITE-TABLE', 0) not in seen:
            seen[('WRITE-TABLE', 0)] = 1
            open(os.path.join(outdir, 'ptab-writes-table.bin'), 'wb').write(m)
            print('note: an input made iBoot try to write a new partition table', flush=True)
        for kind, pc, lr, msg in t.emu.findings:
            if (kind, pc) in seen:
                continue
            seen[(kind, pc)] = msg
            name = 'ptab-%s-%08x.bin' % (kind, pc)
            open(os.path.join(outdir, name), 'wb').write(m)
            line = '%s pc=%#x lr=%#x %s  [%s]' % (kind, pc, lr, msg, name)
            print(line, flush=True)
            log.write(line + '\n')
            log.flush()
    print('%d runs in %ds, corpus %d, %d edges, %d distinct findings (%d writes)' %
          (runs, time.time() - t0, len(corpus), len(edges), len(seen),
           sum(k[0] == 'W' for k in seen)))
    for k, v in sorted(ends.items(), key=lambda x: -x[1]):
        print('   end: %-50s %d' % (k, v))


if __name__ == '__main__':
    main()
