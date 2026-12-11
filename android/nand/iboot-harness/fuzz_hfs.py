#!/usr/bin/env python3
"""Coverage-guided fuzzing of iBoot's HFS+ reader (mount + path lookup +
file read: what loads the kernelcache and a boot-ramdisk).

    fuzz_hfs.py IBOOT OUTDIR [--seconds N] [--check]

--check only runs the seeds and verifies iBoot reads every file back
correctly (proves the harness).  Findings go to OUTDIR/finding-*.img with
a line in OUTDIR/findings.txt.  Reads past a block are listed ("R") but
are not memory corruption; "W" lines are the ones that matter.
"""
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hfsgen                    # noqa: E402
from ibootemu import Emu         # noqa: E402

MOUNT, READ = 0x9ff33790, 0x9ff33de0
HFS_CODE = (0x9ff33160, 0x9ff34b44)
MAXLEN = 0x20000

KC = 'System/Library/Caches/com.apple.kernelcaches/kernelcache'


def seeds():
    data = bytes(random.Random(1).randrange(256) for _ in range(30000))
    many = {'/d/f%03d' % i: b'x' * (i % 7 * 100 + 1) for i in range(60)}
    out = []
    for bs, ns, frag, sig, extra in [(4096, 4096, 1, b'HX', {}),
                                     (4096, 4096, 20, b'HX', {}),
                                     (512, 512, 30, b'H+', {}),
                                     (4096, 512, 3, b'HX', many),
                                     (512, 8192, 12, b'HX', many)]:
        files = {'/' + KC: data, '/boot/ramdisk': b'R' * 3000}
        files.update(extra)
        img, meta = hfsgen.build(files, bs, ns, frag, sig)
        out.append((img, meta, files))
    return out


def run(emu, img, files):
    emu.reset()
    emu.disk = img
    fs = emu.alloc(0x14)
    emu.uc.mem_write(fs, (0x30000000).to_bytes(4, 'little'))
    r = emu.call(MOUNT, fs)
    got = {}
    if emu.stopped or r != 0:
        return r, got
    for path in files:
        p = emu.cstr(path.lstrip('/').encode())
        dst = emu.alloc(MAXLEN)
        n = emu.call(READ, fs, p, dst, 0, stack_args=(0, MAXLEN))
        if emu.stopped:
            break
        if n < 0x80000000:
            got[path] = emu.read(dst, min(n, MAXLEN))
    return r, got


def mutate(rng, img, meta):
    b = bytearray(img)
    for _ in range(rng.randint(1, 6)):
        lo, hi = rng.choice(meta)
        o = rng.randrange(lo, hi)
        m = rng.randrange(6)
        if m == 0:
            b[o] ^= 1 << rng.randrange(8)
        elif m == 1:
            b[o] = rng.randrange(256)
        elif m in (2, 3):
            w = 2 if m == 2 else 4
            o &= ~(w - 1)
            v = rng.choice([0, 1, 2, 3, 4, 7, 8, 9, 0x7f, 0x80, 0xff, 0x100, 0x1ff, 0x200,
                            0x206, 0x3ff, 0x7fff, 0x8000, 0xffff, 0x7fffffff, 0x80000000,
                            0xffffffff, rng.randrange(1 << 32)])
            b[o:o + w] = (v & ((1 << 8 * w) - 1)).to_bytes(w, 'big')
        elif m == 4:                    # copy a chunk inside the metadata
            l2, h2 = rng.choice(meta)
            s = rng.randrange(l2, h2)
            n = rng.randint(2, 64)
            b[o:o + n] = b[s:s + n]
            del b[len(img):]
        else:                           # off-by-small arithmetic on a word
            o &= ~1
            v = int.from_bytes(b[o:o + 2], 'big') + rng.choice([-2, -1, 1, 2])
            b[o:o + 2] = (v & 0xffff).to_bytes(2, 'big')
    return bytes(b)


def main():
    iboot, outdir = sys.argv[1], sys.argv[2]
    secs = int(sys.argv[sys.argv.index('--seconds') + 1]) if '--seconds' in sys.argv else 60
    os.makedirs(outdir, exist_ok=True)
    emu = Emu(iboot, cover=HFS_CODE)
    corpus, total_edges = [], set()
    for i, (img, meta, files) in enumerate(seeds()):
        r, got = run(emu, img, files)
        ok = r == 0 and all(got.get(p) == d for p, d in files.items())
        print('seed %d: mount %#x, %d/%d files read back %s%s, %d edges' %
              (i, r, sum(got.get(p) == d for p, d in files.items()), len(files),
               'OK' if ok else 'WRONG', ' stopped: ' + emu.stopped if emu.stopped else '',
               len(emu.edges)))
        for f in emu.findings:
            print('   seed finding', f)
        total_edges |= emu.edges
        corpus.append((img, meta, files))
    if '--check' in sys.argv:
        return
    rng = random.Random(int(time.time()))
    seen, runs, t0 = {}, 0, time.time()
    log = open(os.path.join(outdir, 'findings.txt'), 'a')
    stops = {}
    while time.time() - t0 < secs:
        img, meta, files = rng.choice(corpus)
        m = mutate(rng, img, meta)
        run(emu, m, files)
        runs += 1
        new = emu.edges - total_edges
        if new:
            total_edges |= new
            corpus.append((m, meta, files))
        why = (emu.stopped or 'ok').split(' at ')[0].split(' (')[0]
        stops[why] = stops.get(why, 0) + 1
        for kind, pc, lr, msg in emu.findings:
            key = (kind, pc)
            if key in seen:
                continue
            seen[key] = msg
            name = 'finding-%s-%08x.img' % (kind, pc)
            open(os.path.join(outdir, name), 'wb').write(m)
            line = '%s pc=%#x lr=%#x %s  [%s]' % (kind, pc, lr, msg, name)
            print(line, flush=True)
            log.write(line + '\n')
            log.flush()
    print('%d runs in %ds, corpus %d, %d edges in HFS+ code, %d distinct findings (%d writes)' %
          (runs, time.time() - t0, len(corpus), len(total_edges), len(seen),
           sum(k == 'W' for k, _ in seen)))
    for k, v in sorted(stops.items(), key=lambda x: -x[1]):
        print('   end: %-50s %d' % (k, v))


if __name__ == '__main__':
    main()
