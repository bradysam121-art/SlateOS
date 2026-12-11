#!/usr/bin/env python3
"""The K94's firmware area (NAND blocks 0-21) from a raw boot-block backup.

    k94fw.py map BACKUPDIR OUTDIR

BACKUPDIR holds chipC-die0-blocks0-21.bin for C = 0..7 (k94prog's backup:
per page 4 bytes of status + the 8832 raw bytes).  Boot-page format: 3 x
(512 data + 53 BCH parity) per page, 1536 data bytes, the rest a filler.
The raw pages are uncorrected, but every chip holds the same copy of the
boot, nvrm and firm partitions, so a per-bit majority over the 8 chips
rebuilds them; the APTicket's Apple signature and its digests then prove
the result exact.

OUTDIR gets fwarea.bin (22 blocks x 128 pages x 1536 bytes, voted), every
img3 as NAME.img3, scab.der and votes.txt.  These are Apple's signed images
and this iPad's ticket: local only, never in git, never published.
Needs numpy and cryptography.
"""
import glob, hashlib, os, struct, sys

import numpy as np
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

REC, RAW, PPB, NBLK, CH, CHP, PD = 8836, 8832, 128, 22, 512, 565, 1536
CHIPS = range(8)
UNIT = 512                      # the firm partition's image granularity


def load(d, die=0):
    out = []
    for c in CHIPS:
        raw = open(os.path.join(d, f"chip{c}-die{die}-blocks0-21.bin"), "rb").read()
        if len(raw) != REC * PPB * NBLK:
            raise SystemExit(f"chip {c}: {len(raw)} bytes, not {REC * PPB * NBLK}")
        out.append([b"".join(raw[p * REC + 4 + i * CHP:p * REC + 4 + i * CHP + CH] for i in range(3))
                    for p in range(PPB * NBLK)])
    return out


def vote(copies):
    bits = np.unpackbits(np.frombuffer(b"".join(copies), dtype=np.uint8).reshape(len(copies), -1), axis=1)
    s = bits.sum(axis=0)
    res = np.packbits((s * 2 > len(copies)).astype(np.uint8)).tobytes()
    flipped = int((np.unpackbits(np.frombuffer(res, dtype=np.uint8))[None, :] != bits).sum())
    return res, flipped, int((s * 2 == len(copies)).sum())


def der_len(b, o):
    l = b[o + 1]
    if l & 0x80:
        n = l & 0x7f
        return 2 + n, int.from_bytes(b[o + 2:o + 2 + n], "big")
    return 2, l


def img3_tags(blob):
    nopack = struct.unpack_from("<I", blob, 8)[0]
    o, out = 20, []
    while o + 12 <= min(20 + nopack, len(blob)):
        m, tf, td = struct.unpack_from("<4sII", blob, o)
        if tf < 12:
            break
        out.append((m[::-1].decode("latin1"), blob[o + 12:o + 12 + td]))
        o += tf
    return out


def partitions(p0):
    """The ndrG header's table: 16-byte entries, name (reversed), first
    block, block count, flags; from the 'boot' entry on."""
    i = p0.find(b"toob")
    out = []
    while i >= 0 and i + 16 <= len(p0):
        name, first, count, flags = struct.unpack_from("<4sIII", p0, i)
        if not name.isalpha() or name == b"enon" or flags & 0x80000000:
            break
        out.append((name[::-1].decode(), first, count, flags))
        i += 16
    return out


def ticket(der):
    """(signed-by or None, {field: value}) of an APTicket."""
    hl, _ = der_len(der, 0)
    o = hl
    h, l = der_len(der, o); o += h + l                        # algorithm
    hb, lb = der_len(der, o); body = der[o:o + hb + lb]
    fields, p = {}, o + hb
    while p < o + hb + lb:
        t = der[p]
        if t & 0x1f == 0x1f:
            num, i = 0, p + 1
            while True:
                num = num << 7 | der[i] & 0x7f
                if not der[i] & 0x80:
                    break
                i += 1
            q = i + 1
        else:
            num, q = t & 0x1f, p + 1
        h2, l2 = der_len(der, q - 1)
        fields[num] = der[q - 1 + h2:q - 1 + h2 + l2]
        p = q - 1 + h2 + l2
    o += hb + lb
    hs, ls = der_len(der, o); sig = der[o + hs:o + hs + ls]; o += hs + ls
    hc, lc = der_len(der, o); q, signer = o + hc, None
    while q < o + hc + lc:
        h3, l3 = der_len(der, q)
        c = x509.load_der_x509_certificate(der[q:q + h3 + l3])
        try:
            c.public_key().verify(sig, body, padding.PKCS1v15(), hashes.SHA1())
            signer = c.subject.rfc4514_string()
        except Exception:
            pass
        q += h3 + l3
    return signer, fields


def cmd_map(src, out):
    os.makedirs(out, mode=0o700, exist_ok=True)
    chips = load(src)
    area, log = bytearray(), []
    for p in range(PPB * NBLK):
        v, flipped, tie = vote([chips[c][p] for c in CHIPS])
        area += v
        if flipped or tie:
            log.append(f"block {p // PPB:2d} page {p % PPB:3d}: {flipped} bits outvoted, {tie} ties")
    open(os.path.join(out, "fwarea.bin"), "wb").write(area)
    open(os.path.join(out, "votes.txt"), "w").write("\n".join(log) + "\n")

    print("partitions (ndrG, block 0 page 0):")
    parts = partitions(area[:PD])
    for name, first, count, flags in parts:
        span = "empty" if count in (0, 0xffffffff) else f"blocks {first}-{first + count - 1}"
        print(f"  {name:5} {span} (flags {flags})")
    firm = dict((n, f) for n, f, _, _ in parts).get("firm", 8)
    base = firm * PPB * PD
    magic, gran, _, first_unit, units = struct.unpack_from("<4sIIII", area, base)
    print(f"firm: {magic[::-1].decode()} granularity {gran}, images from unit {first_unit}, {units} units")

    images, u = [], first_unit
    while True:
        o = base + u * UNIT
        if area[o:o + 4] != b"3gmI":
            break
        full, _, sigarea, ident = struct.unpack_from("<III4s", area, o + 4)
        blob = bytes(area[o:o + full])
        name = ident[::-1].decode("latin1").strip()
        images.append((name, u, blob))
        u += (full + UNIT - 1) // UNIT
    end = u
    # the boot partition's LLB, at block 0 page 2
    o = 2 * PD
    if area[o:o + 4] == b"3gmI":
        full = struct.unpack_from("<I", area, o + 4)[0]
        images.insert(0, ("illb", None, bytes(area[o:o + full])))

    signer, fields = None, {}
    for name, _, blob in images:
        if name == "SCAB":
            der = dict(img3_tags(blob))["DATA"]
            open(os.path.join(out, "scab.der"), "wb").write(der)
            signer, fields = ticket(der)
    digests = {v: n for n, v in fields.items() if len(v) == 20}
    print("APTicket: " + (f"signed by {signer}" if signer else "SIGNATURE FAILS")
          + f", {len(digests)} digests, ECID field {'present' if 1 in fields else 'missing'}")
    for name, unit, blob in images:
        sigarea = struct.unpack_from("<I", blob, 12)[0]
        d = hashlib.sha1(blob[12:20 + sigarea]).digest()
        t = dict(img3_tags(blob))
        vers = t.get("VERS", b"")[4:].rstrip(b"\0").decode("latin1", "replace")
        if d in digests:
            proof = f"exact (ticket field {digests[d]})"
        elif "SHSH" in t:
            proof = "own SHSH (not checked: encrypted on NAND?)"
        else:
            proof = "-" if name == "SCAB" else "NOT IN TICKET"
        where = f"unit {unit:4d} (block {firm + unit * UNIT // (PPB * PD)} page {unit * UNIT % (PPB * PD) // PD:3d})" \
            if unit is not None else "block 0 page   2"
        print(f"  {name:5} {where}  {len(blob):7d} bytes  {vers:30} {proof}")
        open(os.path.join(out, f"{name}.img3"), "wb").write(blob)
    free = units - (end - first_unit)
    print(f"firm: images end at unit {end}; {free} units ({free * UNIT // 1024} KiB) free after them")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "map":
        cmd_map(sys.argv[2], sys.argv[3])
    else:
        sys.stderr.write(__doc__)
        sys.exit(2)
