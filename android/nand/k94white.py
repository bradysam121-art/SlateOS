#!/usr/bin/env python3
"""k94white.py -- undo the whitening on pages read from the K94's raw NAND.

iOS whitens what it writes to raw NAND, in two independent ways (K94.md):

  data      AES-128-CBC over the whole 8 KiB page, done by the flash IOP's DMA
            ("Homogenize", option 0x80 in AppleIOPFMI): a fixed key in the IOP
            firmware, and an IV made from the page number -- four rounds of
            x = x >> 1 ^ (x & 1 ? 0x80000061 : 0), the four results the IV's
            words (IOP firmware, the callback at 0x3e98).
  metadata  the first 12 bytes XORed word by word with table[(page + i) & 0xff]
            (AppleIOPFMI::_fmiPerformIOSingle), the table from an LCG run in
            AppleIOPFMI::start: x = seed; 256 times { 763 times x = x *
            0x19660d + 0x3c6ef35f; entry = x }.

"page" is the row within the chip (k94raw's ROW).  Neither needs anything from
the device: it is not encryption.

User pages (YAFTL logical pages) are not whitened but AES-CBC'd by the IOP
with a key the FTL passes in: for the partition table and System a second
fixed key in AppleNANDLegacyFTL (filesystem_key), IV from the logical page
number; Data's files have per-file keys instead.

The key and the seed are Apple's, so they are not in this file: they are read
from the iOS 8.4.1 (12H321) kernelcache the port already decrypts for the K94
(build/firmware/kernelcache.12H321.macho), at offsets checked against its hash.

    k94white.py --keys KERNELCACHE OUT
        writes the constants k94nand reads (1056 bytes) to OUT, mode 0600:
        for the tablet's /tmp, never for git.
    k94white.py KERNELCACHE PAGE FILE [OUT]
        FILE: `k94raw ecc` output (8192 data + 12 metadata bytes).  Prints the
        de-whitened metadata; with OUT, writes the de-whitened data there.
"""
import hashlib
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KERNELCACHE_SHA256 = 'ae059b6a73d23de527a9a45ceee1c45169056e107b8e09715486a4ac332f0d19'
# file offsets in that kernelcache (prelinked kexts; K94.md says how they were found)
IOP_FW = 0xbe6000 + 0x2000          # the IOP kext's fwFirmwareImage section
IOP_KEY_PTR = 0x26ac                # literal: address of the 16-byte key in the image
IOPFMI = 0xa6d000                   # AppleIOPFMI's Mach-O header
IOPFMI_SEED_VA = 0x80ab7078         # literal: the LCG seed (in __TEXT)

LCG_A, LCG_C, LCG_STEPS = 0x0019660d, 0x3c6ef35f, 0x2fb
IV_POLY = 0x80000061


def load(path):
    kc = open(path, 'rb').read()
    if hashlib.sha256(kc).hexdigest() != KERNELCACHE_SHA256:
        sys.exit('%s: not the 12H321 kernelcache these offsets are for' % path)
    key_off = IOP_FW + struct.unpack_from('<I', kc, IOP_FW + IOP_KEY_PTR)[0]
    key = kc[key_off:key_off + 16]          # four little-endian words
    text_va, text_off = None, None
    ncmds = struct.unpack_from('<I', kc, IOPFMI + 16)[0]
    p = IOPFMI + 28
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<2I', kc, p)
        if cmd == 1 and kc[p + 8:p + 24].rstrip(b'\0') == b'__TEXT':
            text_va = struct.unpack_from('<I', kc, p + 24)[0]
            text_off = IOPFMI + struct.unpack_from('<I', kc, p + 32)[0]
        p += size
    seed = struct.unpack_from('<I', kc, text_off + IOPFMI_SEED_VA - text_va)[0]
    x, table = seed, []
    for _ in range(256):
        for _ in range(LCG_STEPS):
            x = (x * LCG_A + LCG_C) & 0xffffffff
        table.append(x)
    return key, table


FTL_FS_KEY = 0xeab000 + 0x22520     # AppleNANDLegacyFTL __DATA (VA 0x80f15520): 16 bytes


def filesystem_key(path):
    """The fixed key iOS's FTL gives the IOP (option 0x40, UseAES) for logical
    pages that carry no key of their own -- the partition table and System.
    Same CBC and IV function as the whitening, but the IV is made from the
    *logical* page number."""
    kc = open(path, 'rb').read()
    if hashlib.sha256(kc).hexdigest() != KERNELCACHE_SHA256:
        sys.exit('%s: not the 12H321 kernelcache these offsets are for' % path)
    return kc[FTL_FS_KEY:FTL_FS_KEY + 16]


def data_iv(page):
    words, x = [], page
    for _ in range(4):
        x = (x >> 1) ^ (IV_POLY if x & 1 else 0)
        words.append(x)
    return struct.pack('<4I', *words)


def dewhiten_data(key, page, data):
    d = Cipher(algorithms.AES(key), modes.CBC(data_iv(page))).decryptor()
    return d.update(data) + d.finalize()


def dewhiten_meta(table, page, meta):
    m = bytearray(meta[:12].ljust(12, b'\0'))
    for i in range(3):
        w = struct.unpack_from('<I', m, 4 * i)[0] ^ table[(page + i) & 0xff]
        struct.pack_into('<I', m, 4 * i, w)
    return bytes(m)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == '--keys':
        # the constants k94nand needs, for the tablet's /tmp (RAM) only:
        # whitening key, filesystem key, the 256 metadata words (LE)
        key, table = load(sys.argv[2])
        blob = key + filesystem_key(sys.argv[2]) + struct.pack('<256I', *table)
        fd = os.open(sys.argv[3], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, blob)
        os.close(fd)
        return
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    key, table = load(sys.argv[1])
    page = int(sys.argv[2], 0)
    raw = open(sys.argv[3], 'rb').read()
    if len(raw) < 8192 + 10:
        sys.exit('%s: expected 8192 data + metadata bytes (k94raw ecc)' % sys.argv[3])
    meta = dewhiten_meta(table, page, raw[8192:8204])
    lpn, usn, flags = struct.unpack_from('<IIH', meta)
    print('page 0x%06x metadata %s  (lpn 0x%08x usn 0x%08x flags 0x%04x)'
          % (page, meta[:10].hex(' '), lpn, usn, flags))
    if len(sys.argv) > 4:
        out = dewhiten_data(key, page, raw[:8192])
        open(sys.argv[4], 'wb').write(out)
        print('data: %d of 8192 bytes 00 or ff' % (out.count(0) + out.count(0xff)))


if __name__ == '__main__':
    main()
