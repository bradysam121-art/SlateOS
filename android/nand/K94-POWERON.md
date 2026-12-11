# Unsigned code at power-on on the K94 (A5, S5L8940) -- research, 2026-12-08

Goal: our code running from power-on with no computer and no iOS in the way,
instead of today's chain (iOS 9.3.5 + untether -> `linux` -> kloader ->
patched iBEC -> Linux from System).

## Options found

| Route | Where it runs | Untethered? | Fits the K94 today? |
|---|---|---|---|
| checkm8 (boot ROM, CVE-2019-8900) | DFU, before LLB | no: host each boot; on A5 an Arduino + USB Host Shield or a Pi Pico (checkm8-a5) | no: needs a host every boot |
| iH8sn0w's A5 iBoot exploit (2012) | iBoot | claimed | never released |
| iOS 5 HFS heap overflow (p0sixninja) | iOS 5 iBoot | yes | needs iOS 5 SHSH blobs: none saved |
| De Rebus Antiquis (xerub), iOS 7 iBoot | iBoot HFS+ driver | yes (powdersn0w) | needs iOS 7.1.x SHSH blobs for this ECID: none saved |
| **DRA v6** (synackuk), iOS 6 iBoot | iBoot HFS+ driver | **yes** | **yes**: iOS 6.1.3 (10B329) OTA is still signed for iPad2,2 (api.ipsw.me, 2026-12-08), and synackuk's repo has a ready target `payloadGenerator/targets/iPad2,2/10B329` |

## DRA v6, how it works

- The bug: iBoot's HFS+ `ReadExtent()` recurses without bound when an
  Extents Overflow extent exceeds the extent density, so the stack runs down
  over the heap and DATA.  Fixed in iOS 8; present in the iOS 6 and 7 iBoots.
- Trigger: a crafted HFS+ image on iOS's System partition, reached through
  the NVRAM variable `boot-ramdisk` (the iPad2,2 target: `/a/b/c/disk.dmg`).
  iBoot opens it at every boot: persistent, no computer.
- The iPad2,2 payload (`payload.S`): resets SP, disables interrupts, turns
  iBoot's signature checks off, points the `fsboot` handler at the diags
  handler, and has that load the firmware-area image tagged `ibob` instead of
  `diag`; then `nettoyeur` restores iBoot's DATA and iBoot restarts.  So the
  signed 6.1.3 LLB + iBoot stay in place and run whatever `ibob` holds,
  unsigned.  powdersn0w / Legacy iOS Kit put the target iOS's iBoot there
  (any iOS up to 9.3.5 on the iPad 2).
- For Slate OS, `ibob` would be our own stage instead: the patched iBEC that
  loads /kernelcache from System (today's `upgrade` path), or a chooser that
  starts Linux or iOS.

## Costs and risks

- A full restore: Legacy iOS Kit builds a custom IPSW (signed 6.1.3 OTA
  bootchain, DRA ramdisk, the target iOS).  It wipes the NAND's user data:
  iOS's Data and, very likely, the Linux area (back both up; the area backup
  of 2026-12-08 is in ~/Backups/k94-area-2026-12-08).
- The Legacy iOS Kit wiki: iPad 2 cellular (this iPad2,2 is GSM) support is
  "experimental and may have very low success rates booting".
- Below iOS 9 targets need the Clear NVRAM step.
- Recovery if it fails: DFU is in the boot ROM and iOS 9.3.5 is still signed,
  so a normal restore to 9.3.5 always works (data lost, not the device).
- Development of our own `ibob` stage: synackuk worked with a UART cable
  (30-pin) and a bootchain exploit for debugging; for the iPad 2 we have
  kDFU, the 12H321 keys and the Unicorn-based iBEC tests already.

## Sources

- checkm8: https://theapplewiki.com/wiki/Checkm8_Exploit ,
  https://github.com/synackuk/checkm8-a5
- iH8sn0w 2012: https://www.iclarified.com/38017/ih8sn0w-discovers-iboot-exploit-making-a5x-devices-jailbreakable-for-life
- DRA write-up: https://xerub.github.io/ios/iboot/2018/05/10/de-rebus-antiquis.html
- DRA v6: https://github.com/synackuk/De-Rebus-Antiquis-v6 (GPL-3.0),
  https://github.com/LukeZGD/Legacy-iOS-Kit/wiki/DRA-v6
- powdersn0w: https://github.com/LukeZGD/Legacy-iOS-Kit/wiki/powdersn0w
- Signing status: https://api.ipsw.me/v4/device/iPad2,2?type=ota

## Our own tools instead of a restore (2026-12-08)

- Signing our own LLB/iBoot is out: the boot ROM checks LLB's RSA signature
  against Apple's root and this ECID's ticket, LLB checks iBoot the same
  way; keys we hold only decrypt.  A NAND write of an unsigned LLB ends in
  DFU.
- The firmware area is plain img3s in blocks 0-21 (raw backup
  ~/Backups/k94-nand-2026-12-08, chip0 die0): `illb` (LLB), `cert`, `SCAB`,
  `ibot` (iBoot-2817.60.2 = 9.3.5), `chg0/1`, `bat0/1/F`, `logo`, `recm`,
  `dtre`, `glyP`.  k94prog can write these blocks.
- So DRA v6 might be installed without a restore: a personalized 6.1.3 OTA
  ticket (still signed), the 6.1.3 LLB + iBoot and an `ibob` image written
  into the firmware area, DRA's trigger on System, `boot-ramdisk` set -- iOS
  9.3.5, its data and the Linux area kept.  Not done by anyone publicly this
  way; an inference.  A wrong write = DFU = restore (wipe), unless a pwned
  DFU (checkm8-a5 on a Pi Pico) lets us rewrite the boot blocks from backup.
- Our own iBoot bug (8.4.1 / 9.3.5 / 6.1.3 bootchains are signed): reachable
  surfaces at power-on are HFS+ on System, img3 parsing before the signature
  check, NVRAM, logos.  Unicorn harness (tests/test-pcless-ibec.py) could
  fuzz them.  Weeks to months, no guarantee.

## The firmware area, mapped (offline, 2026-12-08)

`k94fw.py map BACKUPDIR OUTDIR` rebuilds blocks 0-21 from the raw backup
(~/Backups/k94-nand-2026-12-08).  The raw pages are uncorrected (85-197 bit
errors per chip in LLB alone), but all 8 chips hold the same copy of boot,
nvrm and firm, and the per-bit majority over them is exact: the APTicket's
Apple signature verifies, and every firm image's SHA-1 over bytes
[12, 20 + sigCheckArea) equals the ticket's digest for it.  The output is
Apple's signed images and this iPad's ticket: local only.

Boot-page format: 3 x (512 data + 53 BCH parity) = 1536 data bytes per page,
the rest of the 8832-byte raw page a 00/ff filler.

Block 0 page 0 (`ndrG`, repeated in page 1) holds the partition table at
0x40f, 16-byte entries (reversed name, first block, block count, flags):

| partition | blocks | contents |
|---|---|---|
| boot | 0 | ndrG header (pages 0-1), LLB img3 from page 2 (101 pages) |
| plog | 1 | 16 pages; on chip 7 the Effaceable storage |
| nvrm | 2-7 | NVRAM, copies in 2, 3, 6, 7 (4, 5 bad); CHRP format, `common` partition (auto-boot, boot-args, backlight-level, ...); the copy with the highest generation (header word 0) is current |
| firm | 8-15 | `IMG2` directory (page 0), then img3s back to back in 512-byte units |
| fsys | 16-8303 | the FTL (VFL contexts in 18-21) |
| scfg, diag, fbbt | empty | |

firm (IMG2: granularity 512, images from unit 3, 3069 units):

| image | unit | block/page | bytes | proof |
|---|---|---|---|---|
| SCAB (APTicket) | 3 | 8/1 | 3072 | Apple signature (H4P-Darwin-Prod-CEPO1-Ticket-DataCenter) |
| ibot (iBoot-2817.60.2) | 9 | 8/3 | 296448 | ticket field 7 |
| chg1 | 588 | 9/68 | 15360 | field 79 |
| bat0 | 618 | 9/78 | 30720 | field 14 |
| batF | 678 | 9/98 | 29184 | field 80 |
| logo | 735 | 9/117 | 6144 | field 23 |
| recm | 747 | 9/121 | 39936 | field 16 |
| dtre | 825 | 10/19 | 84480 | field 24 |
| chg0 | 990 | 10/74 | 3072 | field 78 |
| bat1 | 996 | 10/76 | 3072 | field 15 |
| glyP | 1002 | 10/78 | 4608 | field 13 |

The chain ends at unit 1011 (block 10 page 81); 2061 units (1030 KiB) are
erased after it -- room for an `ibob` image (an iBoot is ~290 KiB) appended
to the chain.  LLB (boot partition) is personalized by its own ECID + SHSH
tags; that SHSH does not verify as plain RSA with its CERT, so on NAND it is
probably stored encrypted (recalled: the 0x837 key -- not verified).  All 8
copies agree on it bit for bit.

Still to learn before any write: how iBoot finds images (the IMG2 header's
other words, e.g. +0x30), whether the 6.1.3 LLB/iBoot expect the same
layout, and the boot-page write path (k94prog writes the normal format;
boot pages need FMI_CONFIG 0xf0 and the 3 x 512 layout).

## Our own bug: the attack surface of the installed bootchain (started 2026-12-08)

Target: the bootchain already on the iPad (iOS 9.3.5, iBoot-2817.60.2) -- a
bug there needs no new ticket and no restore.  LLB and iBoot were taken from
the voted firmware area and decrypted with the published 13G36 keys; LLB
runs at 0x34000000 (SRAM), iBoot at 0x9ff00000.  Ghidra headless (ARM v7 LE)
exports their C and strings into ~/dev/k94-iboot-re (local only: Apple code,
never committed; Ghidra refuses project paths with a '.' element).
iBoot has stack canaries (__stack_chk_guard at 0x9ff47468): plain stack
overflows need a leak or, like DRA, a recursion that runs past them.

Parsers that run at power-on on data our NAND writer (or root on iOS)
controls, iBoot addresses:

| input | where | status |
|---|---|---|
| NVRAM banks (nvrm, CHRP) | load 0x9ff3716c, vars 0x9ff32f74 | read: header and data checksums, partition lengths bounded, name/value copies bounded (64/256); only an over-read of an unterminated value -- no write.  Not a way in |
| `boot-ramdisk` -> HFS+ on System | 0x9ff00bb0 (still present in 9.3.5) | DRA's path; its recursion was fixed in iOS 8 -- HFS+ B-tree code to audit next |
| NAND partition table (ndrG, block 0 pages 0-1) | 0x9ff0e41c, 0x9ff10008, 0x9ff115d8 (and LLB's copy) | to audit; parsed by LLB too, i.e. earliest |
| firm images (IMG2 chain, img3 tags before the signature) | 0x9ff00860, image3 0x9ff17dfc, 0x9ff1ffc0 | to audit |
| APTicket DER (before its signature check) | `ticket`, root-ticket-hash 0x9ff187b0 | to audit |
| Effaceable (plog) | 0x9ff21e0c, 0x9ff22210 (generation, version, checksum) | to audit |
| FTL: VFL contexts, yaFTL index blocks | 0x9ff274c8 (restoreIndexBlock), VFL init | to audit; big, old, and fed entirely from NAND |

Next: a Unicorn harness per parser (as tests/test-pcless-ibec.py does for
iBEC) to run iBoot's own code on crafted inputs, starting with the
partition table and HFS+.

### HFS+ under emulation (2026-12-08)

`iboot-harness/` runs iBoot's own HFS+ code under Unicorn (inside the
cascadia-build image): `hfsgen.py` builds valid HFSX volumes (fsck clean in
the extents and catalog trees: multi-level catalogs, files in 30 extents
with overflow records), `ibootemu.py` loads the locally decrypted iBoot and
replaces only malloc/free/panic/printf/locks and the block device read,
with a heap that checks every access byte-exact, and `fuzz_hfs.py` mounts
(0x9ff33790) and reads files by path (0x9ff33de0) -- the kernelcache and
`boot-ramdisk` path.  The iBoot image is never in git.

Verified: all five seed volumes mount and every file reads back byte for
byte through iBoot's code.  Static reading first: ReadExtent (0x9ff3395c)
panics when the extents file needs its own overflow records (DRA's
recursion, closed); the B-tree search (0x9ff342a8) is a loop whose node
height must fall by one per level; catalog keys are bounds-checked;
leaf-record copies are at most 0x108 bytes into 0x200 buffers; the path
walker stops at depth 0x30 and 255-byte components.

Fuzzing, 10 minutes: 7,095 mutated volumes, 394 edges in the HFS+ code,
no write outside a block.  One finding, predicted by the reading: a 1-byte
heap over-read in the record-offset helper (0x9ff34682) when a record
starts at a node's last byte -- not usable.  One input ran past 5 M
instructions (a slow loop: at worst a hang, not code execution).

Conclusion: the HFS+ path is not where our bug is.  Next targets with the
same harness: the NAND partition table (needs a fake NAND driver vtable at
fs+0x44: page read 0xb8, partition callbacks 0xc0-0xc5), img3 tag parsing
before the signature check, the APTicket DER parser, and effaceable.

### Emulator fix, HFS+ rerun (2026-12-08)

The first harness checked heap accesses with Unicorn memory hooks.  In
Unicorn 2.1.4 a hooked load inside a Thumb IT block leaves stale IT state,
so the instructions after the block run as conditional and get skipped
(seen in the partition constructor: `ldr r3, [r5, #0x2c8]` never ran).
`ibootemu.py` now has no per-access hooks: every block ends flush against
an unmapped guard page (one before it too), alignment slack after the end
carries a canary checked after each call and on free, freed blocks are
unmapped, iBoot's code is mapped read-only.

HFS+ rerun on the fixed emulator, 10 minutes: 16,854 volumes, 405 edges,
no write out of bounds; the same 1-byte over-read (0x9ff34682); 385 inputs
end in iBoot's own panics (e.g. the extents-file recursion check).  The
first run's conclusion holds.

### The NAND partition table under emulation (2026-12-08)

`fuzz_ptab.py` runs iBoot's partition code as iBoot's caller (0x9ff129f0)
sets it up: a 0x32c-byte provider holding iBoot's own helpers (alloc,
memcpy, memset, compare, properties, create partition), the constructor
0x9ff0dbf4 (the object lives at provider+0x320), then the loader at obj+4
(0x9ff0e41c).  Only the NAND driver's slots 0xb8-0xbf and the geometry are
Python; the geometry is the K94's own as its table records it (8 CEs, 8304
blocks per CE, 128 pages, 8 KiB pages, 640 spare bytes).  Publishing a
partition (slot 0xc6) starts the NVRAM / firmware / effaceable readers;
here it is recorded only (those are their own targets).  A second phase
calls read-page and is-bad on every partition at the edges of the width
and depth it declares.

Verified with the iPad's real table (voted from the backup, local only):
iBoot reads it from CE 0 page 0, creates boot, plog, nvrm, firm, fsys,
scfg, diag, fbbt, hands the 20 substitution entries to the driver and
publishes every partition -- the same as on the iPad.

Fuzzing, load only, 10 minutes: 148,374 tables, 609 edges, nothing out of
bounds; 3 tables panic by design (substitution count 0 -> malloc(0)).  With
the probe phase, 10 minutes: 706 runs (each load asks is-bad for all
66,432 blocks), 793 edges, no write.

Found (read only): is-bad (0x9ff1113c) tests bit BITIDX(part, ce, block)
(0x9ff10828) of a 256-bit map in the table, at `table + 0x22e +
(idx >> 5) * 4`, before it checks the range.  BITIDX covers only the
small partitions (boot 0-7, plog 8-15, nvrm 16-63, firm 64-127 on this
iPad); for fsys and past a partition's end it is 0xffffffff, a read
~512 MiB past the table.  With a crafted table the index (so the address)
follows the table's sizes: reads from a few KiB to hundreds of MiB away
(pc 0x9ff1117a).  It reads one bit: at most a wrong bad-block answer or a
crash, no write.

Conclusion so far: neither HFS+ nor the partition table gives a write.
Next: the readers publishing starts (NVRAM was read statically; effaceable
0x9ff21e0c / 0x9ff22210 and the firmware images), img3 tag parsing before
the signature check, and the APTicket DER parser.
