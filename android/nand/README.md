# The iPad 2's flash, read from Linux

Tools for the standalone-storage work.  **They only read.**  The flash
commands go through the port's `devices/a5/tools/nand/ppn.c`, unchanged,
whose list of opcodes has no program and no erase on it.  What was found
with them: `STORAGE_ARCHITECTURE.md` section 9.

| file | where it runs | what it does |
|---|---|---|
| `k93nand.c` | tablet | iOS's partitions as read-only block devices (`/dev/nbd4`..): mounts the translation layer's map in 6 s from its tables of contents, parses LwVM, serves NBD.  Every page is checked against its own record before it is handed on |
| `k93scan.c` | tablet | the survey tool: the 16 metadata bytes of every page (13 minutes for the whole flash), single pages, pages by list |
| `k93recover.c` | tablet | brings both packages back after a general error (below) |
| `k93map.py` | computer | from a full scan: the map (the newest copy of each logical block wins), a summary, the request list for one partition |
| `k93fastmap.py` | computer | checks the quick mount's rule against a full scan |
| `k93image.py` | computer | checks a full image of the flash: size, status bytes, tables of contents, partitions, a second read |
| `k93ftl.py` | computer | the translation layer's own structures in a full image: erased groups, the rules of user groups, context copies (STORAGE_ARCHITECTURE.md section 10) |
| `k93lwvm.py` | computer | iOS's partition table from logical block 0 |
| `k93meta.py` | computer | decodes a few scan records |
| `k94raw.c` | tablet | the K94's **raw** NAND (not PPN): chip IDs, raw pages, pages through the FMI's BCH engine with metadata and per-sector ECC results.  Its own read-only opcode list; `K94.md` has the format |
| `k94white.py` | computer | undoes the K94's data and metadata whitening on `k94raw ecc` pages (constants read from the 12H321 kernelcache, not stored here) |
| `k94ftl.py` | computer | reads through the K94's VSVFL and YAFTL (`vpn`, `cxt`, `lpn`, `image PARTITION`); fetches pages with `k94raw batch` over ssh |
| `k94nand.c` | tablet | the K94's iOS partitions as read-only NBD devices (`parts`, `read`, `serve`): VSVFL, YAFTL, LwVM and the AES on the tablet.  Needs `/tmp/k94keys` from `k94white.py --keys` (RAM only, never git); Data also `/tmp/k94datakey` from `k94aes` |
| `k94area.c` | tablet | **Linux's own storage**: a log-structured FTL on the VSVFL spare-pool blocks iOS has not used (2,602 MiB), served read-write over NBD next to iOS's partitions (read-only), whole or as volumes (`area:NAME=SIZE`), with TRIM; `plan`, `format`, `stat`, `serve`; Android's store on a K94 (`slate-android area-install`) |
| `k94write.h` | tablet | the erase and program sequences (shared by k94prog and k94area) |
| `k94prog.c` | tablet | **writes**: block erase, raw and ECC page program (the IOP firmware's sequences, by PIO); one block at a time, named in `K94PROG_ALLOW`, never blocks 0-21 or the special blocks; `test` runs a whole erase/program/verify cycle |
| `k94file.c` | tablet | a Data file's contents under Data Protection (its `cprotect` key, unwrapped with the class key; blocks read from k94nand's `Data:raw`), `keybag` (class keys from `systembag.kb`), `census`, `check` (binary-plist soundness) |
| `k94crypt.h` | tablet | the software AES-128/256, CBC, the IOP's IV, RFC 3394 unwrap and SHA-1 that `k94nand` and `k94file` share |
| `k94aes.c` | tablet | the A5's hardware AES (behind the CDMA) from userspace: the UID-derived keys, the effaceable lockers, Data's media key -- all kept in the tablet's RAM, never printed |
| `build.sh` | computer | builds the tablet tools, static, with the port's cross-compiler container |

    sg docker -c "android/nand/build.sh /mnt/development/SlateAndroid/nand-tools"
    ssh root@10.55.0.2 'cat > /tmp/k93nand && chmod 755 /tmp/k93nand' < .../k93nand

    # on the tablet's Linux (not inside Android):
    (setsid nohup /tmp/k93nand serve -n 4 System > /tmp/k93nand.log 2>&1 </dev/null &)
    mount -t hfsplus -o ro /dev/nbd4 /mnt/ios

    # the K94 (raw NAND): the constants first, from the computer, to RAM
    python3 android/nand/k94white.py --keys .../kernelcache.12H321.macho k94keys
    ssh root@10.55.0.2 'umask 077; cat > /tmp/k94keys' < k94keys
    ssh root@10.55.0.2 'cat > /tmp/k94nand && chmod 755 /tmp/k94nand' < .../k94nand
    # on the tablet:
    (setsid nohup /tmp/k94nand serve -n 4 System > /tmp/k94nand.log 2>&1 </dev/null &)
    mount -t hfsplus -o ro /dev/nbd4 /mnt/ios
    # Data as well: the device keys from the hardware AES (UID), then the
    # effaceable lockers (two copies of the page) and Data's key -- before serve
    /tmp/k94aes uid
    /tmp/k94raw page 1 3 0x90 /tmp/eff1; /tmp/k94raw page 1 3 0xef /tmp/eff2
    /tmp/k94aes eff /tmp/eff1 /tmp/eff2
    /tmp/k94nand read -r 327680 > /tmp/datap0; /tmp/k94aes emftest /tmp/datap0
    (K94NAND_PIDFILE=/tmp/k94nand.pid setsid nohup /tmp/k94nand serve -n 4 System Data Data:raw > /tmp/k94nand.log 2>&1 </dev/null &)
    mount -t hfsplus -o ro /dev/nbd5 /mnt/iosdata
    # file contents (class D now; A/B/C need the passcode): class keys, then a file
    umask 077; /tmp/k94file /dev/nbd6 /mnt/iosdata/keybags/systembag.kb /tmp/k94systembag
    /tmp/k94file keybag /tmp/k94systembag
    /tmp/k94file /dev/nbd6 /mnt/iosdata/PATH/TO/FILE /tmp/OUT
    # stopping: umount first, then TERM, and wait for the process to go
    ...
    umount /mnt/ios; kill -TERM <pid of the first k93nand>     # and wait for it

`/dev/nbd0` and `/dev/nbd1` are Android's store; `k93nand` refuses a
device that is connected.

## Rules, each learned on this iPad

- **Never kill a reader in the middle of its work** (`kill -9`, or a
  `timeout` that kills it).  A page read is several commands; a package
  left half way answers everything afterwards with a general error (status
  0x51 / 0x55).  The tools catch TERM, INT and HUP and stop between pages.
  A `timeout` around `ssh` kills only ssh: the tool goes on running on the
  tablet -- look with `ps` before starting another.
- **After a general error: `k93recover`**, both packages at once.  A reset
  of one package puts the other back in low power, where page reads fail
  with a general error again; so both are reset first and only then is
  either's power state set.  A reboot through iOS clears it too.  The
  flash's contents are not involved.
- **Not the port's `nandctl dump` or `iosnand` on this flash**: they have
  the iPad mini's geometry built in (16 KiB pages, 1064 blocks).
  `nandctl readid`, `params`, `ppninfo`, `regs`, `getfeat` and
  `page ... 8224` are fine.
- **Dumps stay out of git**: they are the owner's iOS (Apple's files, and
  the owner's).  `/mnt/development/SlateAndroid/ipad-runs/`.
