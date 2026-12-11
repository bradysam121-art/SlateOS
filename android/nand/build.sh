#!/bin/sh
# The flash tools, static, for the tablet's Linux: android/nand/build.sh OUTDIR
# (the port's cross-compiler container; `sg docker -c` where the session
# needs it).  All three are built against a copy of the port's ppn.c whose
# waits do not count time the process spent off the CPU (k93late.h says why);
# k93recover's copy also has 2 as the asynchronous power state, the value the
# kernel driver sends (the header's 1 is "low power", and no tool of the
# port's uses it).  The port's own files are not changed.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:?usage: build.sh OUTDIR}"
mkdir -p "$OUT"
docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT":/src:ro -v "$OUT":/out cascadia-build bash -ec '
    CC="arm-linux-gnueabihf-gcc -static -O2 -Wall -D_FILE_OFFSET_BITS=64 -include /src/android/nand/k93late.h"
    N=/src/devices/a5/tools/nand
    T=$(mktemp -d)
    cp $N/ppn.c $N/ppn.h $T/
    sed -i "s/now_us() - t0 > \([0-9]*\)/k93_late(\&t0, \1)/" $T/ppn.c
    [ "$(grep -c "k93_late(&t0, " $T/ppn.c)" = 5 ] && ! grep -q "now_us() - t0" $T/ppn.c
    $CC -I $T -o /out/k93scan /src/android/nand/k93scan.c $T/ppn.c
    $CC -I $T -o /out/k93nand /src/android/nand/k93nand.c $T/ppn.c
    sed -i "s/^#define PPN_PS_ASYNC .*/#define PPN_PS_ASYNC            0x02/" $T/ppn.h
    grep -q "PPN_PS_ASYNC            0x02" $T/ppn.h
    $CC -I $T -o /out/k93recover /src/android/nand/k93recover.c $T/ppn.c
    # and the launcher'"'"'s helper that mounts an image file without caching the file itself
    arm-linux-gnueabihf-gcc -static -O2 -Wall -o /out/slate-loop /src/android/target/slate-loop.c
    # the K94'"'"'s raw NAND (no ppn.c: its own read-only opcode list)
    arm-linux-gnueabihf-gcc -static -O2 -Wall -o /out/k94raw /src/android/nand/k94raw.c
    arm-linux-gnueabihf-gcc -static -O2 -Wall -o /out/k94nand /src/android/nand/k94nand.c
    # the A5'"'"'s hardware AES (CDMA) for the UID-derived keys
    arm-linux-gnueabihf-gcc -static -O2 -Wall -o /out/k94aes /src/android/nand/k94aes.c
    # Data Protection: a file's contents with its own key
    arm-linux-gnueabihf-gcc -static -O2 -Wall -o /out/k94file /src/android/nand/k94file.c
    # the one tool that writes: erase and program, one named block at a time
    arm-linux-gnueabihf-gcc -static -O2 -Wall -o /out/k94prog /src/android/nand/k94prog.c
    # Linux's own read-write area in VSVFL's unused spares, served with iOS's partitions
    arm-linux-gnueabihf-gcc -static -O2 -Wall -o /out/k94area /src/android/nand/k94area.c
    rm -rf $T
'
ls -la "$OUT"/k93scan "$OUT"/k93nand "$OUT"/k93recover "$OUT"/slate-loop "$OUT"/k94raw "$OUT"/k94nand "$OUT"/k94aes "$OUT"/k94file "$OUT"/k94prog "$OUT"/k94area
