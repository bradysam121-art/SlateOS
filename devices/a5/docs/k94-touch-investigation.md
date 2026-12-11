K94 touch digitizer investigation — 2026-12-07
================================================

Hardware: iPad2,2 (K94AP), Z2F13,2 digitizer over SPI1
Firmware version at 0x10008ffc: 0x5a02002a
Firmware SHA256: 71bf5e8266db64f83ae61d1e97d200604937f54ea72941b8ffdb54c124081190
  (identical to K93's — same binary on both boards)
PMU: D1946, 32 kHz clock via PMU GPIO0 (register 0x61, mode bits 7:5 = 010 → 0x51)
SoC: S5L8942X (32nm die shrink of K93's S5L8940X)


GPU status (Verified)
---------------------
Mesa 26.1.8 SGX543MP2 Gallium driver loads for Android apps (uid >= 10000).
GL_RENDERER = "PowerVR SGX543MP2", GL_VERSION = "OpenGL ES 2.0 Mesa 26.1.8".
System processes use SwiftShader (by design, via ro.slate.egl / ro.slate.app_egl).


Working z2-boot command for K94 (Verified 2026-12-07)
-----------------------------------------------------
    z2-boot -Z -F 0x18da -E 0x10001800 -d -a 21 -C 0x1000c000 \
            -b 9f0b0b02 -c /lib/firmware/mtcal.bin /lib/firmware/K94.mtprops

Same flags as K93 — the cal-dl-addr 0x1000c000 IS correct.  The earlier
"0 frames" result with -C 0x1000c000 was because the FLL needs ~4 seconds
to lock after bf/af; short polling windows missed the frames.  Without
-C (default 0x10009000), calibration lands at the wrong address and the
IC can only manage a single boot-notification frame.


What works (Verified 2026-12-07)
--------------------------------
- Firmware upload: accepted (ack 4bc1)
- Calibration sequence: accepted (ack 4969), cal-dl-addr 0x1000c000
- EXECUTE: firmware starts, device info responds (family 13, max packet 4066)
- performCalibSeq Z2 path: fll-mval 0x18da written to 0x10001c04
- PMU 0x61 = 0x51 (correct 32 kHz clock mode, same as K93)
- Post-boot commands: device info (e2), report get/set all work
- **Continuous scanning**: after bf/af, the FLL locks in ~4 seconds and the
  digitizer scans continuously.  ATTN fires on finger contact; touch events
  reach /dev/input/event0 through the apple-z2 kernel driver.
- GPIO 21 (ATTN): configured correctly as input, IRQ active-low, falling edge


Earlier "1 frame then silence" diagnosis
----------------------------------------
Before the cal-dl-addr was corrected, testing without -C 0x1000c000
(defaulting to 0x10009000) produced a single boot-notification frame.
With the correct address AND enough time for FLL lock (~4 s), scanning
is continuous.  All earlier test permutations used too short a polling
window and/or the wrong cal address.


32 kHz clock path
------------------
The 32 kHz clock path on K93/K94:
  PMU D1946 register 0x61 (GPIO0 config)
   → mode bits 7:5 = 010 → 32 kHz output
   → physical pin on PMU package
   → PCB trace (DIRECTLY to touch IC, bypassing the SoC)
   → touch controller Zephyr2 clock input

Verified:
  ✓ PMU 0x61 = 0x51 (kernel regulator enables bit 0x40 at Z2-OPEN, ret=0)
  ✓ Firmware accepts commands (SPI bus works at 5 MHz)
  ✓ Firmware binary is identical to working K93 firmware
  ✓ FLL locks and scanning works (touch events reach kernel)


GPIO 63 is NOT connected to PMU GPIO0 on K94 (2026-12-07)
----------------------------------------------------------
z2-boot.c documents GPIO 63 and PMU GPIO0 sharing one wire on P105.
On K94 this is NOT the case.  Experimentally verified:

  - Toggling PMU GPIO0 between all output modes (0x09 = 32kHz, high,
    low) produces ZERO effect on GPIO 63 (stuck at 0, no edges).
  - Scanning all SoC GPIOs 55-75 and 140-165 with gpio-poke found no
    32 kHz signal anywhere on the SoC.
  - The 32 kHz clock goes directly from the PMU package to the touch
    IC on the PCB, with no SoC GPIO in the path.

The DTS pinctrl fix for GPIO 63 (grape_clk_input) is harmless but
unnecessary on K94.  It remains in the DTS for safety (the GPIO is
unused, and input mode is correct if any future board routes it).


Root cause of the original "1 frame" problem
----------------------------------------------
Two factors combined to produce the misleading "1 frame then silence":

1. **Wrong cal-dl-addr (0x10009000 instead of 0x1000c000).**
   Without -C, z2-boot defaults to 0x10009000.  Calibration data at the
   wrong address meant the firmware couldn't complete FLL calibration
   properly.  The IC generated one boot-notification frame and stalled.
   With -C 0x1000c000 (the iOS value), calibration works and the FLL
   locks after ~4 seconds.

2. **Insufficient FLL lock time.**  Early tests with -C 0x1000c000
   showed "0 frames" because the polling window was too short.  The FLL
   needs ~4 seconds to lock after bf/af.  A 5-second poll confirms
   frames start at ~t+4.3s.


Extracted K94 iOS kext personality (2026-12-07)
-----------------------------------------------
Source: kernelcache.release.k94 from iPad2,2_8.4.1_12H321_Restore.ipsw
Kext:   com.apple.driver.AppleMultitouchSPIZ2F13 (prelink load addr 0x806e5000)
Path:   __PRELINK_INFO segment, IOKitPersonalities → "AppleMultitouchSPI - Z2,K94"

  IOClass:                      AppleMultitouchZ2SPI
  IONameMatch:                  multi-touch,k94
  mt-merge-personality:         Z2F13,2
  cal-dl-addr:                  0x1000c000 (IDREF → K48 definition)
  fll-mval:                     0x18da     (IDREF → K48 definition)
  touch-size-id:                0x3
  parser-type:                  0x1
  parser-options:               0x10
  AutomaticallySetOperatingMode: true
  HIDServiceSupport:            true
  fw-execute-addr:              NOT in personality (hardcoded in driver)

Comparison (all from K94 kernelcache 12H321):
  K48 (Z2F13,1): cal-dl-addr=0x1000c000  fll-mval=0x18da
  K94 (Z2F13,2): cal-dl-addr=0x1000c000  fll-mval=0x18da  ← identical
  J1  (Z2F13,3): cal-dl-addr=0x1000c000  fll-mval=0x189c  ← only J1 differs


Status
------
**VERIFIED 2026-12-07** — touch works on K94 (iPad2,2 GSM).  User tapped
the glass and input events reached the kernel through the apple-z2 driver.
IRQ count increased from 89 to 118 during touch testing.

**VERIFIED 2026-12-07, Android edition** — `CASCADIA_EDITION=android`
bundle flashed over kDFU; stage 2 started z2-boot by itself, Android booted
(`ro.hardware=k94`, boot completed 40 s after its init), and InputReader
lists "S5L8940X Capacitive TouchScreen" as a direct multi-touch
touchScreen.  `getevent` inside Android showed taps and swipes: BTN_TOUCH
DOWN/UP with ABS_MT_POSITION_X/Y every ~16 ms (60 Hz).

Next steps
----------
1. ~~Extract K94 kernelcache `cal-dl-addr`~~ — DONE (0x1000c000, same as K93)
2. ~~Boot iOS and test touch~~ — DONE (touch works in iOS, confirmed 2026-12-07)
3. ~~Find root cause~~ — DONE (wrong cal addr + insufficient FLL lock time)
4. ~~Test on device~~ — DONE, VERIFIED (touch events reach kernel)
5. ~~Update p105-stage2 for K94~~ — DONE (07afb70)
6. ~~Fix make_overlay for K94~~ — DONE (37f7012; init/ueventd.k94.rc in f8cf4ec)
7. ~~Touch in Android~~ — DONE, VERIFIED (events reach Android's input stack)


p105-stage2 changes needed for K94
-----------------------------------
- `cascadia-board` returns "unknown" for K94 — needs K94 recognition
- Touch init (line 275-295) has no K94 case — add one with correct cal address
- `make_overlay_k93()` expects K93.mtprops but K94 builds K94.mtprops
  (commit 37f7012 added a symlink workaround)
