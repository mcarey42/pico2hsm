# Handoff: field notes from provisioning a batch of boards (2026-12)

**For the next agent working on this repo.** This note records what we learned
taking six RP2350-One boards to production with `tools/provision-device.py`
(v2.3.0). **Nothing in the source tree was changed.** Each item below is an
observation with a suggested fix. Decide with the maintainer before you apply
any of them.

The batch used a separately sealed 2.3.0 image (rollback 3) for those boards
only. The release path in this repo (`build-all.sh`, `dist/`, the release
process) was not touched and needs nothing.

## 1. `Card.present()` hides a missing pyscard as a 90 s timeout (bug)

`tools/provision-device.py`, class `Card`:

- `_connect()` raises `Fail("pyscard is required ...")` when the import fails.
- `present()` wraps it in `except Exception: return False`.
- So `wait()` polls for 90 s and reports
  `timed out waiting for the reader to appear`.

Every firmware-side check in stages 2, 4, 5, 6, 7 and 8 fails this way. The
symptom looks like a board that never enumerated, which it isn't. This cost
real time when the host's default `python3` had no pyscard.

**Suggested fix:** let `Fail` through in `present()` (`except Fail: raise`
before the broad `except`). Or check for pyscard once in `preflight()` (stage 0)
and refuse there.

## 2. A BOOT-button entry can come up with no partition table

The RP2350-One's BOOT button pulls QSPI CS. If the button is still held when
the boot ROM reads flash, BOOTSEL comes up but finds no partition table.
picotool then says `There is no partition table on the device`, and the stages
that load the table or image fail.

- **Recovery:** one `picotool reboot -u` (BOOTSEL to BOOTSEL, with the button
  released) reloads the table.
- **Operator wording that works:** "hold BOOT, plug in, release straight away."
  Telling people to hold the button for a second makes this worse.

**Suggested fix** (in `to_bootsel()`, once the replug loop sees BOOTSEL):

```diff
             if self.pt.in_bootsel():
+                # The BOOT button holds QSPI CS, so a button entry can skip
+                # loading the partition table.  One BOOTSEL->BOOTSEL reboot
+                # (button released) reloads it.
+                self.pt.run("reboot", "-u", check=False)
+                time.sleep(2)
+                end2 = time.monotonic() + 30
+                while time.monotonic() < end2 and not self.pt.in_bootsel():
+                    time.sleep(1)
                 return
```

## 3. `boot()` can't start an image that hasn't been bought (TBYB)

The 16 MB prod image is try-before-you-buy:

- The boot ROM runs it only on a flash-update boot (`picotool load ... -x`).
- The firmware buys itself on its first answered APDU
  (`boot_slot::buy_if_pending`).
- If the image is loaded but never sees an APDU, the next plain reboot (what
  `boot()` does) skips it. The tool then waits for a reader that never comes.

We hit this when the image had been loaded outside the tool (step 0 by hand)
before stage 2.

**Suggested fix:** in `boot()`, if `picotool info -a` shows the image not
bought, re-load it with `-x` rather than a plain `reboot`. We used an env var
to pass the image path. In-tree, an `--image` argument would be cleaner:

```diff
     def boot(self) -> None:
         if self.pt.in_bootsel():
-            self.pt.run("reboot", check=False)
+            info = self.pt.run("info", "-a", check=False)
+            if self.args.image and "not bought" in info:
+                self.pt.run("load", "-p", "0", "-x", self.args.image, check=False)
+            else:
+                self.pt.run("reboot", check=False)
```

**Related:** buying clears exactly **one bit**, the TBYB flag in the image's
IMAGE_DEF. In the 2.3.0 prod image that's slot offset `+0x83873`,
`0x90 -> 0x10`. If you byte-compare flash against the UF2 to prove the signed
image is in place, allow that one bit. Otherwise every bought image "fails".

## 4. Replug count: about 7 per blank board, reducible to 3

Release firmware refuses the reboot-to-BOOTSEL APDU, which is correct. So each
firmware-to-BOOTSEL step in the stock stage order needs a hand replug, and on a
blank board that's about 7. Operators found that slow.

What worked was keeping the stage logic and running the stages in this order:

| Session | Steps | Replug before it? |
|---|---|---|
| 1 | Load table + image (`-x`), stages 0, 1, 3, 2, then FORMAT/INITIALIZE over CCID | none: board starts in BOOTSEL |
| 2 | Stage 4 | replug |
| 3 | One BOOTSEL session: write CRIT1 (secure boot, debug off and glitch detector together), BOOT_FLAGS0 trim (stage 6), optional page 1/2 locks, then boot and check (stage 7 with `--soak 0`) | replug |
| 4 | Stage 8 | replug |

**What this gives up:** stage 5's built-in proofs ("signed image boots before
the burn", "unsigned image refused after") each cost a replug. The condensed
order replaces them with:

- a byte-compare of slot A against the signed UF2 before the CRIT1 write (see
  the one-bit note in item 3);
- `secure_boot: 1` reported by the firmware afterwards.

The board refusing an unsigned image was proven on the first board only. If the
maintainer wants that proof on every board, keep stage 5 as is.

A `--fast` or `--batch` mode in `provision-device.py` that follows this order
would be the natural in-tree version.

## 5. Boards whose page 1 was locked by earlier firmware

Some boards came from an older firmware that had already:

- set secure boot with our key;
- written CRIT1;
- locked OTP pages 1 and 2 to bootloader read-only (`0x141414` at
  `0xF83`/`0xF85`).

On those boards:

- **Stages 1, 3 and 5** detect the existing state and correctly do nothing.
- **Stage 6 (BOOT_FLAGS0 trim) can't be done.** BOOT_FLAGS0 lives on page 1.
  We skipped it, so UART and OTP boot stay enabled. Secure boot still limits
  both to signed images. We didn't run stage 6 there, but it will fail on the
  write. Detecting the page-1 lock and skipping with a clear message would be
  kinder.
- **After stage 2**, the store sealed under the old key reports STORE STATUS
  state `03` (FORMAT STORE needed). The PIN-less format (`80 54 4E 00 0F
  "FORMAT-STORE-V2"`) succeeded with `9000`, as R9 in `keystore_v2.rs` intends.
  INITIALIZE then worked as normal.

## 6. Smaller things

- **Docs disagree on the PIV PUK retry count.** `docs/PIV_APDU_REFERENCE.md:45`
  says 3; firmware `MAX_PUK_RETRIES` is 10 (`firmware/src/security/pin.rs:50`).
  One of them is wrong.
- **`PICO2HSM_READER` is a substring match.** A value like `0` matched two
  readers. Use the chip serial.
- **Two tools, two ways to pick a device.** `sc-hsm-tool -r` takes the
  `opensc-tool -l` index, but `pkcs11-tool --slot` takes the slot **ID**
  (`0x0`, `0x8`, ...), not the index. Easy to mix up in scripts.
- **pyscard install.** On a host whose Python was built with a missing
  `gcc-12`, `pip install pyscard` needs `CC=gcc`.

## 7. Context: a stability comparison

As a baseline, the same boards ran the original upstream firmware through a
long mixed test run. They fell into a run of `6400` errors after about an hour;
a replug cleared it. The maintainer suspects these boards' flash is slower than
the parts usually fitted to RP2350 boards. pico2hsm checks that each flash write
has completed, on core 0, and showed no such failures. This wasn't
investigated further. It's recorded here in case flash timing comes up again.
