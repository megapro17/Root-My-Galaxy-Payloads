# Root My Galaxy Payloads — custom source (SM-F966B / F966BXXS9AZC8)

Payload feed for [Root My Galaxy Next](https://github.com/rushiranpise/Root-My-Galaxy-Next).

Add this repository as a payload source in the app:
**Settings → Payload Management → Sources → Add source → `megapro17/Root-My-Galaxy-Payloads`**.

The app resolves `support/targets-v3.json` from branch **`master`**.

## Profiles

| payloadId | KernelSU | Manager | exploit | status |
| --- | --- | --- | --- | --- |
| `q7q-F966BXXS9AZC8` | 3.3.2 (`ksud-s25u-kdp-332`, embedded module rebuilt from KernelSU v3.3.2 + Samsung KDP/RKP/DEFEX patch) | v3.3.2 | `cve-2026-43499-app.so` | device-tested: root reached on attempts 6/24 and 7/24, KernelSU 3.3.2 loaded, `su -c id` = uid 0 (`u:r:ksu:s0`) |
| `q7q-F966BXXS9AZC8-ksu325` | 3.2.5 (`ksud-s25u-kdp`) | v3.2.5 | `cve-2026-43499-app.so` | device-tested: root reached and KernelSU 3.2.5 loaded via late-load |

Common target data:

| field | value |
| --- | --- |
| model | `SM-F966B` (Galaxy Z Fold7) |
| product / codename | `q7q` / `q7qxxx` |
| firmware | `F966BXXS9AZC8` / `BP2A.250605.031.A3.F966BXXS9AZC8` |
| Android | 16 / SDK 36 |
| kernel | `6.6.57-android15-8-31566393-abogkiF966BXXS9AZC8-4k` |
| KMI | `android15-6.6` |
| flow | CVE-2026-43499 physical-page oracle + KernelSU late-load (`ksud late-load`) |

## Artifacts

| file | size | sha256 |
| --- | --- | --- |
| `artifacts/q7q-F966BXXS9AZC8/cve-2026-43499-app.so` | 133320 | `6491c345c7674fd8f29781d208a10249cbb3ce6d08d9b4207674e1c2309d2390` |
| `kernelsu/ksud-s25u-kdp-332` | 7742176 | `4094d14f137f1a94848f17838104157509ffb4c7677dde8035954a195e6ad15c` |
| `kernelsu/ksud-s25u-kdp` | 6407096 | `fa3edcc7d168637394877b30cb1f909d762dda788ec14051f4ae79edd6562d63` |

The payload binaries and the source patch contain English/ASCII messages only.

## Usage notes

- The KernelSU Manager version must match the module version: v3.3.0+ changed APK
  signature-block parsing, so the 3.3.2 module expects the v3.3.2 manager; use the
  3.2.5 fallback profile with the v3.2.5 manager if the 3.3.2 profile fails.
- Root is per-boot: the module is loaded through `ksud late-load` after the exploit
  succeeds and is lost on reboot. Nothing is written to the boot partition.
- The exploit forks up to ~1000 short-lived helper processes (`prepare_ctx.mm_cnt =
  32 * 25 = 800`, plus spray/pre/post children) for `mm_struct` slab grooming.
  Android 12+ limits "phantom processes" to 32 and may SIGKILL the payload with
  `137` while it is running from an app (`Trimming phantom processes` in
  `logcat -b events`). Disable the limiter before running the app:

  ```sh
  adb shell settings put global settings_enable_monitor_phantom_procs 0
  adb shell settings put global disable_child_process_restrictions 1
  ```

  (same as Developer options → Disable child process restrictions). The setting
  persists across reboots.
- The `p0` physical oracle gate is a timing race: individual attempts can miss
  (`p0 physical pipe reclaim miss`, exit status 255) and the supervisor retries up
  to 24 times. A missed/raced attempt can rarely end in a kernel panic
  (`_raw_spin_trylock+0x1c` at VA `0x80001000`, task `cve43499-run`), after which
  the phone reboots automatically and root is lost. Simply run again.
- On Galaxy Z Fold7, the app's optional **Auto soft restart** (KernelSU
  `ksud soft-reboot` after a successful root) can leave the foldable display
  switch stuck: closing the phone logs
  `DisplaySwitchLatency: Wait for display switch timed out`, the inner panel
  (`SDE_0`, 2184x1968) stays active and the cover panel (`SDE_1`, 1080x2520)
  stays `display_on: 0`, so the external screen looks black even though Android
  is rendering. Disable **Auto soft restart** in Root My Galaxy Next, or recover
  without losing root with:

  ```sh
  adb shell su -c 'kill -9 $(pidof surfaceflinger)'
  ```

  The framework restarts (system_server/SystemUI) while the KernelSU module stays
  loaded in the kernel; panel switching works again after the restart. A full
  reboot also fixes it but clears the per-boot root.

## Documentation

- [`docs/PORTING.md`](docs/PORTING.md) — detailed porting, debugging and build log
  (offsets derivation, crash root causes, KernelSU 3.3.2 rebase, feed setup).
- [`docs/port-q7q-F966BXXS9AZC8.patch`](docs/port-q7q-F966BXXS9AZC8.patch) — source
  patch against [BuSung-dev/Root-My-Galaxy-Payloads](https://github.com/BuSung-dev/Root-My-Galaxy-Payloads)
  at commit `6e3223e` (target profile + exploit fixes), needed to rebuild the
  `cve-2026-43499-app.so` artifact.
