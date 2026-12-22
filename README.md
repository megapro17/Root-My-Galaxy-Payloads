# Root My Galaxy Payloads — custom source (SM-F966B / F966BXXS9AZC8)

Payload feed for [Root My Galaxy Next](https://github.com/rushiranpise/Root-My-Galaxy-Next).

Add this repository as a payload source in the app:
**Settings → Payload Management → Sources → Add source**.

## Profile

| field | value |
| --- | --- |
| payloadId | `q7q-F966BXXS9AZC8` |
| model | `SM-F966B` (Galaxy Z Fold7) |
| firmware | `F966BXXS9AZC8` / `BP2A.250605.031.A3.F966BXXS9AZC8` |
| kernel | `6.6.57-android15-8-31566393-abogkiF966BXXS9AZC8-4k` |
| KMI | `android15-6.6` |
| flow | CVE-2026-43499 (`cve-2026-43499-app.so`) + KernelSU late-load (`ksud-s25u-kdp`) |

Manifest: `support/targets-v3.json` on branch `master`.

## Artifacts

- `artifacts/q7q-F966BXXS9AZC8/cve-2026-43499-app.so` — 130600 bytes,
  sha256 `b0641d8f267df40b27919f2495d8b14e9593e0ea4c6bb8fc763c694cd5e92e45`
- `kernelsu/ksud-s25u-kdp` — 6407096 bytes,
  sha256 `fa3edcc7d168637394877b30cb1f909d762dda788ec14051f4ae79edd6562d63`
