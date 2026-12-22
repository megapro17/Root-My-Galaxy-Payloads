# Porting CVE-2026-43499 + KernelSU to SM-F966B (F966BXXS9AZC8)

This document describes how the `q7q-F966BXXS9AZC8` profile in this repository was
created, what failed on the device, and how the payload and KernelSU were rebuilt
and published as a custom Root My Galaxy Next payload source.

All messages and comments in the payload source and artifacts are English/ASCII.

## 1. Target device

Verified over adb (`RFCY70ETB7H`):

- model `SM-F966B`, product `q7q`, codename `q7qxxx`, CSC `CAU`
- build `BP2A.250605.031.A3.F966BXXS9AZC8`
- build fingerprint `samsung/q7qxxx/q7q:16/BP2A.250605.031.A3/F966BXXS9AZC8_OXM9AZC8:user/release-keys`
- Android 16 / SDK 36, One UI 8, security patch 2026-04-05
- kernel `6.6.57-android15-8-31566393-abogkiF966BXXS9AZC8-4k`, KMI `android15-6.6`
- `/data` is `/dev/block/dm-69` f2fs mounted with `discard`; metadata encryption is
  enabled (this is why the original goal was only temporary root for cache access,
  not recovery of deleted media from the block device)
- bootloader locked, so nothing can be flashed; the only route is a per-boot user
  mode helper exploit + KernelSU late-load

## 2. Firmware and kernel image

1. Firmware `F966BXXS9AZC8` was downloaded with `samloader-rs` (model `SM-F966B`,
   region `CAU`): AP (26,188,042,363 bytes) and BL (119,500,913 bytes), both with
   valid MD5.
2. Extracted `boot.img.lz4`, `uefi.elf.lz4` and `meta-data/fota.zip`; the raw kernel
   `Image` SHA-256 is
   `036D46C13B70A9164B1AEBA724DABE31238FDC0BC3EFBAC811895FBCD52EAEB5`
   and matches the kernel in `fota.zip`.
3. Reconstructed `vmlinux.elf` with `vmlinux-to-elf` (base `0xffffffc080000000`) and
   extracted the BTF blob from the raw Image at `[0x179e990, 0x1d7f99d)`
   (6,164,493 bytes).
4. `P0_KERNEL_PHYS_LOAD` = `0xa8000000` was taken from a 32-bit literal present in
   `uefi.elf`.

## 3. Target profile and offsets

The existing `q7q-F966BXXSBBZG3` target was used as a template; the new directory is
`src/targets/q7q-F966BXXS9AZC8/` with `target.h` and a generated
`p0_fingerprint.h` (32 verified rows).

Offsets derived from `vmlinux.elf` / BTF (verified against symbols and structs):

- `KMALLOC_CGROUP_TYPE 2`, `KMALLOC_CACHE_TYPES 3` — BTF enum `kmalloc_cache_type`
  (`NORMAL=0, RECLAIM=1, CGROUP=2, NR=3`) and `kmalloc_slab` disassembly confirm
  type 2 for `__GFP_ACCOUNT`-only allocations; cache array size `3 * 0x70`.
- `SLIDE_TRACEFS_WORKER_CALLER_OFF 0x000dac80` — instruction after `bl schedule`
  at `0xffffffc0800dac7c` in `worker_thread`.
- `SLIDE_TRACEFS_EVENT_ID 109` — from BTF enum `trace_type`
  (`__TRACE_LAST_TYPE=20` plus
  `(__event_sched_blocked_reason - __start_ftrace_events)/8 = 20+89`).
- `ASHMEM_MISC_FOPS_OFF 0x0232cd70` — `ashmem_misc` at `0x232cd60` plus
  `miscdevice.fops` at `+0x10`, pointing at `ashmem_fops` `0x1379928`.
- `ASHMEM_FOPS_OFF 0x01379928`.
- `ASHMEM_IOCTL_OFF 0x00cefa04`, `COMPAT 0x00cf00c0`, `MMAP 0x00cf0114`,
  `OPEN 0x00cf0334`, `RELEASE 0x00cf03bc`, `SHOW_FDINFO 0x00cf0448`.
- `CONFIGFS_READ_ITER_OFF 0x00488bc8`, `BIN_WRITE_ITER 0x004890f4`.
- `COPY_SPLICE_READ_OFF 0x0040b1c0`, `NOOP_LLSEEK_OFF 0x003be1e0`.
- `INIT_TASK_OFF 0x021ce4c0`, `ROOT_TASK_GROUP_OFF 0x023c3d80`.
- `SELINUX_ENFORCING_OFF 0x02406360`.
- `KMALLOC_CACHES_OFF 0x01710e50`, `ANON_PIPE_BUF_OPS_OFF 0x011cc4c8`.
- `CALL_USERMODEHELPER_EXEC_WORK_OFF 0x000d2394`.
- `SYSTEM_UNBOUND_WQ_OFF 0x021bae60`.
- `SLIDE_NFULNL_LOGGER_NAME_OFF 0x016a017c`,
  `SLIDE_NFULNL_LOGGER_OBJECT_OFF 0x021c2278`.
- `SLIDE_RANDOM_TABLE_BOOT_ID_DATA_PTR_OFF 0x022ea158` (row 4 of `random_table`,
  `ctl_table.data` = `sysctl_bootid` `0x024a83f8`).
- `SLIDE_SYSCTL_BOOTID_OFF 0x024a83f8`.

BTF layouts matched the other q7q/pa3q profiles (`file_operations` 0x108,
`task_struct` pi_lock 0x90c / pi_waiters 0x920 / pi_top_task 0x930 /
pi_blocked_on 0x938, `mm_struct` 0x500, order-3 page 0x8000, etc.).

## 4. Exploit bring-up and fixes

First build from the patch produced `cve-2026-43499-app.so`; on-device runs exposed
three issues that were fixed in the source patch:

### 4.1 CFI failure at `misc_open` (virtual KASLR independent of physical slide)

- Kernel panic: `CFI failure at misc_open+0x11c`, target `0xffffffc080cf0334`
  (`ashmem_open` computed with the wrong KASLR base).
- Registers from the panic dump showed `x9` (`miscdevice`) =
  `0xffffffeb11b2cd60`, so the real virtual base was `0xffffffeb0f800000`
  (virtual slide `0x2a8f800000`) while the physical slide was 0.
- On arm64 the virtual KASLR slide is independent of the physical slide; the q7q
  template lacked `APP_PHYS_VIRTUAL_BASE_ORACLE`.
- Fix in `target.h`: `APP_PHYS_VIRTUAL_BASE_ORACLE 1`,
  `KIMAGE_VIRTUAL_BASE_MIN 0xffffffd080000000`,
  `KIMAGE_VIRTUAL_BASE_MAX 0xfffffff07fe00000`,
  `SLIDE_VIRTUAL_BASE_DELAY_USEC 25000`.
- `slide_leak_virtual_base()` was made non-static, declared in `common.h`, and
  called from `main.c` after the physical base leak when `!data_addr_canonical`.

### 4.2 Kernel panic `_raw_spin_trylock+0x1c` at VA `0x80001000` (unsynchronised pselect writer)

- Two crashes showed `Unable to handle kernel paging request at 0x80001000`,
  PC `_raw_spin_trylock+0x1c`, LR `rt_mutex_adjust_prio_chain+0x130`, task
  `cve43499-run`, slave `__arm64_sys_sched_setattr`.
- Cause: the consumer called `sched_setattr` on a `pselect` call that had not yet
  landed on the stack, so `waiter->lock` contained a stale stack word `0x80001000`.
- Fix: enable `SLIDE_SYNC_PSELECT_SYSCALL`, `SLIDE_GUARD_PSELECT_SYSCALL`,
  `SLIDE_PSELECT_TIMEOUT_NSEC 500000000L`, `APP_ACCEPT_SCHED_TRIGGER`,
  `APP_PSELECT_POST_GUARD_AGE_CHECK`, `APP_PSELECT_TRIGGER_MAX_AGE_USEC 150000`
  and gate the `slide_pselect_started_ns` declaration/store on the sync macro in
  `slide_app.c`.
- A second issue surfaced: the 240 pipes from the physical oracle stayed open, so
  the virtual-base `prepare_p0_pipe_oracle()` hit `pipe-user-pages-soft` and failed
  with `F_SETPIPE_SZ: Operation not permitted`. Fix: call `reset_pipe_attempt()`
  at the start of `slide_leak_virtual_base()`.

### 4.3 Exit 255: retries disabled by sticky state

- After a clean oracle miss, the payload refused later attempts in the same boot.
- Two defects:
  1. `app_publish_p0_dirty()` was called **before** checking whether the gate was
     actually hit, so a clean miss still forbade retries.
  2. `app_publish_writer_started()` was never cleared, so after the first writer
     the supervisor printed `stack writer ran; refusing retry on this boot` and
     stopped the 24-attempt loop — the effective budget was 1 attempt.
- Fix:
  - The virtual-base probe retries up to 8 fresh oracle pages inside one attempt;
    a missed gate (`hits=0 changed=0`) is retried, and `reset_pipe_attempt()` runs
    before each re-prepare.
  - `app_publish_p0_clean()` (weak symbol in `util.c`, state in `preload.c`) clears
    `dirty` and `writer_started` after `slide_restore_physical_oracle()` verified
    both oracle pages were restored; the supervisor refuses only when the writer
    ran and the state is not recovered.
  - Only a successful rt_mutex write marks the oracle dirty.
- Result on hardware (same boot): attempt 3/24 reached
  `pipe physrw done=1 root=1 uid=2000->0`, then KernelSU 3.2.5 loaded through
  `ksud late-load` and `su -c id` returned `uid=0 context=u:r:ksu:s0`.

## 5. Building the exploit payload

- Source: `BuSung-dev/Root-My-Galaxy-Payloads` at `6e3223e` plus
  `docs/port-q7q-F966BXXS9AZC8.patch`.
- NDK r29 (`tools/android-ndk-r29`):
  `make TARGET=q7q-F966BXXS9AZC8 ANDROID_NDK_HOME=.../android-ndk-r29 all`
- Output: `build/q7q-F966BXXS9AZC8/cve-2026-43499-app.so`, 133,320 bytes,
  sha256 `6491c345c7674fd8f29781d208a10249cbb3ce6d08d9b4207674e1c2309d2390`.
- The payload contains only English log strings (checked: no UTF-8 or UTF-16
  Cyrillic text in the binary or source patch).

## 6. KernelSU 3.3.2 rebuild

The device-tested pair used KernelSU 3.2.5. To update to v3.3.2:

1. Rebased the Samsung KDP/RKP/DEFEX patch onto tag `v3.3.2` (`fdd2012b`,
   manager v3.3.2 / 32767). Conflicts were resolved manually in
   `kernel/core/init.c`, `kernel/feature/selinux_hide.c`,
   `kernel/hook/arm64/patch_memory.c` and `kernel/hook/tp_marker.c` (also removed a
   duplicate `int ret;`). Rebase commit: `e4c56be4` (repo `ksu-v332`).
2. Built `kernelsu.ko` (KMI `android15-6.6`) in container image
   `ghcr.io/ylarod/ddk-min:android15-6.6-20260828`, with `UTS_RELEASE` rewritten to
   `6.6.57-android15-8-31566393-abogkiF966BXXS9AZC8-4k` so the vermagic matches the
   target kernel.
3. Built `ksud` 3.3.2 (`cargo --locked`, NDK r29, `aarch64-linux-android26`,
   reports `3.3.2 (uapi: 7)`) with the built module embedded as
   `userspace/ksud/bin/aarch64/android15-6.6_kernelsu.ko`.
4. Static checks: `verify_pair.py` OK; `audit_module_against_target.py` reported
   0 missing symbols and 0 CRC mismatches.
5. Output: `ksud-s25u-kdp-332`, 7,742,176 bytes,
   sha256 `4094d14f137f1a94848f17838104157509ffb4c7677dde8035954a195e6ad15c`.

KernelSU 3.3.0 changed APK signature-block parsing, so the 3.3.2 module must be used
with the v3.3.2 manager. The feed therefore keeps the tested 3.2.5 pair as a
fallback profile (`q7q-F966BXXS9AZC8-ksu325`).

## 7. Payload feed

`support/targets-v3.json` (schemaVersion 3, branch `master`) defines:

- `q7q-F966BXXS9AZC8`: exploit `.so` above + `ksud-s25u-kdp-332` version `3.3.2`;
- `q7q-F966BXXS9AZC8-ksu325`: same exploit + `ksud-s25u-kdp` version `3.2.5`.

The artifacts are committed as binary files and referenced by HTTPS URL, byte size
and SHA-256. Root My Galaxy Next downloads and verifies them before each run.

## 8. On-device run through Root My Galaxy Next

The app starts the exploit as its native helper (`librmgroot.so --run-payload ...`).
While debugging the app-reported failures, three runs ended with
`Payload execution failed: 137 — signal 9 (SIGKILL)` inside `prepare-children`. `logcat -b events`
showed:

```
am_kill : [0,27310,sh,905,Trimming phantom processes,3104]
am_kill : [0,32088,librmgroot.so,0,Trimming phantom processes,1264]
ActivityManager: Killing PhantomProcessRecord {...:27098:librmgroot.so/u0a476}: Trimming phantom processes
```

`dumpsys activity settings` showed `max_phantom_processes=32`. The exploit's
`mm_struct` slab grooming forks 800+ helper processes (one `mm_struct` per process;
threads with `CLONE_VM` do not allocate a separate `mm_struct`), so Android's
phantom-process monitor kills the whole process tree from an app uid.

Workaround (no payload change, equivalent to Developer options → Disable child
process restrictions):

```sh
adb shell settings put global settings_enable_monitor_phantom_procs 0
adb shell settings put global disable_child_process_restrictions 1
```

The values persist across reboots. After this was applied the device was rebooted
for a fresh run; the KernelSU 3.3.2 profile had not yet been re-tested on hardware
when this document was written. If the 3.3.2 profile fails to load, switch to the
`q7q-F966BXXS9AZC8-ksu325` fallback and the v3.2.5 manager.

## 9. Current status

- Exploit payload `6491c345...`: device-tested, root achieved on attempt 3/24.
- KernelSU 3.2.5 pair: device-tested, `su -c id` returns uid 0 (`u:r:ksu:s0`).
- KernelSU 3.3.2 pair: built and statically verified; on-device verification
  pending a fresh boot/run through the app.
- Manager version must match module version (3.3.2 profile ↔ v3.3.2 manager;
  3.2.5 profile ↔ v3.2.5 manager).
