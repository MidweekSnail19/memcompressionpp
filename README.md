# MemCompression++ — zstd in Windows Memory Compression

A small kernel driver that switches the Windows **Memory Compression** store (Store Manager,
"format 0" = LZ4) from LZ4 to **zstd 1.6.0 level 1** — pages compressed into the compressed
store go through zstd instead of LZ4 — plus store size-limit lifts and an optional Memory
Compression working-set trim policy switch.

> Experimental driver for x64 Windows 11. Baseline: kernel `10.0.26100.10248` (ntkrnlmp.pdb
> RSDS `21a72870-b43d-e2bd-731d-cbdaa3a5643f`, age 1). The driver checks that CodeView record
> at load; on any other kernel it patches **nothing** and reports `status=KERNEL_BUILD_MISMATCH`.
> It needs test signing, Secure Boot off and PatchGuard disabled (e.g. EfiGuard).
> **Unsupported, test VM only — can BSOD.**

## Results at a glance (benefits, costs, applicability)

Measured on a 3 GB RAM / 8 vCPU test VM with a fixed 16 GB pagefile in a 5-round x 5-group
randomized benchmark (medians below; full tables and conditions under [Measured results](#measured-results)).

- **Benefits.** With `normal` mode (default, keep native working-set trimming): MC virtual size
  before the cold revisit drops **34 %** (271.4 vs 413.0 MB), total disk writes drop **41 %**
  (166.7 vs 284.0 MB) and cold-page p99 drops **44 %** (83.5 vs 148.8 us) compared with native LZ4.
  With `keep-in-ram` mode (`KeepInRam=1` from boot, or `zstdmemctl mode keep-in-ram`): disk writes are
  almost eliminated (total writes median **8.2 MB**) and cold-page p99 is the lowest of all groups
  (**76.3 us** median), while the Memory Compression working set stays resident (MC WS close to MC Virt).
- **Costs.** `normal` mode A sequential p99 is **2.52x** native (63.0 vs 25.0 us/page). `keep-in-ram`
  trades away trim for residency: **+45.7 %** zstd decompression calls vs `normal` (1,048,013 vs 719,219),
  higher read latency (A seq p99 **2.83x** native at 70.7 us; A rand p99 39.7 vs 20.2 us on `normal`) and
  **lower available memory** after the hot loop (**123.3 MB** vs 257.8 MB on `normal`).
- **Applicability and conditions.** Only the exact x64 Windows 11 kernel `10.0.26100.10248`
  (RSDS `21a72870-b43d-e2bd-731d-cbdaa3a5643f` age 1; other kernels are rejected with
  `status=KERNEL_BUILD_MISMATCH` and zero writes). Requires **test signing ON, Secure Boot OFF,
  VBS/HVCI OFF and PatchGuard disabled** (e.g. EfiGuard). `DriverUnload` is `NULL`: once installed the
  driver and any live trampoline stay resident until reboot (there is no live unload). **Experimental build for
  test VMs only - can bugcheck (BSOD).**
- **Corpus caveat (read the numbers with this in mind):** the benchmark corpus `anon_pages.bin`
  contains **29.9 % all-zero pages** (19,627 of 65,536 pages). All-zero pages compress to almost
  nothing, which inflates the apparent compression ratio and Store/pagefile savings; **actual
  compression benefit on real, non-zero-mixed workloads may be lower**. All numbers also come from
  a single VM configuration and a single corpus, not a broad hardware/application survey.

## What it patches (at `DriverEntry`)

Every code patch site is located by a byte-signature scan of the ntoskrnl PE image (`.text` and `PAGE` code sections)
(bounded, page-validity guarded); there are **no hard-coded-RVA fallbacks**. If any required
site or trampoline cave is missing, the driver aborts before modifying the kernel and says so
in `BootStatus`. What is still bound to the exact kernel build (checked by the RSDS gate) are
the data-structure offsets and global pointers listed in the last row.

| # | site (kernel symbol names) | effect |
|---|---|---|
| 1 | Store Manager format-0 codec call sites (6): `LZ4_compress_fast_extState_fastReset`, `RtlLz4CompressDictPrefix`, `RtlLz4Decompress`, `RtlLz4DecompressDictPrefix`, `RtlLz4HCCompress`, `RtlLz4HCCompressDictPrefix` | all routed to zstd 1.6.0 level 1 wrappers `zstd_compress`, `zstd_compress_dict`, `zstd_page_decompress`, `zstd_page_decompress_dict`, `zstd_compress_hc`, `zstd_compress_hc_dict` (respectively). Both HC branches are intercepted; `SmGlobals+0x5DC` is left unchanged, so the kernel still selects HC but requests go through zstd. Hooks are installed **decompression first** (`zstd_page_decompress`, `zstd_page_decompress_dict`), and the four compression hooks **only if both decompression hooks succeeded**. Pages already in Store are read via magic-based dispatch: zstd magic → zstd, otherwise original LZ4 (`lz4_fallback_calls`); a zstd-magic hit that fails zstd decode also falls back to LZ4 before returning `0xC00004E0`. A zstd decompressed length other than 4096 returns `0xC0000102`. |
| 2 | `SmPartition +0x8B4`, the `SmpDirtyStoreCreate` clamp immediate, the `SmStStart` check immediate | compressed-store size limit ← `MaxStoreSizeMB` (registry, default 128 GB) |
| 3 | `MiStoreExtendVirtualPagefile` | Virtual Store Paging File cap ← `MaxStorePagefilePages` (registry, default 16 GB) |
| 4 | `MiTrimOrAgeWorkingSet` entry trampoline (optional; installed only in full `zstd` mode) | Filter: `WorkingSetType == 0` (`[m+0xB8] & 0xF`, process working set) AND Memory Compression process (`[m+0x1FC]` = `EPROCESS.Flags3 & 0x40000000`, where `m` is `MMSUPPORT_INSTANCE*` = `EPROCESS+0x400`). Two-state driver flag `g_mc_trim_mode` (**default `0`**): `0` (`normal`, default) = tail-jump to original (native trim and aging); `1` (`keep-in-ram`) = **return 0 immediately, skipping BOTH trim and WSM-path aging** (plus `0x8`/`0x10` access-bit capture/reset and `MiAgeAweRegions`; non-hook paths like `MiSelfTrim`/`MiForcedTrim` are unaffected). `zstdmemctl mode normal` / `zstdmemctl mode keep-in-ram` only write `g_mc_trim_mode`; `.text` is never rewritten at runtime. Boot-time initial value of `g_mc_trim_mode` is `1` (`keep-in-ram`, set **before** the trim hook is installed) when registry `Parameters\KeepInRam=1`, otherwise `0` (`normal`, default); `UseOriginalLz4` or any degraded mode (`trim_hook=0`) forces `g_mc_trim_mode=0`. (`ts2` / mode value `2` was removed and is rejected by the IOCTL.) |
| — | data offsets tied to the RSDS-validated build: `PspSystemPartition` (`0xFC7EE0`), `SmPartition` (`+0x18`), its store size (`+0x8B4`), the `MiTrimOrAgeWorkingSet` site signature | validated by the RSDS check above |

Compression uses statically allocated, non-paged (`NonPagedPoolNx`) zstd contexts created with
`ZSTD_initStaticCCtx`/`ZSTD_initStaticDCtx` at load and handed out through a lock-free slot
bitmap; there is no pool allocation on the compress/decompress path. Decompression stays at the
**caller's IRQL** (it never raises IRQL): the compressed source is a user-mapped store page view
in the `MemCompression` address space whose pages can sit on the transition list (not resident),
so raising IRQL to `DISPATCH_LEVEL` around `ZSTD_decompressDCtx` turns a normal soft page fault
into bugcheck `0xD1` (observed and root-caused with WinDbg on an earlier build). Before acquiring
a DCtx slot (`d_acquire()`) and only while `KeGetCurrentIrql() <= APC_LEVEL`, the decompression
wrappers pre-touch every page of `src` (4 KB stride plus the last byte) with read-only `volatile`
loads so non-resident source pages fault in **before** a slot is held. Slot exhaustion is bounded
by a fixed pool of **64 preallocated DCtx slots** (~96 KB each, ~5.86 MiB non-paged pool) plus a
bounded `pause`-retry (up to 2000 tries) in `d_acquire()`; `context_wait_failures` in `zstdmemctl`
counts any final slot-acquisition failure.

All ntoskrnl code/immediate writes go through `wp_write()` **via an MDL writable system alias**
(no CR0 access at all — safe when `CR4.CET=1`, where clearing `CR0.WP` would `#GP(0)`):
`MmIsAddressValid` is checked on **every** touched page up front, then `MmProbeAndLockPages` →
`MmMapLockedPagesSpecifyCache` with **5th argument `BugCheckOnFailure = 0` (`FALSE`)** (mapping
failure returns `NULL` instead of bugchecking; `wp_write` checks `!mret` and unlocks/frees the
MDL before touching any alias) and **6th argument `Priority = NormalPagePriority |
MdlMappingNoExecute` = `16 | 0x40000000` = `0x40000010`** per WDK `wdm.h` (`MdlMappingNoExecute`
is `0x40000000`; `0x80000000` is `MdlMappingNoWrite`, not `NoExecute`; mingw-w64 `wdm.h` omits the
`MdlMapping*` macros, so they are defined with `#ifndef` guards and checked by `_Static_assert`)
→ `MmProtectMdlSystemAddress(mdl, PAGE_READWRITE)` (`PAGE_READWRITE`
is non-executable, so the alias is RW+NX and never executed from). Teardown is strictly
`MmUnmapLockedPages` → `MmUnlockPages` → `IoFreeMdl`. The write itself runs inside
`KeIpiGenericCall` (one CPU writes through the alias while other CPUs spin on completion, and
**every core executes one `CPUID` before exiting the IPI callback** to serialize instruction
fetch; `KeFlushInstructionCache` is **not exported** by x64 `ntoskrnl.exe` and is not used).
Because `MmProbeAndLockPages` reports errors by **raising exceptions** rather than returning a
status, the probe/map/protect calls run inside a small custom SEH wrapper: under mingw-w64 we do
**not** use `<excpt.h>` `__try1(__C_specific_handler)` (it writes `__C_specific_handler`'s RVA into
`SCOPE_TABLE.HandlerAddress`, which ntoskrnl `__C_specific_handler` would call as a filter function
when it is != 1). Instead our assembly wrapper emits a valid MSVC-layout `SCOPE_TABLE` with
`HandlerAddress = 1` (`EXCEPTION_EXECUTE_HANDLER`) and a `JumpTarget` landing pad, keeps the
protected `call`'s return address strictly inside `[Begin, End)`, and passes results back in memory.

**Section placement and `PAGE` lock.** On baseline `10.0.26100.10248` the `SmpDirtyStoreCreate`
clamp immediate (`r_clamp`) is at RVA **`0xA4565C`**, inside the **pageable `PAGE` section**
(`0x704000`–`0xB5E928`, `0x60000020`), whereas `r_chk` (`0x3E7E1C`), `r_vspf` (`0x4F6B88`), `r_ts`
(`0x2BA760`) and both trampoline caves are in **non-pageable `.text`** (`0x200000`–`0x70380D`).
`MmLockPagableDataSection` locks `PAGE` (`page_locked=1` in `BootStatus`) before scanning/patching
so the `r_clamp` patch cannot fault or silently roll back to `0x40000` on page-in after being discarded.

**Patch order, failure rollback and residency.** Decompression hooks (#3, #4) are patched
first, then compression hooks (#1, #2, #5, #6) — and only if both decompression hooks
succeeded. If any compression hook fails, no further compression hooks are installed and every
installed compression hook is rolled back to its saved original 5 bytes (verified by `memcmp`),
while the decompression hooks (`zstd_page_decompress` and `zstd_page_decompress_dict`) **stay
installed**: zstd pages already in Store still decode via zstd, and new native-LZ4 pages decode
via the LZ4 fallback. `g_any_hook_written` is set to **`1` before** each call-site write
(`zp_patch_hook`, after pre-write byte checks pass) and before the trim-entry write, and is
**never cleared**. Once `g_any_hook_written == 1` (any call-site or trim-entry write was
attempted), `DriverEntry` **always returns `STATUS_SUCCESS`** and stays resident with
`status=DONE`, `DriverUnload = NULL`, caves and the driver image resident and `PAGE` locked —
even if a write or post-write verification failed and the subsequent restore also failed
(pre-write validation failures return `0` before `g_any_hook_written` is set). `zp_apply_store_caps`
is **never called when neither decompression hook is installed**. Only when `g_any_hook_written`
is still `0` can the codec path return failure (`status=FAIL_CAVE` or `status=FAIL_PATCH`):
before returning `STATUS_UNSUCCESSFUL` it restores `cave` to its saved original bytes, frees the
preallocated context pool (`zp_free_ctx()`), calls `zp_unlock_page()` and leaves **no kernel
code, size-limit immediate, `SmPartition+0x8B4` or pool-allocation change behind** (`limits=0/3`,
`prev_store_mb` unchanged, `page_locked=0`). When decompression hooks are installed and store-cap
application itself fails (`rollback=3`), the driver also stays resident (a write phase ran and
caps roll back independently); `limits` and `codec_hooks` reflect what is still patched.
Degraded states are explicit in `BootStatus` via `codec_hooks`, `use_original_lz4`,
`rollback` and `limits`. The overcommit experiment of earlier builds has been removed; the commit limit
stays stock. `DriverUnload` is `NULL` on purpose: unloading while compressed pages reference the
zstd code would bugcheck, so the driver stays loaded until reboot.

## Requirements

- **A disposable test VM with a snapshot.** Do not install this on a machine you rely on: it can BSOD
  or lose data.
- **x64 Windows 11 with kernel `10.0.26100.10248` exactly.** Other builds are refused. `winver` may show
  a different number, so check the kernel file itself:
  ```powershell
  (Get-Item "$env:SystemRoot\System32\ntoskrnl.exe").VersionInfo.FileVersionRaw
  ```
  Pause Windows Update, or the next kernel update will stop the driver from working.
- **Memory Compression enabled.** Check that `(Get-MMAgent).MemoryCompression` is `True` (admin PowerShell).
- **Secure Boot OFF, test signing ON.**
- **VBS and Memory Integrity (HVCI) OFF.** HVCI blocks writes to kernel code.
- **PatchGuard disabled before the first reboot with the driver installed**, e.g. with
  [EfiGuard](https://github.com/Mattiwatti/EfiGuard). Otherwise Windows can bugcheck with `0x109`.
- **The driver built and signed by you.** No binaries are provided; see [BUILD.md](BUILD.md).

These settings turn off important Windows security protections. Revert them, or delete the VM, when you
are done testing.

## Install

```powershell
# 1) build (see BUILD.md) -> build\zstdmem.sys, build\zstdmemctl.exe
# 2) sign zstdmem.sys with a trusted test certificate (see BUILD.md)
# 3) admin PowerShell:
powershell -ExecutionPolicy Bypass -File install.ps1 -Driver .\build\zstdmem.sys
# 4) reboot (the service is Start=0); then:
reg query HKLM\SYSTEM\CurrentControlSet\Services\zstdmem /v BootStatus
.\build\zstdmemctl.exe C:\zstdmemctl.txt ; type C:\zstdmemctl.txt
```

`install.ps1` prints Secure Boot / VBS+HVCI / BitLocker / signature status before installing.
If BCD test signing is **not** already on, it runs `bcdedit /set testsigning on`, prints
`testsigning enabled - reboot, then run this script again` and exits **before** copying the
driver — **reboot and run `install.ps1` a second time** in that case. Once test signing is on in
BCD, it copies the driver to `System32\drivers\zstdmem.sys`, creates/updates the `zstdmem`
kernel service and registers it in SCM (`sc.exe create` whenever SCM does not already know
`zstdmem`, checking `sc.exe` exit codes, so even a pre-created `Parameters` registry key cannot
leave a bare unregistered service key; `Type=1`, `ErrorControl=1`, `Start=0`,
`ImagePath=\SystemRoot\System32\drivers\zstdmem.sys` `ExpandString`), removes legacy parameter values (`StoreCapMB`, `VspfCapPages`, `LZ4Only`) and
stale `BootStatus`, and runs `patch_sizes.ps1` to write `MaxStoreSizeMB` and
`MaxStorePagefilePages` derived from RAM. `UseOriginalLz4` and `KeepInRam` are current parameters and are left
untouched by `install.ps1` (if a pre-rename legacy service is detected on the machine, `install.ps1`
automatically migrates it, preserves those two settings, and requires a reboot — see
[New vs old names](#new-vs-old-names)). It does not touch PatchGuard. `install.ps1` is saved as
**UTF-8 with BOM** so Windows PowerShell 5.1 on non-UTF-8 system code pages (e.g. Chinese
GBK, ACP 936) decodes the `测试签名` / `是` match literals correctly instead of garbling
them.

**Replacing a driver image while the old driver is running.** `install.ps1` first tries a
direct `Copy-Item -Force` to `System32\drivers\zstdmem.sys`. It **only** falls back to
rename-aside when the target exists and is confirmed **occupied**: Win32
`ERROR_SHARING_VIOLATION` (`32`, `0x80070020`) or `ERROR_USER_MAPPED_FILE` (`1224`,
`0x800704C8`) on the `Copy-Item` exception chain, or confirmed by a `FileShare.None` write-open
probe failing with one of those codes. Any other failure (access-denied ACL, disk full, invalid
source, etc.) is rethrown immediately without moving the existing file. In the confirmed-locked
case it renames the old file **inside the `drivers` directory itself** to
`zstdmem.prev.<8hex>.sys` (same NTFS volume — never moved to `%TEMP%`, so no cross-volume copy
and no TEMP leftovers), copies the new `.sys` to `zstdmem.sys`, and:
- if that copy fails, it removes any partial target and **renames the old file back to
  `zstdmem.sys`**, verifying its SHA-256 matches the pre-rename hash (and reports an explicit
  error naming `$oldImg` if even that restore fails);
- if the copy succeeds, it schedules reboot deletion of `zstdmem.prev.<8hex>.sys` via
  `MoveFileEx(oldPath, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)` (`0x4`). The old driver keeps
  running in memory until reboot; after reboot the service starts from the new `.sys` and
  Session Manager has deleted the `.prev` file (neither `drivers\zstdmem.prev.*` nor TEMP
  copies remain).

`BootStatus` normal-mode example (captured on the VM for the verified package):

```
status=DONE page_locked=1  ntbase=0xfffff8068ce00000 kernel_match=ok site_rvas=0x4ea9d2/0x4ea9c0/0x4eabf5/0x4eabe9 cctx=16 dctx=64 cctx_bytes=0x12018 dctx_bytes=0x176e0 codec_hooks=6/6 limits=3/3 trim_hook=1 trim_mode=normal use_original_lz4=0 rollback=0 max_store_mb=131072 max_vspf_pages=4194304 prev_store_mb=0 device_status=0x0 symlink_status=0x0
```

Field reference (`BootStatus` and `HKLM\SOFTWARE\ZstdMem\Status` carry the same string, written
once at `DriverEntry`):

- `status=DONE`: `DriverEntry` completed and the driver stays resident (`STATUS_SUCCESS`).
  Pre-hook failure codes never carry `DONE` (`KERNEL_BUILD_MISMATCH` when ntoskrnl's CodeView
  RSDS GUID+Age differs, `NT_NOT_FOUND`, `ABORT_PAGELOCK`, `ABORT_SIG`, `ABORT_CAVE`, `ABORT_DEC`,
  `ABORT_SMP`, `ABORT_CTX`, `FAIL_CAVE`, and `FAIL_PATCH` when `g_any_hook_written` is still `0`
  — i.e. zero call-site and zero trim-entry writes were ever attempted).
  `ABORT_SIG`..`ABORT_CTX`, `FAIL_CAVE` and zero-attempt `FAIL_PATCH` call `zp_unlock_page()` to release
  the `PAGE` lock (`ABORT_CTX`, `FAIL_CAVE` and `FAIL_PATCH` also free the preallocated context
  pool; `FAIL_CAVE` and `FAIL_PATCH` restore `cave` original bytes first); `NT_NOT_FOUND`,
  `KERNEL_BUILD_MISMATCH` and `ABORT_PAGELOCK` exit before `PAGE`
  is locked. All ten report `page_locked=0` and `DriverEntry` returns an error status.
- `kernel_match=ok`: RSDS GUID+Age matched. `page_locked` is always the second field right after `status=` (emitted once from the live PAGE lock state); `page_locked=1` means `PAGE` is still locked.
- `site_rvas`: located call-site RVAs `site_compress_fast_reset` / `site_compress_dict_prefix` /
  `site_decompress` / `site_decompress_dict_prefix` in that order.
- `cctx` / `dctx`: preallocated CCtx / DCtx slot counts (`dctx` fixed at **64**; `cctx` =
  `clamp(2*CPU, 16, 64)` = **16** on 8 vCPU; contexts are preallocated in `UseOriginalLz4` mode
  too). `cctx_bytes` / `dctx_bytes`: per-context byte sizes.
- `codec_hooks=N/6`: how many of the six format-0 codec hooks are **currently active** (`6/6`
  in normal mode, `0/6` in `UseOriginalLz4` mode, `2/6` when only the two decompression hooks
  remained active after compression rollback).
- `limits=N/3`: how many of the three store-size limit immediates (`r_clamp`, `r_chk`, `r_vspf`)
  are currently patched and active (`3/3` normally, `0/3` if size-limit patches were reverted).
- `trim_hook=1` / `0`: whether the `MiTrimOrAgeWorkingSet` trampoline is installed (`1` only in
  full normal `zstd` mode; `0` in `UseOriginalLz4` mode and in degraded modes — compression
  rollback or partial decompression-hook failure).
  `trim_mode` is `normal` or `keep-in-ram` **at boot time** (`g_mc_trim_mode` at `DriverEntry`).
  It is `keep-in-ram` only when `KeepInRam=1` **and** the trim trampoline installed in full
  `zstd` mode (`trim_hook=1`); with `UseOriginalLz4=1` or any degraded mode (`trim_hook=0`) it
  is forced to `normal`.
  Runtime mode switches with `zstdmemctl` update `g_mc_trim_mode` and the live `trim_mode` stat
  (`normal` or `keep-in-ram`), **not** `BootStatus` (`BootStatus` only records the boot-time mode).
- `use_original_lz4`: `0` or `1` (`UseOriginalLz4` registry DWORD read at boot).
- `rollback`: `0` = none; `1` = compression hooks rolled back cleanly (original 5 bytes verified,
  decompression hooks kept); `2` = compression rollback restore verification failed; `3` =
  store-size patches failed verification and a rollback was attempted (`limits` still counts
  any site whose bytes differ from original after rollback, so `0/3` when all three reverted).
- `max_store_mb` / `max_vspf_pages`: configured limits in decimal; `prev_store_mb`: recorded
  pre-patch `SmPartition+0x8B4` value.
- `device_status` / `symlink_status`: NTSTATUS of `IoCreateDevice` / `IoCreateSymbolicLink`
  (`0x0` = success).

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File uninstall.ps1   # admin; reboot afterwards
```

`uninstall.ps1` cleans both the `zstdmem` installation and any pre-rename legacy
installation (dual-name cleanup details are listed in [New vs old names](#new-vs-old-names));
it calls `sc.exe stop` / `sc.exe delete` for `zstdmem`, removes its `Parameters`
subkey (including `KeepInRam`, `UseOriginalLz4` and all legacy values), the `BootStatus` value,
`HKLM\SOFTWARE\ZstdMem` and the service key, and removes `System32\drivers\zstdmem.sys`.
It tries a direct `Remove-Item` first; if the driver image is still occupied by the running
kernel, it **renames it inside `drivers`** to `zstdmem.prev.<8hex>.sys` first and schedules
`MoveFileEx(renamedPrevPath, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)` on **that `.prev` path only**
(passing a real `IntPtr.Zero` `lpNewFileName` inside C#, never PowerShell `$null` into a `string`
parameter). It **never schedules deletion of the original `zstdmem.sys` file name**, so
reinstalling before rebooting cannot cause the newly installed driver to be deleted at reboot.
Leftover `zstdmem.prev.*.sys` images are also cleaned (directly or via `.prev` reboot deletion).

Because `DriverUnload` is `NULL` and the running service is `NOT_STOPPABLE`, SCM keeps the running
service record in memory (delete-pending) **until reboot**, even though its registry key is
already gone. After reboot `sc query zstdmem` fails (`ERROR_SERVICE_DOES_NOT_EXIST`) and the
driver image is no longer loaded. The kernel stays patched only until that reboot.
## Registry parameters (optional)

`HKLM\SYSTEM\CurrentControlSet\Services\zstdmem\Parameters` (read at `DriverEntry`; defaults
apply when a value is absent):

```powershell
# enable "relax caps only, keep original LZ4" control mode (admin PowerShell, then reboot):
New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Services\zstdmem\Parameters" -Force | Out-Null
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\zstdmem\Parameters" -Name UseOriginalLz4 -Type DWord -Value 1
# back to normal zstd mode (then reboot):
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\zstdmem\Parameters" -Name UseOriginalLz4 -Type DWord -Value 0

# boot straight into keep-in-ram trim mode (no manual zstdmemctl switch needed after reboot):
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\zstdmem\Parameters" -Name KeepInRam -Type DWord -Value 1
# boot back in normal trim mode (then reboot):
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\zstdmem\Parameters" -Name KeepInRam -Type DWord -Value 0
```

| value | meaning | default | `patch_sizes.ps1` rule |
|---|---|---|---|
| `MaxStoreSizeMB` | per-process compressed-store size, MB | `0x20000` (128 GB) | `clamp(max(128 GB, 16 × RAM), 1 TB)` |
| `MaxStorePagefilePages` | Virtual Store Paging File cap, 4 KB pages | `0x400000` (16 GB) | `round_up_1GB(max(16 GB, 4 × RAM))`, ≤ `0xFFFFFFFE` |
| `UseOriginalLz4` | DWORD mode switch: `1` = "relax size limits only, still LZ4" (same `.sys` as normal mode, **not** a separate build). Installs **no codec hooks** (`codec_hooks=0/6`, native kernel LZ4 compress and decompress) and **no trim-skip hook** (`trim_hook=0`); forces `g_mc_trim_mode=0`; **still preallocates zstd CCtx/DCtx contexts**; still applies `MaxStoreSizeMB` / `MaxStorePagefilePages` size-limit patches (`limits=3/3`); reports `use_original_lz4=1` in `BootStatus`. Read only at `DriverEntry` → change requires reboot | `0` | not set by `patch_sizes.ps1` (set manually; `install.ps1` leaves it untouched) |
| `KeepInRam` | DWORD boot trim mode: `1` = set `g_mc_trim_mode=1` (`keep-in-ram`) **before** installing the trim hook in full normal `zstd` mode, so after reboot MC trim+aging is skipped right from boot **without running `zstdmemctl mode keep-in-ram` manually** (`BootStatus` reports `trim_mode=keep-in-ram` and live `zstdmemctl` `trim_mode` is `keep-in-ram` from boot). Still `0` (`normal`) in `UseOriginalLz4=1` mode or **any** degraded mode (`trim_hook=0`: compression rollback, partial/missing decompression hooks, trim-hook install failure) — and `trim_mode` in `BootStatus` reflects this. Read only at `DriverEntry` → change requires reboot. After boot `zstdmemctl mode normal` / `keep-in-ram` can still switch `g_mc_trim_mode` at runtime. Why boot-time matters: pages written to the pagefile *before* switching are not recalled, so starting in `keep-in-ram` from `DriverEntry` (before the post-boot compression burst) keeps MC working set close to MC virtual size from the start | `0` | not set by `patch_sizes.ps1` (set manually; `install.ps1` and `patch_sizes.ps1` leave it untouched; `uninstall.ps1` removes it) |

Legacy names `StoreCapMB`, `VspfCapPages` and `LZ4Only` are **not read** by the driver.
`install.ps1` removes all three on install, `patch_sizes.ps1` removes all three as well, and
`uninstall.ps1` removes them along with the new names and `KeepInRam` (`uninstall.ps1` also
removes the entire `Parameters` subkey and deletes the service). `install.ps1` and
`patch_sizes.ps1` leave `UseOriginalLz4` and `KeepInRam` untouched.

Lifting `MaxStoreSizeMB` costs non-paged pool for the per-store region pointer table
(`MaxStoreSizeMB × 8` pointers × 8 bytes): 8 MB at 128 GB, 32 MB at 512 GB (32 GB RAM),
64 MB at 1 TB (≥ 64 GB RAM) — see the header of `patch_sizes.ps1`.

## zstdmemctl

`zstdmemctl.exe [outfile]` or `zstdmemctl.exe mode` — read driver counters (default output
`C:\zstdmemctl.txt`). Keys printed:

- line 1: `comp_calls` / `comp_bytes` / `comp_err` (zstd compress; `comp_err` counts wrapper
  non-compressed returns — mostly pages that could not be compressed within the output cap and
  are stored uncompressed by the kernel, plus rare context-wait/failure returns that likewise
  fall back; not an error status), `dec_calls` / `dec_bytes` / `dec_err` (zstd decompress),
  `level`, `ntbase`.
- line 2: `dict_prefix_compress_calls` (dict-prefix compression path calls),
  `lz4_fallback_calls` (LZ4 fallback reads of non-zstd pages — a count of reads, not an error),
  `lz4_fallback_errors` (LZ4 fallback errors; acceptance error counter, must be `0`),
  `context_wait_failures` (DCtx slot acquisition failures after bounded retry; acceptance error
  counter, must be `0`), `hc_calls` / `hc_dict_calls` / `hc_err` (HC / HC+dict wrapper calls and
  wrapper non-compressed returns, analogous to `comp_err`), `last_zerr` (last zstd decode error
  code, `0` when none), `last_srcsize`, `last_src8` (hex), `last_flags`.
- line 3: `prev_store_mb` (pre-patch `SmPartition+0x8B4` store size value in decimal MB, same as
  `BootStatus` `prev_store_mb`), `current_store_mb` (current `SmPartition+0x8B4` value in decimal MB),
  `store_clamp_immediate` / `store_check_immediate` (size-limit immediate values, hex),
  `trim_entry_first_byte` (first byte at the `MiTrimOrAgeWorkingSet` entry, hex: `e9` = trim
  trampoline jump installed, `0` when not installed) and `trim_mode` (**live trim mode string**:
  `normal` or `keep-in-ram`). Unlike `BootStatus`'s `trim_mode`, the live stats `trim_mode`
  reflects runtime switches immediately.

Runtime toggles: `zstdmemctl mode normal` and `zstdmemctl mode keep-in-ram` (optional `[outfile]`)
set `g_mc_trim_mode` to `0` / `1` (`.text` is not rewritten) and exit `0` on success, `1` on
IOCTL failure. The boot default is **`normal`** unless `Parameters\KeepInRam=1` selected
`keep-in-ram` at boot. They fail cleanly when the trim trampoline is
not installed (e.g. `UseOriginalLz4` mode, compression rollback or partial decompression-hook
failure where `trim_hook=0`), leaving `trim_mode=normal` in live stats. `ts0`, `ts1`, `ts2`, `wt0/wt1` and `oc0/oc1` are **removed**: they print an error
and exit `2` before opening the device or creating any output file. An unknown argument after
`mode` (e.g. `zstdmemctl mode ts0` or `zstdmemctl mode bogus`) also exits `2`. Direct `IOCTL_SET_MODE`
calls with values other than `0`/`1` are rejected with `STATUS_INVALID_PARAMETER` when the trim
trampoline is installed (`trim_hook=1`), and with `STATUS_INVALID_DEVICE_REQUEST` when `trim_hook=0`
(both fail the IOCTL, so `zstdmemctl mode` exits `1`). `ws` and `wd <sec>` are debug commands for driver IOCTLs compiled in
only with `-DZP_DEBUG_IOCTLS`; in the default driver build those IOCTLs are not handled and
`zstdmemctl ws` / `zstdmemctl wd` write a `fail` message and exit `1` (no driver state changed).

The control device `\Device\ZstdMem` is created with an explicit DACL granting only SYSTEM and
Administrators full access (SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`, protected DACL) **and**
`FILE_DEVICE_SECURE_OPEN` in `IoCreateDevice`, so the same DACL also applies to relative opens
of the device namespace such as `\\.\ZstdMem\anything` (non-admin users cannot bypass the
ACL via a trailing path).

## Measured results

### Main result: five-group randomized 25-run comparison (fixed 16 GB pagefile)

Five configurations were tested on the **same VM** (VMware Workstation, Windows 11 26H2, kernel
`10.0.26100.10248`, **3 GiB RAM = 3071 MB, 8 vCPU**, **fixed 16 GB pagefile** `16384/16384` MB with
`AutomaticManagedPagefile=False`; commit limit constant at **20,399,697,920 bytes = 19,454.67 MiB**
in every precheck).

- **Measured build for the 25 runs:** signed `fd793d2` (`.sys` SHA-256
  `6193AC3E353478359AF7D366B444E3AAB5DB8691FD0B65C4E593CF9F89256B4B`), before the renames and
  before `ts2` was removed. That is why `ts0`, `ts1` and the since-removed `ts2` appear in the raw
  group labels below (mapped to `normal`, `keep-in-ram` and removed `ts2`). Verification records of
  earlier package builds are archived verbatim under [Historical verification
  records](#historical-verification-records-pre-rename-builds) below — these two sets are not mixed.
- **Repetitions and randomization:** **5 rounds × 5 groups = 25 runs**, each group once per round
  in randomized order (seed `20261229`, recorded in advance), **each run after a fresh reboot**
  with ≥90 s of settling before precheck (measured precheck boot age 93–106 s). All 25 runs
  completed on the first precheck with **zero** runs discarded for bad numbers.
- **Single corpus:** `C:\anon_pages.bin` (268,435,456 bytes = 65,536 pages of 4 KB; **29.9 %**
  all-zero pages (19,627 pages), 67.5 % unique non-zero pages (44,210 pages); SHA-256
  `FD34736C5EC4477B2C67CF8ADE05C826E51BDA42BC61BD08763085E6F05612AB`). Results are for this one
  corpus only, and its **29.9 % all-zero pages** compress to near-zero size for free - so the
  compression ratios and Store/disk savings above are optimistic and **actual compression benefit
  on typical workloads with fewer zero pages is likely lower**.
- **Disk cache condition:** VM `.vmx` had write-through enabled (`nvme0:0.writeThrough = "TRUE"`);
  host filesystem **read cache** could not be fully disabled, so disk byte volumes reflect guest
  I/O with host read caching in effect.

Workloads (identical parameters for all 25 runs):

- **Workload A — read-back latency:** `vmworkload.exe 2048 seq <csv> 4000 768 C:\anon_pages.bin`
  and once with `rand` (2048 MB working set, 768 MB extra pressure).
- **Workload B — cold-page revisit:** 512 MB cold buffer filled from `anon_pages.bin` then left
  untouched, 60 s of fixed-seed (`987654321`) access over a 2048 MB hot buffer with 768 MB extra
  pressure, then one full page-by-page read-back and content check of the cold buffer
  (`cold_revisit.exe 512 2048 768 60 987654321 ... C:\anon_pages.bin 0 0 0`).

Every value below is **median [min, max] of the 5 runs** (not pooled percentiles, and min–max
is the observed range, not a confidence interval). Latencies are **µs/page**; sizes are **MB (MiB)**.
Disk read/write columns are guest-wide `PhysicalDisk(_Total)` byte-counter integrals (not
pagefile-only traffic): "cold disk read" covers cold revisit read-back (stage 4), and "total
disk write" covers the hot loop and cold revisit (stages 2 and 4; excludes initial buffer fill
and the post-hot stage-3 window, which the PDH sampler does not accumulate).

| Configuration (current name / old label) | A seq p50 | A seq p99 | A rand p50 | A rand p99 | B cold p50 | B cold p99 | B cold disk read MB | B total disk write MB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Native LZ4 (no driver) | 0.60 [0.60, 0.70] | 25.00 [23.40, 28.00] | 1.10 [1.10, 1.20] | 21.70 [21.00, 25.30] | 0.60 [0.60, 0.90] | 148.80 [107.20, 160.60] | 105.8 [63.8, 168.3] | 284.0 [253.3, 493.2] |
| `UseOriginalLz4` (was `LZ4Only`) | 0.60 [0.60, 0.70] | 25.50 [21.00, 26.70] | 1.10 [1.10, 1.20] | 19.60 [16.00, 24.80] | 0.60 [0.60, 1.40] | 157.20 [116.40, 184.00] | 84.5 [72.1, 143.5] | 295.9 [260.4, 466.4] |
| `normal` (was `ts0`) | 0.70 [0.60, 0.70] | 63.00 [48.70, 69.80] | 1.10 [1.10, 1.10] | 20.20 [13.10, 29.60] | 0.60 [0.60, 0.60] | 83.50 [80.50, 86.30] | 47.2 [35.3, 67.1] | 166.7 [129.3, 242.6] |
| `keep-in-ram` (was `ts1`) | 0.60 [0.60, 0.70] | 70.70 [60.80, 71.70] | 1.20 [1.10, 1.20] | 39.70 [22.50, 50.20] | 0.60 [0.60, 0.60] | 76.30 [74.50, 78.80] | 5.9 [0.5, 8.2] | 8.2 [7.6, 27.6] |
| `ts2` (removed) | 0.70 [0.60, 0.70] | 68.00 [62.30, 69.00] | 1.10 [1.10, 1.10] | 32.90 [15.00, 38.20] | 0.60 [0.60, 0.60] | 88.10 [83.10, 148.60] | 50.7 [27.9, 87.5] | 228.8 [214.6, 238.9] |

Supplementary memory and decompression metrics:

| Configuration | B hot p99 (µs) | MC WS before cold (MB) | MC Virt before cold (MB) | Available at hot end (MB) | zstd decodes, full A+B |
|---|---:|---:|---:|---:|---:|
| Native LZ4 (no driver) | 0.45 [0.45, 0.45] | 33.0 [8.4, 56.2] | 413.0 [391.0, 413.8] | 256.9 [230.8, 278.2] | n/a (no driver) |
| `UseOriginalLz4` (was `LZ4Only`) | 0.45 [0.45, 0.45] | 30.8 [14.1, 56.2] | 415.2 [412.5, 423.6] | 254.9 [217.0, 277.3] | 0 [0, 0] |
| `normal` (was `ts0`) | 0.45 [0.45, 0.45] | 17.1 [12.5, 28.4] | 271.4 [261.9, 281.5] | 257.8 [240.7, 278.6] | 719,219 [685,844, 827,478] |
| `keep-in-ram` (was `ts1`) | 0.45 [0.45, 0.45] | 267.5 [264.0, 288.2] | 283.0 [280.2, 302.4] | 123.3 [84.4, 157.0] | 1,048,013 [944,673, 1,099,284] |
| `ts2` (removed) | 0.45 [0.45, 0.45] | 34.8 [24.7, 46.1] | 276.2 [270.6, 283.2] | 255.9 [243.2, 262.1] | 786,170 [764,352, 842,644] |

All 25 runs had **zero** data-integrity and error-counter failures: `bad=0` (both A passes and
cold revisit), `dec_err=0`, `lz4_fallback_errors=0` (old `fb_err`), `context_wait_failures=0`
(old `slot_miss`), and **0** new bugcheck / Event 41 records or dumps across all 25 boots. On
native LZ4 the driver is not loaded, so driver counters and decompression counts are `n/a` (not 0).

#### Benefits and costs side by side

Comparison rule used throughout: a pair is called **"no clear difference"** only when the
**median difference is under 10 %** relative to native **and** the **observed min–max ranges
overlap** (positive overlap width); all other cells are labeled `differs` with their exact median
change and ranges printed alongside (so cells with ≥10 % median difference but overlapping ranges
show both the magnitude and the overlap explicitly).

- **`normal` (zstd + native trim/aging, old `ts0`) vs native LZ4:**
  - *Benefits:* MC virtual size before cold revisit **−34 %** (-34.3 %, 271.4 [261.9, 281.5] vs 413.0 [391.0, 413.8] MB), total disk writes **−41 %** (-41.3 %, 166.7 [129.3, 242.6] vs 284.0 [253.3, 493.2] MB), and cold-page p99 **−44 %** (-43.9 %, 83.50 [80.50, 86.30] vs 148.80 [107.20, 160.60] µs). Observed ranges for all three do not overlap with native. Cold disk reads also drop from 105.8 [63.8, 168.3] to 47.2 [35.3, 67.1] MB (-55.4 % median change; ranges overlap slightly in 63.8–67.1 MB).
  - *Costs:* A sequential p99 is **2.5×** native (2.52×: 63.0 vs 25.0 µs, non-overlapping ranges), and A sequential mean is higher (2.16 vs 1.68 µs/page). **A random read shows no clear difference**: random p99 medians 20.20 vs 21.70 µs differ by 6.9 % (<10 %) with overlapping ranges (13.10–29.60 vs 21.00–25.30 µs; random mean medians are 1.98 vs 2.11 µs/page).
- **`UseOriginalLz4` (relaxed size limits, native LZ4, old `LZ4Only`) vs native — where the gain comes from:**
  - `UseOriginalLz4` lifts the same store size limits (`limits=3/3`) but keeps native LZ4 and installs no codec hooks. Its metrics sit right next to native LZ4: on every latency, store-size and write-volume row in the judgment table below it is **"no clear difference"** (median differences 0.5 % on MC virtual size, 4.2 % on writes, 2.0 % on seq p99, 5.6 % on cold p99 — all under 10 % with overlapping ranges). Cold disk reads have lower median (84.5 vs 105.8 MB) with wide overlap.
  - **Conclusion:** in this workload the observed gains of `normal` come from **zstd compression**, **not** from relaxing the size limits alone. **The earlier attribution that placed the root cause on StoreCap / size-limit relaxation is retracted.** (For `normal`, both the zstd codec and the relaxed limits are active together; `UseOriginalLz4` isolates the relaxed limits with native LZ4.)
- **`keep-in-ram` (old `ts1`, trim trampoline returns 0 for MC):**
  - *Benefits:* **almost no disk writes** — total writes median **8.2 MB** vs 166.7 MB on `normal` (-95.1 %) and 284.0 MB on native (-97.1 %); cold disk reads median **5.9 MB**; and the **lowest cold-page p99** of all five groups (**76.30 µs**, non-overlapping with native's 107.20–160.60 µs and below `normal`'s 83.50 µs). MC working set stays resident (median WS 267.5 MB vs virtual 283.0 MB).
  - *Costs:* **more decompression** — 1,048,013 [944,673, 1,099,284] vs 719,219 [685,844, 827,478] median zstd decodes over A+B (+45.7 % vs `normal`; A-only 442,098 [341,146, 471,686] vs 254,054 [209,221, 332,411], B-only 598,914 [571,247, 630,712] vs 474,720 [428,228, 493,782]); **higher everyday read latency** — A seq p99 70.70 vs 63.00 µs on `normal` (2.83× native), A rand p99 39.70 vs 20.20 µs, A means 3.00 µs (seq) / 2.87 µs (rand) vs 2.16 / 1.98 µs on `normal`; and **less available memory** at the end of the hot loop (**123.3 MB** vs 257.8 MB on `normal` and 256.9 MB on native). `keep-in-ram` skips both MC background trim and WSM-path aging; these measurements do not separate those two effects.

#### Corrected comparisons and `ts2` record

- **`ts2` was tried and did not work (experiment removed; cause undetermined).** `ts2` attempted to
  skip trim flags while leaving more aging flags intact. In the 5-run test it **failed to keep
  compressed pages in RAM**: median MC working set before cold revisit was only **34.8 MB**
  against **276.2 MB** MC virtual size (compare `keep-in-ram` at 267.5 MB),
  and its median total disk writes were **228.8 MB**, **higher than `normal`'s
  166.7 MB** (+37.3 % median change, ≥10 %, but ranges
  overlap: 214.6–238.9 vs 129.3–242.6 MB, overlapping over
  214.6–238.9 MB). `ts2` was therefore **removed** from the driver,
  IOCTL (`2` rejected) and CLI. **Why `ts2` failed to keep MC pages resident was not determined.**
- **Corrected judgments (superseding earlier summary-table mistakes):**
  1. **`ts2` cold-page p99 range overlaps native's.** `ts2` cold p99 range is **[83.1, 148.6] µs** and native's is **[107.2, 160.6] µs** — they **overlap** over 107.2–148.6 µs (41.4 µs wide). `ts2`'s median (88.1 µs) is 40.8 % below native's (40.8 % ≥ 10 %, so the strict `<10 %` + overlap rule does not label it "no clear difference" vs native — the two facts are both stated). Versus `normal` (83.5 µs), `ts2`'s median is only 5.5 % away with overlapping ranges (`no clear difference`).
  2. **All three zstd configs have A sequential p99 at 2.5–2.8× native, not 1.4–1.8×.** Medians: `normal` 63.0 µs (**2.52×**), `keep-in-ram` 70.7 µs (**2.83×**), `ts2` 68.0 µs (**2.72×**) vs native 25.0 µs. Any earlier "1.4–1.8×" figure was wrong and is corrected here.
  3. **Seq p50 of 0.6 vs 0.7 µs is one timer tick, not a difference.** Guest `QueryPerformanceFrequency` is 10,000,000 Hz (1 tick = 100 ns = 0.1 µs). `0.60` vs `0.70 µs` differ by **one tick (0.1 µs)** and their ranges overlap; they are treated as no difference.
  4. **Hot-page p99 has no discriminative power in this load.** B hot p99 is **0.45 µs [0.45, 0.45]** (the same 0.1 µs histogram bucket midpoint) in **all 25 runs of all five groups** — over 99 % of hot-loop touches hit resident RAM pages in this 3 GB setup. It cannot rank the configurations here and must not be cited as proof that all modes have identical real hot-path latency. Likewise, `A seq p50` / `A rand p50` are exact sample quantiles of QPC nanosecond deltas quantized to the 100 ns timer tick (not histogram midpoints).

Judgment table vs native LZ4 (`<10 %` median difference **and** overlapping ranges ⇒ `no clear difference`; percentages are exact median changes):

| Metric | `UseOriginalLz4` vs native | `normal` vs native | `keep-in-ram` vs native | `ts2` (removed) vs native |
|---|---|---|---|---|
| A seq p99 (µs) | no clear difference (+2.0%, med 25.50) | differs (+152.0%, med 63.00) | differs (+182.8%, med 70.70) | differs (+172.0%, med 68.00) |
| A random p99 (µs) | no clear difference (-9.7%, med 19.60) | no clear difference (-6.9%, med 20.20) | differs (+82.9%, med 39.70) | differs (+51.6%, med 32.90) |
| A seq mean (µs/page) | no clear difference (+4.8%, med 1.76) | differs (+28.6%, med 2.16) | differs (+78.6%, med 3.00) | differs (+44.6%, med 2.43) |
| A random mean (µs/page) | no clear difference (-5.2%, med 2.00) | no clear difference (-6.2%, med 1.98) | differs (+36.0%, med 2.87) | differs (+14.2%, med 2.41) |
| B cold p99 (µs) | no clear difference (+5.6%, med 157.20) | differs (-43.9%, med 83.50) | differs (-48.7%, med 76.30) | differs (-40.8%, med 88.10) |
| MC virtual before cold (MiB) | no clear difference (+0.5%, med 415.2) | differs (-34.3%, med 271.4) | differs (-31.5%, med 283.0) | differs (-33.1%, med 276.2) |
| B total disk writes (MiB) | no clear difference (+4.2%, med 295.9) | differs (-41.3%, med 166.7) | differs (-97.1%, med 8.2) | differs (-19.4%, med 228.8) |
| B cold disk reads (MiB) | differs (-20.1%, med 84.5) | differs (-55.4%, med 47.2) | differs (-94.4%, med 5.9) | differs (-52.1%, med 50.7) |

#### All 25 individual runs (no runs omitted or cherry-picked)

| Round #pos | Group | A seq p50 / p99 (µs) | A rand p50 / p99 (µs) | B cold p50 / p99 (µs) | Cold disk read MB | Total disk write MB | zstd decodes (A+B) |
|---|---|---|---|---|---:|---:|---:|
| R1 #1 | `keep-in-ram` | 0.60 / 71.40 | 1.20 / 50.20 | 0.60 / 75.10 | 8.2 | 21.1 | 1,048,013 |
| R1 #2 | `ts2` (removed) | 0.60 / 62.30 | 1.10 / 36.30 | 0.60 / 83.10 | 27.9 | 228.8 | 764,352 |
| R1 #3 | Native | 0.60 / 25.60 | 1.10 / 21.70 | 0.60 / 107.20 | 63.8 | 393.2 | n/a |
| R1 #4 | `normal` | 0.70 / 63.00 | 1.10 / 18.00 | 0.60 / 83.00 | 67.1 | 242.6 | 685,844 |
| R1 #5 | `UseOriginalLz4` | 0.60 / 25.50 | 1.20 / 24.80 | 0.60 / 171.90 | 72.1 | 436.8 | 0 |
| R2 #1 | `ts2` (removed) | 0.70 / 69.00 | 1.10 / 22.30 | 0.60 / 88.50 | 63.2 | 226.9 | 786,170 |
| R2 #2 | `keep-in-ram` | 0.60 / 70.70 | 1.10 / 26.20 | 0.60 / 74.50 | 5.2 | 7.8 | 996,146 |
| R2 #3 | `normal` | 0.70 / 48.70 | 1.10 / 20.20 | 0.60 / 83.50 | 47.2 | 166.7 | 699,102 |
| R2 #4 | Native | 0.70 / 23.40 | 1.10 / 21.10 | 0.60 / 160.60 | 153.3 | 284.0 | n/a |
| R2 #5 | `UseOriginalLz4` | 0.60 / 25.70 | 1.10 / 19.60 | 1.40 / 157.20 | 143.5 | 262.6 | 0 |
| R3 #1 | `UseOriginalLz4` | 0.70 / 21.00 | 1.10 / 16.60 | 0.70 / 184.00 | 84.5 | 260.4 | 0 |
| R3 #2 | `normal` | 0.60 / 69.80 | 1.10 / 20.30 | 0.60 / 86.30 | 54.8 | 225.8 | 827,478 |
| R3 #3 | Native | 0.60 / 24.10 | 1.10 / 21.00 | 0.60 / 152.40 | 99.5 | 262.0 | n/a |
| R3 #4 | `keep-in-ram` | 0.70 / 60.80 | 1.10 / 45.70 | 0.60 / 76.30 | 5.9 | 27.6 | 944,673 |
| R3 #5 | `ts2` (removed) | 0.60 / 68.00 | 1.10 / 15.00 | 0.60 / 148.60 | 87.5 | 214.6 | 775,317 |
| R4 #1 | `ts2` (removed) | 0.70 / 65.00 | 1.10 / 32.90 | 0.60 / 88.10 | 50.7 | 238.9 | 842,644 |
| R4 #2 | `UseOriginalLz4` | 0.60 / 26.70 | 1.10 / 21.60 | 0.60 / 116.40 | 74.5 | 295.9 | 0 |
| R4 #3 | `keep-in-ram` | 0.60 / 71.70 | 1.20 / 39.70 | 0.60 / 76.70 | 6.2 | 8.2 | 1,099,284 |
| R4 #4 | `normal` | 0.60 / 66.10 | 1.10 / 29.60 | 0.60 / 85.00 | 45.6 | 159.8 | 760,744 |
| R4 #5 | Native | 0.60 / 25.00 | 1.20 / 25.30 | 0.60 / 145.50 | 168.3 | 493.2 | n/a |
| R5 #1 | Native | 0.60 / 28.00 | 1.10 / 23.10 | 0.90 / 148.80 | 105.8 | 253.3 | n/a |
| R5 #2 | `normal` | 0.70 / 60.30 | 1.10 / 13.10 | 0.60 / 80.50 | 35.3 | 129.3 | 719,219 |
| R5 #3 | `ts2` (removed) | 0.70 / 68.20 | 1.10 / 38.20 | 0.60 / 87.30 | 44.8 | 237.2 | 797,641 |
| R5 #4 | `keep-in-ram` | 0.60 / 69.90 | 1.20 / 22.50 | 0.60 / 78.80 | 0.5 | 7.6 | 1,076,570 |
| R5 #5 | `UseOriginalLz4` | 0.60 / 24.90 | 1.10 / 16.00 | 0.60 / 147.40 | 142.8 | 466.4 | 0 |

## New vs old names

Windows kernel symbol names (e.g. `MiTrimOrAgeWorkingSet`, `LZ4_compress_fast_extState_fastReset`,
`RtlLz4HCCompress`, `SmPartition`, `PspSystemPartition`) are **unchanged**. Only this project's own
names, interfaces and stat output keys were renamed. Old names appear only in this name-mapping
table, in explicitly marked legacy-migration code, and verbatim inside [Historical verification
records](#historical-verification-records-pre-rename-builds) and [Historical
results](#historical-results-superseded-or-non-equivalent-measurements).

| Area | Old name | Current name / behavior |
|---|---|---|
| Project name | `zstdpoc` | **MemCompression++** (driver binary `zstdmem.sys`) |
| Project status wording | `PoC` / `Proof of concept` | `experimental` (`Experimental driver` / `Experimental build`) |
| Driver binary | `zstdpoc.sys` (`build/zstdpoc.sys`, `System32\drivers\zstdpoc.sys`) | `zstdmem.sys` (`build/zstdmem.sys`, `System32\drivers\zstdmem.sys`) |
| Service name | `zstdpoc` | `zstdmem` (`sc query zstdmem`, `sc stop zstdmem`, etc.) |
| Driver source file | `src/zstdpoc.c` | `src/zstdmem.c` (renamed with `git mv`) |
| Control tool source | `src/zstdctl.c` | `src/zstdmemctl.c` (renamed with `git mv`) |
| Control tool binary / CLI | `zstdctl` / `zstdctl.exe` | `zstdmemctl` / `zstdmemctl.exe` |
| Device name | `\Device\ZstdPoc` | `\Device\ZstdMem` |
| DOS symbolic link / Win32 open path | `\DosDevices\ZstdPoc` / `\\.\ZstdPoc` (`\\.\ZstdPoc\x`) | `\DosDevices\ZstdMem` / `\\.\ZstdMem` (`\\.\ZstdMem\x`) |
| Status registry key | `HKLM\SOFTWARE\ZstdPoc` (value `Status`) | `HKLM\SOFTWARE\ZstdMem` (value `Status`) |
| Service registry path | `HKLM\SYSTEM\CurrentControlSet\Services\zstdpoc` | `HKLM\SYSTEM\CurrentControlSet\Services\zstdmem` |
| Parameters registry path | `HKLM\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters` | `HKLM\SYSTEM\CurrentControlSet\Services\zstdmem\Parameters` |
| Default stats output file | `C:\zstdctl.txt` | `C:\zstdmemctl.txt` |
| Test signing certificate example | `CN=zstdpoc-test` (`zstdpoc-test.cer`) | `CN=zstdmem-test` (`zstdmem-test.cer`) |
| Stat key (stats line 2) | `pc_calls` | `dict_prefix_compress_calls` |
| Stat key (stats line 3) | `ks_old` | `prev_store_mb` (decimal MB, same value as `BootStatus` `prev_store_mb`) |
| Stat key (stats line 3) | `ks_now` | `current_store_mb` (decimal MB) |
| Stat key (stats line 3) | `ks_clamp` | `store_clamp_immediate` (hex) |
| Stat key (stats line 3) | `ks_chk` | `store_check_immediate` (hex) |
| Stat key (stats line 3) | `ks4` | `trim_entry_first_byte` (hex `e9`/`0`) |
| Stat key (stats line 3) | `trim_skip` (numeric `0`/`1`) | `trim_mode` (string `normal`/`keep-in-ram`, live value) |
| CLI mode command | `zstdctl ts0` | `zstdmemctl mode normal` (also boot default `normal`) |
| CLI mode command | `zstdctl ts1` | `zstdmemctl mode keep-in-ram` |
| Removed mode | `zstdctl ts2` / trim mode value `2` | Removed; CLI exits `2`; `IOCTL_SET_MODE` values `>= 2` rejected with `STATUS_INVALID_PARAMETER` (`trim_hook=1`) or `STATUS_INVALID_DEVICE_REQUEST` (`trim_hook=0`) |
| CLI query | `zstdctl` (stats) | `zstdmemctl [outfile]` or `zstdmemctl mode` (both dump counters) |
| Registry value | `StoreCapMB` | `MaxStoreSizeMB` (`install.ps1`/`patch_sizes.ps1` clean `StoreCapMB`) |
| Registry value | `VspfCapPages` | `MaxStorePagefilePages` (`install.ps1`/`patch_sizes.ps1` clean `VspfCapPages`) |
| Registry value | `LZ4Only` | `UseOriginalLz4` (`install.ps1`/`patch_sizes.ps1` clean `LZ4Only`; `install.ps1` keeps `UseOriginalLz4`) |
| Stat key | `fb_calls` | `lz4_fallback_calls` (count of LZ4 fallback reads, not an error) |
| Stat key | `fb_err` | `lz4_fallback_errors` (acceptance error counter, must be 0) |
| Stat key | `slot_miss` | `context_wait_failures` (acceptance error counter, must be 0) |
| `BootStatus` value | `RSDS_MISMATCH` | `KERNEL_BUILD_MISMATCH` (field `status=KERNEL_BUILD_MISMATCH`) |
| `BootStatus` field | `DONE` (bare token) | `status=DONE` (and other `status=<code>` values on failure) |
| `BootStatus` field | `rsds` | `kernel_match` (`kernel_match=ok`) |
| `BootStatus` field | `lk` | `page_locked` (`0` or `1`) |
| `BootStatus` field | `f` | `site_rvas` (4 call-site RVAs; order documented above) |
| `BootStatus` field | `n` / `nd` | `cctx` / `dctx` |
| `BootStatus` field | `csz` / `dsz` | `cctx_bytes` / `dctx_bytes` |
| `BootStatus` field | `p=111111` (6-bit per-hook bitmap, order `sf,sc,sd,sq,sh,shp`) | `codec_hooks=6/6` (**count** of active codec hooks out of 6 — not a per-site bitmap; `codec_hooks=2/6` = only the 2 decompression hooks active) |
| `BootStatus` field | `ks` (combined count of size + trim sites, 3 or 4) | split into `limits=N/3` (size-limit immediates) and `trim_hook=0/1` |
| `BootStatus` field | `mode` / `lz4only` | `use_original_lz4` (`0`/`1`) + `trim_mode` + `codec_hooks` (`mode=lz4only` → `use_original_lz4=1`; `mode=comp_rb` → `rollback=1` with `codec_hooks=2/6`; `mode=dec_partial` → `rollback=0`, `trim_hook=0` with `codec_hooks=1/6` (`status=DONE`) when one decompression hook remained, or `codec_hooks=0/6` with `status=FAIL_PATCH` and `DriverEntry` failure when no call-site or trim-entry write was ever attempted (`g_any_hook_written=0`)) |
| `BootStatus` field | `rb` | `rollback` |
| `BootStatus` field | `mb` / `vp` (hex) | `max_store_mb` / `max_vspf_pages` (decimal) |
| `BootStatus` field | `ksold` | `prev_store_mb` (decimal) |
| `BootStatus` field | `ks` (patched-site count, 3 or 4) | `trim_hook` (`1`/`0`); live trim-entry first byte is in `zstdmemctl` `trim_entry_first_byte` |
| `BootStatus` field | `dev` / `sym` | `device_status` / `symlink_status` |
| `BootStatus` field | `trim_mode` | `trim_mode` (same name; records `normal` or `keep-in-ram` at boot; runtime switches visible in live `zstdmemctl` `trim_mode`) |
| Internal C global | `g_trim_skip` | `g_mc_trim_mode` |
| Internal C functions | `ZcCompress0` / `ZcCompressP` | `zstd_compress` / `zstd_compress_dict` |
| Internal C functions | `ZcCompressHC` / `ZcCompressHCP` | `zstd_compress_hc` / `zstd_compress_hc_dict` |
| Internal C functions | `ZcDecompress0` / `ZcDecompressP` | `zstd_page_decompress` / `zstd_page_decompress_dict` |
| Internal C site variables | `sf` / `sc` / `sd` / `sq` / `sh` / `shp` | `site_compress_fast_reset` / `site_compress_dict_prefix` / `site_decompress` / `site_decompress_dict_prefix` / `site_compress_hc` / `site_compress_hc_dict_prefix` |

### Upgrading from a pre-rename `zstdpoc` installation (migration)

When `install.ps1` detects a legacy `zstdpoc` service (`sc query zstdpoc` succeeds or the
`HKLM\SYSTEM\CurrentControlSet\Services\zstdpoc` key exists), before installing `zstdmem` it:

1. Reads and remembers the user's `UseOriginalLz4` and `KeepInRam` DWORD values from
   `HKLM\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters` (absent values stay absent; explicit `0` is preserved as `0`).
2. Runs `sc.exe stop zstdpoc` and `sc.exe delete zstdpoc` (the loaded kernel image itself stays in memory
   until reboot because `DriverUnload` is `NULL`), and removes the legacy `Parameters` subkey and values,
   `BootStatus`, the `Services\zstdpoc` service key, and `HKLM\SOFTWARE\ZstdPoc` (including `Status`).
3. Removes `System32\drivers\zstdpoc.sys` (and any leftover `zstdpoc.prev.*.sys`). If `zstdpoc.sys` cannot
   be deleted directly because it is occupied, it is **renamed inside `drivers`** to
   `zstdpoc.prev.<8hex>.sys` and scheduled for deletion at next reboot via `MoveFileEx` with a real
   `IntPtr.Zero` `lpNewFileName` **on that `.prev` path only**. Deletion is **never** scheduled on the
   original `zstdpoc.sys` file name. Nothing is moved to `%TEMP%`.
4. Installs `zstdmem` normally, runs `patch_sizes.ps1`, and then writes the saved `UseOriginalLz4` and
   `KeepInRam` values into `HKLM\SYSTEM\CurrentControlSet\Services\zstdmem\Parameters`.
5. Prints `REBOOT REQUIRED` (both a `Write-Warning` and a plain console line) and exits `0`.

After the required reboot, the legacy `zstdpoc` service no longer exists, `zstdpoc.sys` is not loaded
(and `.prev` images scheduled for deletion are gone), and only `zstdmem` loads with the preserved
settings. If the driver was running in `normal` mode with `KeepInRam=1` unset, a legacy boot with
`KeepInRam` unset stays `normal`; if `KeepInRam=1` or `UseOriginalLz4=1` was set, the new `zstdmem`
boots into the exact same mode (`trim_mode=keep-in-ram` for `KeepInRam=1`, `use_original_lz4=1` with
`trim_mode=normal` and `trim_hook=0` for `UseOriginalLz4=1`).

### `uninstall.ps1` dual-name cleanup (`zstdmem` and `zstdpoc`)

`uninstall.ps1` always cleans **both** the current `zstdmem` installation and a pre-rename `zstdpoc`
installation (even if only one of them is present): for **each** name (`zstdmem` and `zstdpoc`) it runs
`sc.exe stop` / `sc.exe delete`, removes `Parameters` and its values, `BootStatus`, the service key
under `HKLM\SYSTEM\CurrentControlSet\Services\`, and `HKLM\SOFTWARE\ZstdMem` / `HKLM\SOFTWARE\ZstdPoc`
(including `Status`), and removes `System32\drivers\zstdmem.sys` / `System32\drivers\zstdpoc.sys` using
the same rule: direct `Remove-Item` first; if occupied, rename inside `drivers` to
`<name>.prev.<8hex>.sys` and call `MoveFileEx(IntPtr.Zero, MOVEFILE_DELAY_UNTIL_REBOOT)` on the renamed
`.prev` file **only** — never scheduling deletion of an original `.sys` file name, so uninstalling and
reinstalling before a reboot is safe.

Note: unrelated same-named local variables that were never hook-site labels (PE section header
pointer `sh` in `zp_text_init` and security descriptor pointer `sd` in device-ACL setup) were
intentionally left untouched by the internal rename. Stat struct field order and field sizes
are unchanged, so `IOCTL_GET_STATS` keeps the exact same binary layout.

## Historical verification records (pre-rename builds)

> **Historical record — old names intentionally retained:** the two subsections below are
> records of VM verification runs performed **before** the `zstdmem` / MemCompression++ rename
> (on the earlier `zstdpoc` packages). Old names such as `zstdpoc`, `ZstdPoc`, `zstdctl`,
> `trim_skip` and phrases like "this review round" (referring to that earlier review round) are
> preserved **unchanged** in the records below for traceability and refer to the legacy names in
> [New vs old names](#new-vs-old-names), **not** to the current `zstdmem` package.

### VM verification of the previous post-rename build (`916e42b`, pre-review-round package)

The runs in this subsection were executed **before this review round's four commits**, on the
earlier rebuilt, signed post-rename package (an earlier "Commit 3" from the rename branch, not
this branch's installer commit) — kept for history. This round's package verification is in the
next section. These runs used the **signed package** (`.sys` SHA-256
`FBAF5102AE89AC424D6F73935791D3BF602B19933F4E84F831B44634FCA5A304`) with the new names and default `normal` trim mode. They were **acceptance
checks for that package**, separate from the five-group dataset above. The VM has
**fixed 16 GB pagefile** for the A+B runs (same 3 GB / 8 vCPU / 26H2 VM), and was restored to
`AutomaticManagedPagefile=True` with the official driver afterwards.

1. **Build & static checks:** `./build.sh rebuild` with **0 warnings / 0 stderr**; `src/zstdpoc.c`
   and `src/zstdctl.c` also compile clean with `-Wall -Wextra -Werror`; driver imports only from
   `ntoskrnl.exe`. (Internal rename commit's `.text` was verified byte-identical before and after.)
2. **`install.ps1` and `uninstall.ps1` each run end-to-end (real child PowerShell):**
   - Seeded legacy values `StoreCapMB=777`, `VspfCapPages=888`, `LZ4Only=1` and stale
     `BootStatus='STALE_SENTINEL_OLD'` before install (seeding `Parameters` first also creates a
     bare `Services\zstdpoc` registry key with no SCM record — a case where an earlier draft of
     `install.ps1` skipped `sc.exe create`; the fixed `install.ps1` now registers with SCM based
     on `sc.exe query`, checks exit codes and sets `Type=1`). `install.ps1` exited `0`, installed
     the exact signed `.sys` (SHA-256 verified), left SCM `sc query` succeeding **before** reboot,
     wrote `MaxStoreSizeMB` and `MaxStorePagefilePages`, and **removed all three legacy values and
     the stale `BootStatus`**. After reboot ≥90 s,
     `status=DONE codec_hooks=6/6 limits=3/3 trim_hook=1 trim_mode=normal use_original_lz4=0`,
     `zstdpoc` service `RUNNING`, `mod_check` `zstdpoc_loaded=1`, no new bugcheck/Event 41.
   - Re-seeded legacy values, ran `uninstall.ps1` (`sc delete exit code: 0`):
     `service/Parameters/BootStatus/HKLM\SOFTWARE\ZstdPoc cleaned; driver file state: removed_now_or_absent`. Registry `Parameters` key, `BootStatus` and `HKLM\SOFTWARE\ZstdPoc`
     were gone immediately; because `DriverUnload=NULL` the running driver stayed loaded until
     reboot (SCM delete-pending). **After reboot** `sc query zstdpoc` failed (non-zero exit),
     `mod_check` reported `zstdpoc_loaded=0`, `.sys` was absent on disk and no `BootStatus` or
     `Parameters` key existed. No new bugcheck events.
3. **Three boot configurations (each after its own fresh reboot, ≥90 s settle, same A and B
   commands/parameters as the 25-run test above):**
   - **`normal` (boot default, not manually set):** `zstdctl` precheck `trim_skip=0`;
     `BootStatus` `status=DONE page_locked=1  ntbase=0xfffff8068ce00000 kernel_match=ok site_rvas=0x4ea9d2/0x4ea9c0/0x4eabf5/0x4eabe9 cctx=16 dctx=64 cctx_bytes=0x12018 dctx_bytes=0x176e0 codec_hooks=6/6 limits=3/3 trim_hook=1 trim_mode=normal use_original_lz4=0 rollback=0 max_store_mb=131072 max_vspf_pages=4194304 prev_store_mb=0 device_status=0x0 symlink_status=0x0`.
     A+B completed with `bad=0`, `cold_bad=0`, `dec_err=0`, `lz4_fallback_errors=0`,
     `context_wait_failures=0` (`Δzstd comp_calls` > 0, `Δhc_calls` > 0); this single-run check is
     a functional acceptance pass, not an additional timing sample added to the 5-run medians.
     Reference points from this single boot: A seq mean / p99 = 2.48 / 67.00 µs,
     A rand mean / p99 = 2.37 / 20.70 µs, B cold p99 =
     76.80 µs. `zstdctl` CLI/IOCTL checks also passed (new counter keys
     present, old `fb_calls`/`slot_miss`/`fb_err` keys absent; `ts0`/`ts1`/`ts2` and invalid `mode`
     values exit `2` without creating files; raw IOCTL values `2` and `99` rejected with
     `win32_err=87` (`ERROR_INVALID_PARAMETER`) leaving `trim_skip` unchanged).
   - **`keep-in-ram` (boot default `normal` first, switched to `keep-in-ram` at 40.8 s after boot, matching the 5-group `ts1` timing):**
     `zstdctl mode keep-in-ram` returned exit `0` and live `trim_skip=1`. A+B completed with
     `bad=0`, `cold_bad=0` and all error counters `0`. **MC WS ≈ MC Virt** verified: before cold
     revisit MC WS was **273.2 MB** vs MC virtual
     **289.5 MB** (**94.4 %**), and after cold
     revisit 276.0 MB vs 292.2 MB —
     consistent with the 5-run `ts1` medians (~94.5 % resident). Timing matters: `keep-in-ram` only skips
     *future* `MiTrimOrAgeWorkingSet` trims for MC; pages already written to the pagefile before switching
     are not recalled. Switching during the first ~40 s of boot (before the post-boot compression burst
     pages MC pages out to the pagefile) is what keeps MC working set close to virtual size.
   - **`UseOriginalLz4=1` (registry DWORD before boot, same `.sys`):**
     `BootStatus` `status=DONE page_locked=1  ntbase=0xfffff8048a200000 kernel_match=ok site_rvas=0x4ea9d2/0x4ea9c0/0x4eabf5/0x4eabe9 cctx=16 dctx=64 cctx_bytes=0x12018 dctx_bytes=0x176e0 codec_hooks=0/6 limits=3/3 trim_hook=0 trim_mode=normal use_original_lz4=1 rollback=0 max_store_mb=131072 max_vspf_pages=4194304 prev_store_mb=0 device_status=0x0 symlink_status=0x0`. Contexts were still preallocated (`cctx=16`, `dctx=64`).
     `zstdctl mode keep-in-ram` failed cleanly (exit `1`) and left `trim_skip=0`. A+B completed
     with `bad=0`, `cold_bad=0` and `dec_err=0`, `lz4_fallback_errors=0`,
     `context_wait_failures=0`; zstd counters `Δcomp_calls`, `Δhc_calls`, `Δdec_calls` were all
     **0** over the whole workload (100 % native kernel LZ4 compress/decompress).
4. **Forced failure of hook #1 (`site_compress_fast_reset`) and hook #6 (`site_compress_hc_dict_prefix`)
   — no blue screen, old/fallback pages read cleanly:**
   - Debug fault-injection builds were compiled **outside this repository** from an exported
     snapshot of Commit 3 (the repo source contains no fault-injection hooks), forcing
     `zp_patch_hook(0, ...)` (hook #1, first compression hook) and `zp_patch_hook(5, ...)`
     (hook #6, last compression hook, after #1/#2/#5 were installed) to fail before writing.
   - In **both** cases the driver returned `STATUS_SUCCESS` and stayed loaded (`RUNNING`,
     `zstdpoc_loaded=1`), did **not** bugcheck (0 new Event 1001 / Event 41 / minidumps), rolled
     back compression hooks cleanly while keeping decompression hooks:
     - Hook #1 `BootStatus`: `status=DONE page_locked=1  ntbase=0xfffff804c0200000 kernel_match=ok site_rvas=0x4ea9d2/0x4ea9c0/0x4eabf5/0x4eabe9 cctx=16 dctx=64 cctx_bytes=0x12018 dctx_bytes=0x176e0 codec_hooks=2/6 limits=3/3 trim_hook=0 trim_mode=normal use_original_lz4=0 rollback=1 max_store_mb=131072 max_vspf_pages=4194304 prev_store_mb=0 device_status=0x0 symlink_status=0x0`
     - Hook #6 `BootStatus`: `status=DONE page_locked=1  ntbase=0xfffff800b1400000 kernel_match=ok site_rvas=0x4ea9d2/0x4ea9c0/0x4eabf5/0x4eabe9 cctx=16 dctx=64 cctx_bytes=0x12018 dctx_bytes=0x176e0 codec_hooks=2/6 limits=3/3 trim_hook=0 trim_mode=normal use_original_lz4=0 rollback=1 max_store_mb=131072 max_vspf_pages=4194304 prev_store_mb=0 device_status=0x0 symlink_status=0x0`
   - A+B on both degraded boots completed with `bad=0`, `cold_bad=0`, `dec_err=0`,
     `lz4_fallback_errors=0` and `context_wait_failures=0`; zstd compression deltas and zstd
     `dec_calls` deltas were both `0` (new pages were compressed by native LZ4 and read back
     via `lz4_fallback_calls` — native LZ4 pages counted on the LZ4 fallback counter by design,
     decoded by the kept decompression hooks forwarding to the original LZ4 decompressor —
     which is why `lz4_fallback_calls` is non-zero while `lz4_fallback_errors` stays `0`), and
     `trim_hook=0` prevented trim-skip in those degraded modes.

After verification the VM was restored to the official driver, `UseOriginalLz4` cleared,
`AutomaticManagedPagefile=True` and `Start=0` and rebooted cleanly (`status=DONE codec_hooks=6/6`,
`trim_mode=normal`, no new crash events).

### VM verification of the pre-rename review-round package (KeepInRam, MDL/failure-path hardening, installer)

All results below are from this review round's commits on `zstd-hardening`, on the same
3 GB RAM / 8 vCPU VM with **fixed 16 GB pagefile** for A+B (`C:\pagefile.sys` 16384/16384 MB).
No fault-injection code was committed: fault-injection variants were built from exported snapshots
in a directory **outside this repository**, compiled with **0 warnings** (also clean under
`-Wall -Wextra -Werror`, stderr empty), signed with the same test certificate, and verified
independently with a **read-only external probe driver** (reads kernel `.text`/globals and
`EnumDeviceDrivers`, never writes kernel memory).

- **Official package hashes:** `.sys` SHA-256 `85C272E21E7097F46D8BC2C83D817BBE3CBF24FCA4E38B45A7ABA8C77589E180`, `zstdctl.exe` SHA-256 `45C0891723EB38DDC32814CD7F21E51ABF81A9C6EB489858B28F6187F3484F38`.
  Driver imports only from `ntoskrnl.exe`; MDL mapping arguments verified in compiled machine code
  (5th arg `BugCheckOnFailure` = `0`, 6th arg `Priority` = `0x40000010` = `NormalPagePriority | MdlMappingNoExecute`).
  Throughout all phases (all fault injections, A+B runs, reboots and install/uninstall tests) the
  crash baseline never moved: **Event 1001 = 8, Event 41 = 20**, the same **5 pre-existing minidumps**
  and **no `MEMORY.DMP`**.
- **Fault injection (all 5 variants built and tested, none in repo):**
  - **Inject a (hook written, verify fails, restore fails -> resident, no BSOD):** hook #1
    (`site_compress_fast_reset`) really was written into `ntoskrnl`, post-write verify was forced to
    report failure, and restore `wp_write` really failed. Result: driver stayed resident (`status=DONE`,
    `page_locked=1`, `rollback=2`, `codec_hooks=3/6`, `limits=3/3`, `trim_hook=0`, `trim_mode=normal`).
    External probe confirmed hook #1 call site still jumps to our `cave+0` thunk (restore genuinely
    failed, bytes stayed written), the other 3 compression call sites are byte-identical to stock,
    both decompression hooks are installed, and trim entry is stock. With `KeepInRam=1` set in this
    degraded boot, `KeepInRam` stayed `1` in registry but `trim_mode=normal` and live `trim_skip=0`
    before and after A+B (degraded mode forced `g_mc_trim_mode=0`). A+B passed (`bad=0`, `cold_bad=0`,
    `dec_err=0`, `lz4_fallback_errors=0`, `context_wait_failures=0`) with live zstd compression
    (`comp_calls` delta = 1,313,428) through the still-hooked `zstd_compress`. No blue screen.
  - **Inject b (both decompression hooks fail before writing -> fail, zero kernel changes):**
    `status=FAIL_PATCH`, `page_locked=0`, `codec_hooks=0/6`, `limits=0/3`, `trim_hook=0`, `rollback=0`,
    `prev_store_mb=0`; `DriverEntry` returned failure, service not `RUNNING` (`sc start zstdpoc` failed
    with exit 31), `zstdpoc_loaded=0` (`zstdctl` could not open the device). External probe
    (before and after explicit `sc start`) verified all three size-limit sites (`r_clamp`, `r_chk`,
    `r_vspf`), `SmPartition+0x8B4` (= 0, unchanged from clean baseline, never set to 131072),
    all six codec call sites, trim entry and cave bytes are byte-for-byte identical to a clean
    unpatched boot, context pools freed and `PAGE` unlocked. No blue screen.
  - **Inject c (mapping returns NULL -> clean failure without blue screen, two cases):**
    - *First mapping returns NULL (`fi_c1`):* `wp_write` cave write failed cleanly with
      `BugCheckOnFailure=0` and `Priority=0x40000010` (`fi_map_calls=1`, `fi_map_nulls=1`,
      `fi_bcf_bad=0`, `fi_prio_bad=0`); `status=FAIL_CAVE`, `page_locked=0`, `limits=0/3`,
      `codec_hooks=0/6`, driver unloaded (`zstdpoc_loaded=0`, `sc start` failed), kernel bytes and
      `SmPartition+0x8B4` identical to clean baseline. No blue screen.
    - *Second mapping returns NULL, first (`site_decompress`, hook #3) fails on write (`fi_c2`):*
      `g_any_hook_written` was set before the write attempt, so the driver stayed resident
      (`status=DONE`, `page_locked=1`, `codec_hooks=1/6` = only hook #4 active, `limits=3/3`,
      `trim_hook=0`, `trim_mode=normal`, `rollback=0`, `fi_map_nulls=1`, `fi_bcf_bad=0`, `fi_prio_bad=0`).
      External probe verified hook #3's 5 call-site bytes were **not modified** (equal to original
      `e8a2581c00`) while hook #4 points to `cave+48` and all four compression call sites are stock.
      A+B ran with native LZ4 compression and 1 decompression hook: `bad=0`, `cold_bad=0` and all
      error counters `0`, no blue screen.
  - **Inject d (deliberate exception inside `zp_seh_call6`):** a NULL-pointer read fault was
    triggered at `.Lzp_seh_b` inside `zp_seh_call6` (twice: direct call and via `wp_call_seh`).
    External probe of non-paged driver globals after boot read `zp_fi_d_ran=1`, `zp_fi_d_done=0`,
    `zp_fi_d_ret=0`, `zp_fi_d_wrc=0` (`wp_call_seh` returned `0`), `zp_fi_d_wout=0` (sentinel
    `0x1111111111111111` cleared to `0` by `zp_seh_call6`) and `zp_fi_seh_armed=0`; the target
    function's 64-bit magic return value was never produced. Normal boot succeeded (`status=DONE`,
    `codec_hooks=6/6`, `limits=3/3`, `trim_hook=1`), proving non-faulting `zp_seh_call6` calls also
    still work. No blue screen.
- **Boot modes of the official package (installed by running `install.ps1` in a real child
  PowerShell; `set_mode=''` precheck so no `zstdctl mode` command is ever issued):**
  - **`KeepInRam=1` from boot (`UseOriginalLz4` unset), A+B without manual switch:**
    `BootStatus` `status=DONE trim_hook=1 trim_mode=keep-in-ram codec_hooks=6/6`, live `zstdctl`
    `trim_skip=1` before and after A+B; external probe confirmed `MiTrimOrAgeWorkingSet` entry
    begins with `E9` jumping to our `cave_ts` trampoline. Loaded `$dst` SHA-256 matched `85C272E21E7097F46D8BC2C83D817BBE3CBF24FCA4E38B45A7ABA8C77589E180`.
    A+B: `bad=0`, `cold_bad=0`, `dec_err=0`, `lz4_fallback_errors=0`, `context_wait_failures=0`,
    exit codes all `0`, no reboot during load. **MC WS close to Virt:** before cold revisit MC WS =
    **290.3 MB** vs MC Virt = **290.2 MB** (**100.0%**), after cold revisit **303.6 MB** vs
    **303.6 MB** (**100.0%**). Reference points: cold p99 98.60 us, total disk writes 7.57 MB,
    A seq p99 93.4 us.
  - **`KeepInRam=1` together with `UseOriginalLz4=1` (override check):** `BootStatus`
    `trim_mode=normal`, `trim_hook=0`, `use_original_lz4=1`, `codec_hooks=0/6`, `limits=3/3`,
    live `trim_skip=0`, while registry `KeepInRam` remained `1`. External probe confirmed all six
    codec call sites and trim entry are byte-identical to stock (caps only). `KeepInRam` is forced
    to `0` in non-full-zstd mode.
  - **`normal` from boot (`KeepInRam` and `UseOriginalLz4` unset), A+B:** `trim_mode=normal`,
    `trim_hook=1`, live `trim_skip=0` before and after A+B; `bad=0`, `cold_bad=0` and all error
    counters `0` (`comp_calls` delta = 2,135,669, real zstd compression). Reference points:
    cold p99 303.00 us, total disk writes 241.27 MB, A seq p99 85.6 us (single acceptance
    run, not added to the 5-run medians).
- **Installer and uninstaller live tests (real child `powershell.exe` 5.1):**
  - `install.ps1` UTF-8 **with BOM**: Git blob begins with `EF BB BF`; parses with **0 errors** in
    PS 5.1 on both host and guest and matches localized bcdedit `testsigning` labels. `MoveFileEx`
    passes a true `NULL` `lpNewFileName` (`IntPtr.Zero` inside C#, with `GetLastWin32Error` read
    immediately there) because PowerShell marshals `$null` into a C# `string` parameter as `""`
    (empty string), which made `MoveFileEx` fail with `ERROR_PATH_NOT_FOUND` (3) in the first live
    run here — caught by VM verification and fixed before the passing run below.
  - **Overwrite running driver, zero leftover files:** installing over the running driver with
    `KeepInRam=1` set preserved `KeepInRam=1`, put the new file on disk and loaded it after reboot
    (`trim_mode=keep-in-ram`). With an external process holding `$dst` open with `FileShare`
    `Read|Delete` (verified to make `Copy-Item` fail with sharing violation while still permitting
    rename and hashing), `install.ps1` renamed the old image **inside `drivers`** to
    `zstdpoc.prev.<8hex>.sys` (never TEMP), copied the new image, and scheduled reboot deletion with
    `MoveFileEx` (`MOVEFILE_DELAY_UNTIL_REBOOT`): `PendingFileRenameOperations` contained the
    `.prev` path and the running driver stayed loaded. **After releasing the handle and rebooting:**
    `$dst` SHA-256 equals the new image, `zstdpoc.prev*` files in `drivers` = **0**, `zstdpoc*` files
    in `drivers` = **only `zstdpoc.sys`**, `PendingFileRenameOperations` has no `.prev` entries, and
    no `zstdpoc*` files were left in TEMP (`C:\Windows\Temp`, process TEMP, user TEMPs).
  - **Rollback on new-file copy failure:** with `$dst` locked, the first real `Copy-Item` failed
    (sharing violation -> rename), and the second `Copy-Item` wrote 2048 partial bytes and threw
    `IOException`: `install.ps1` deleted the partial `$dst`, renamed the old image back to `$dst`
    and verified SHA-256 (`$dst` hash exactly restored, `.prev` count `0`, no TEMP residue).
  - **Non-target failures do not rename:** `Copy-Item` throwing `0x80070020` (sharing-violation code)
    while `$dst` is actually writable, `Copy-Item` throwing `0x80070070` (`ERROR_DISK_FULL`), and a
    nonexistent `-Driver` path all exited non-zero with `$dst` byte-identical, `0` `.prev` files and
    no pending rename entries.
  - **`uninstall.ps1` cleans `KeepInRam`:** with `KeepInRam=1` set, `uninstall.ps1` exited `0` and
    removed `Parameters`, `KeepInRam`, `BootStatus` and `HKLM\SOFTWARE\ZstdPoc`. After reboot
    `sc query zstdpoc` failed, `zstdpoc_loaded=0` (also confirmed absent via `EnumDeviceDrivers`),
    `zstdpoc.sys` was gone from `drivers`, and no new crash events occurred.

After all tests the VM was restored: official package re-installed via `install.ps1` (default `-File`
invocation), `KeepInRam`/`UseOriginalLz4` unset, `AutomaticManagedPagefile=True` restored, external
probe driver unloaded and deleted (`sc query zpreprobe` fails and module absent from
`EnumDeviceDrivers`), and cleanly rebooted into `status=DONE codec_hooks=6/6 limits=3/3 trim_hook=1
trim_mode=normal` with all error counters `0` and unchanged crash counts.

## Historical results (superseded or non-equivalent measurements)

> **Historical record — old names intentionally retained:** old interface and device names
> from earlier builds (including `zstdctl` and `\\.\ZstdPoc` below) are preserved verbatim.
>
These older numbers are kept for traceability only and are **not** the current benchmark baseline.
They used different builds, an **auto-managed pagefile** (commit limit starting at 4350.7 MB and
auto-expanding via pagefile growth to ~10.8 GB), or earlier `BootStatus` formats.

### Earlier auto-managed-pagefile read-back (build `bebd117`, 3 runs per order, 6 passes)

`vmworkload` 2048 MB with 768 MB pressure, sequence `seq1, rand1, seq2, rand2, seq3, rand3`, clean boot per group with 90 s settle, `AutomaticManagedPagefile=True`
(commit limit 4350.7 MB):

| Metric | Native LZ4 | `ts0` (trim-skip off) | `ts1` (trim-skip on at the time) |
|---|---|---|---|
| `seq` mean (µs/page), runs 1/2/3 (avg) | 2.11 / 1.50 / 1.42 (1.68) | 2.56 / 2.76 / 1.54 (2.29) | 4.13 / 3.24 / 3.19 (3.52) |
| `seq` p99 (µs/page), runs 1/2/3 | 33.1 / 27.0 / 20.4 | 74.6 / 61.7 / 11.7 | 102.1 / 87.8 / 86.5 |
| `rand` mean (µs/page), runs 1/2/3 (avg) | 2.85 / 2.54 / 2.57 (2.65) | 2.90 / 2.89 / 2.94 (2.91) | 4.59 / 4.18 / 3.77 (4.18) |
| `rand` p99 (µs/page), runs 1/2/3 | 30.2 / 26.0 / 25.6 | 41.5 / 38.3 / 29.1 | 75.0 / 51.0 / 33.8 |

Weighted zstd compression over those 6 runs: `ts0` 3,326,466 `comp_calls` at 631.7 B/page;
`ts1` 3,731,560 `comp_calls` at 611.6 B/page. Superseded as the main result by the 25-run
fixed-16 GB pagefile comparison above (which also adds the `UseOriginalLz4` control).

### Earlier single-run Edge browser tests (`bebd117`, auto-managed pagefile)

Parameters: `MaxTabs=300`, `SettleSec=2` (15 s after first tab), Edge started with
`--disable-features=UseEcoQoSForBackgroundProcess`, stop when `FreePhysicalMemory < 6 MB`
(`free<6MB`), `n = 1` run per group on a separate clean boot.

| Group (`bebd117` labels) | Final tabs | Stop reason | Min free physical | Peak MC WS / Virt (MB) |
|---|---:|---|---:|---|
| Native LZ4 | 143 | `free<6MB` | 2.3 MB | 1170.7 / 1381.2 |
| `ts0` | 199 | `free<6MB` | 5.3 MB | 1397.6 / 1571.9 |
| `ts1` | 135 | `free<6MB` | 5.2 MB | 838.9 / 838.9 |

Post-hoc 1-second telemetry repeats on the **same binary and parameters** gave **`ts1` = 164 tabs
and `ts0` = 214 tabs** — drifts of **+29 and +15 tabs** with no driver change. Why the tab counts
are **not** treated as capacity differences attributable to zstd:

1. **`n = 1` and `free<6MB` is a transient single-sample dip, not a steady wall.** `FreePhysicalMemory`
   counts Free+Zero pages (excludes Standby) and was sampled once per tab. In the telemetry
   repeats both groups' per-second `free_mb` was `< 6 MB` for **78.7 %** (`ts1`: 374/475) and
   **78.6 %** (`ts0`: 477/607) of all 1-second samples, yet only the final browser row had
   `free_mb < 6 MB`: `ts1` dipped to `0.7 MB` at tab 164 and rebounded to **`162.2 MB`** ~1 s later;
   `ts0` dipped to `4.6 MB` at tab 214 and rebounded to **`155.7 MB`** ~1 s later. At stop, commit
   free still held **808.8 MB** (`ts1`) and **1087.1 MB** (`ts0`).
2. **The first 100 tabs are identical in process count and commit load; after ~100 tabs Edge
   packs processes differently.** In the telemetry re-runs:

   | Tab | `edge_procs` (`ts1` / `ts0`) | `commit used` MB (`ts1` / `ts0`) | abs(diff) MB | `commit limit` MB (`ts1` / `ts0`) |
   |---:|---:|---:|---:|---:|
   | 20 | 28 / 28 | 3754 / 3744 | 10 | 4351 / 4351 |
   | 40 | 48 / 48 | 5527 / 5517 | 10 | 5825 / 5853 |
   | 60 | 54 / 54 | 5501 / 5458 | 43 | 6382 / 6357 |
   | 80 | 59 / 59 | 5673 / 5702 | 29 | 6498 / 6438 |
   | 100 | 63 / 63 | 5857 / 5839 | 18 | 6635 / 6586 |

   Commit used differs by **at most 43 MB** (**0.74 %–0.78 %**, **< 1 %**) at tabs 20–100. After
   tab ~100 the groups diverge (`edge_procs` 83 vs 65 at tab 120; 123 vs 105 at tab 160) and `ts0`
   shows more batch process-count drops (`proc_drops` = count of adjacent per-tab samples where
   total `msedge.exe` process count decreased: **9 for `ts0`**, including 108→80 between tabs
   163→164 and 70→53 at 107→108, vs **5 for `ts1`**, all before tab 88). Whether each drop was
   renderer consolidation or pressure eviction/restart was not recorded.
3. **At stopping point the process counts and commit loads are nearly equal.** `ts1` stopped at
   164 tabs with **127** Edge processes and **9,967 MB** commit used (on 10,777 MB commit limit);
   `ts0` stopped at 214 tabs with **125** Edge processes and **9,700 MB** commit used (on 10,797 MB
   commit limit) — only **2 processes** and **~267 MB (~2.7 %)** apart despite 50 more tabs. The
   difference largely reflects how Edge packs tabs into renderer processes, so **tab count
   differences cannot be read as capacity differences**. Renderer-only process counts
   (`--type=renderer`) and Edge internal tab-discard flags were **not collected**.
4. Even if `ts1` or `ts2` had held more tabs in some setting, that would not isolate zstd codec
   from trim policy; `ts2` (retained aging) was tried later and did not keep MC pages resident
   (see main section; cause undetermined).

Earlier still, mixed Zstd + LZ4 HC builds reported 134 vs 120 tabs and were superseded because
their HC compression branches still wrote raw LZ4 pages (`bebd117` hooked all six format-0 sites
including both HC branches so `fb_calls=0` during steady state).

### Earlier counter-semantics correction (`Page Writes/sec` vs `Pages Output/sec`)

An earlier write-up inferred from the gap between `\Memory\Page Writes/sec` and
`\Memory\Pages Output/sec` that "most moved pages went into in-memory Store/Standby rather
than disk". **That inference was wrong and is retracted:** `Page Writes/sec` counts paging write
**I/O operations** per second, whereas `Pages Output/sec` counts **pages written to paging
file(s)** per second, and **writing pages into the compressed Store itself is not counted by
`Pages Output/sec`**. The directly supported observation was narrower: in `ts1` runs `comp_calls`
grew by millions while `Pages Output/sec` stayed at 0.0 and paging-file `% Usage` stayed near zero
— proving Store writes do not register in `Pages Output/sec`. For disk volumes use page/byte
counters with file/store attribution caveats, not I/O operation counts.

### Earlier branch verification records (pre-rename field names)

Before Commit 3 renamed `BootStatus` fields and Commit 1 removed `ts2`, this branch recorded
pre-rename VM checks (`BootStatus` then used `rsds=ok lk=1 p=111111 mode=zstd lz4only=0 rb=0 ks=4`):

- *Device ACL (unchanged code path, still applicable):* a standard local user (non-elevated,
  not in Administrators) gets `ERROR_ACCESS_DENIED` (5) opening both `\\.\ZstdPoc` and
  `\\.\ZstdPoc\x`, while Administrator gets a handle (`FILE_DEVICE_SECURE_OPEN` + SDDL).
- *Pre-existing zstd pages readable after compression rollback (unchanged decompression hook
  logic):* on a debug build with live rollback IOCTL, 515,396 zstd pages were compressed before
  live rollback (`rb_result=1`), then 393,216 held pages were read back with `bad=0` (11,013 zstd
  decompression calls proving retained zstd decode of pre-rollback pages), and subsequent new
  pages compressed via native LZ4.
- *Earlier `ts2` toggle test:* on an intermediate pre-removal build `zstdctl ts2` was accepted;
  `ts2` has since been **removed** (Commit 1) after failing in the 5-run test, and `zstdctl ts2`
  now exits `2` (verified on the current package above).

## Notes / limitations

- Format-0 (LZ4) path only. Pages compressed by LZ4 before load still decompress via LZ4.
- The kernel build is validated by RSDS; a different build is refused (`status=KERNEL_BUILD_MISMATCH`).
  The data offsets above remain tied to `10.0.26100.10248`; code/immediate sites are located by
  byte signature with no hard-coded-RVA fallback.
- **Worst-case decompression stack depth (static estimate):** about **2.3 KB** from the hook
  entry through the deepest zstd 1.6.0 path — `zstd_page_decompress` **2296 B**, `zstd_page_decompress_dict`
  **2312 B** (sum of saved-register/`sub rsp` frames — `0x40` and `0x50` at entry — plus 8-byte call
  return addresses along the longest direct/tail-call path; no `___chkstk_ms` or large local array
  in that reachable set; identical to the pre-rename frames). The stack pointer low-water mark was
  **not measured live** (pre-touch adds only a tiny `sink`/loop frame before `d_acquire`).
- **Trade-off — `PAGE` section lock:** locking the pageable `PAGE` section pins its **~4.36 MB**
  (`VirtualSize 0x45a928`) in memory for the lifetime of the boot whenever the driver is resident.
  `r_clamp` (`0xA4565C`) is in `PAGE`, so this removes page-fault risk on the `PAGE` write and
  prevents memory pressure from trimming the page and silently restoring `0x40000`.
- **PatchGuard / CET / HVCI scope:** PatchGuard is expected to be disabled on the test machine;
  writing `.text` via an MDL alias avoids `CR4.CET=1` `#GP(0)` on `CR0` writes but does not hide
  `.text` modifications from PatchGuard. If HVCI/VBS memory integrity is enabled, hypervisor-enforced
  code-page read-only protections still apply.
- **Still pending verification:**
  - multi-day (> 24 h) soaks, diverse physical RAM sizes / many concurrent workloads, and broader PatchGuard
    interactions (two separate ~4 h runs — one `normal` and one `keep-in-ram` — with zero blue screens and zero
    data/hard errors are documented below under *VM stability runs*, but do not replace multi-day coverage);
  - crafted `28 B5 2F FD`-prefixed raw LZ4 page test for the magic-collision fallback;
  - high-core-count (more than 32 logical CPUs / multi-NUMA) and Chinese-locale install script /
    testsigning detection tests (Chinese `testsigning` labels are handled in `install.ps1` but
    have not been exercised on a zh-CN system).
- Benchmarks here used one 3 GB VM and one corpus with fixed 16 GB pagefile. Other RAM sizes,
  pagefile configurations, corpora and kernels were not measured. Long-running stability beyond
  the two ~4 h VM runs above is not guaranteed. Test VM only. No warranty.

## VM stability runs (two modes, ~4 h each)

Two long-running VM runs were performed with the official build of `main`
(`8d71610`, `zstdmem.sys` SHA256 `747B890604D8CDEE6BCF767DE1E8E0599D39A917F66A4EA729267C731B5B748E`,
verified both on the host and inside the guest) on a 3 GB RAM / 8 vCPU test VM, with Windows Update
paused throughout. The workload loop is the same A+B round structure (sequential and random
4 KB anonymous page allocations plus cold-page revisit), **validating data content on every round**.

| mode (`trim_mode` verified live) | duration | completed rounds | compressed calls (`comp_calls` delta of completed rounds) | decompressed calls (`dec_calls` delta of completed rounds) |
|---|---:|---:|---:|---:|
| `normal` (`KeepInRam` absent, default) | **14,452 s** (≈ 4.01 h) | **173** | **290,829,275** | **94,545,242** |
| `keep-in-ram` (`KeepInRam=1` from boot) | **14,565 s** (≈ 4.05 h) | **177** | **345,633,308** | **140,060,700** |

- **Errors and crashes:** data-content errors = **0**, hard error counters (`dec_err`, `lz4_fallback_errors`,
  `context_wait_failures`) = **0** throughout both runs, and bugchecks / blue screens = **0** (Event 1001 = 8,
  Event 41 = 20 and the set of 5 historical minidumps were unchanged from before the runs; no `MEMORY.DMP`;
  the expected `boot_ticks` never changed during a load phase). `zstdmem` stayed loaded (`zstdmem_loaded` = 1
  on every sample). `comp_err` / `hc_err` rose as normal fallbacks for incompressible pages (compressed size
  above the `0xF90` target falling back to the native path), not data errors.
- **Nonpaged pool:** **no sustained rise / leak signature was observed** in either run. For `keep-in-ram`,
  nonpaged pool first/last 10-sample means were 122.08 MB → 131.84 MB (net +9.76 MB, range 102.54–146.05 MB;
  second-half slope 0.71 MB/h, last-hour slope −1.04 MB/h). For `normal`, nonpaged pool stayed in a bounded
  oscillation (range 101.7–167.3 MB; last-hour slope 2.05 MB/h, second-half slope 0.33 MB/h, below the
  sustained-growth criteria of net > 50 MB and slopes > 5 MB/h).
- **Host-monitor interruptions (stated explicitly for accuracy):** in **both** runs, the **host-side
  monitoring script** stopped early, while **the load inside the VM guest ran to completion**:
  - In the `normal` run, a host Python path-concatenation bug (`Path / 'live_' + ...` raising `TypeError`
    swallowed by `except`) prevented the host poller from reading the guest's `status` file, so it timed out
    ~25 minutes *after* the guest had already finished cleanly at 14,452 s and started its log-preservation
    procedure. The guest had never stopped and no crash or error occurred.
  - In the `keep-in-ram` run, severe **host physical-memory pressure** (~0.44 GiB free RAM on the host) caused
    the host shell/orchestrator process to be terminated by the host tooling at `t = 14,287 s` (round 175,
    all checks still 0). The guest-local monitor and workload runner continued independently inside the VM
    and completed normally at 14,565 s (`COMPLETED`, 177 rounds); the full logs were then retrieved as a
    single guest zip and all 177 rounds were audited before restoring settings.
  - **Scope caveat:** these are **single-VM, single-workload** results on a 3 GB / 8 vCPU VM with fixed 16 GB
    pagefile and one fixed corpus. They are **not** a general proof of stability across RAM sizes, hardware,
    workloads, or multi-day uptimes. After all runs the VM was cleanly restored to `normal` mode,
    `AutomaticManagedPagefile=True`, and the original Windows Update service start types (with Windows Update
    still paused as before).

## `tools/offset_finder` (offline site / offset analyzer, user-mode only)

`tools/offset_finder` is a **pure user-mode, offline** helper (`tools/offset_finder/README.md` has full docs).
Given a local `ntoskrnl.exe` and a **local** directory containing its matching `ntkrnlmp.pdb` (it refuses
`--pdb-dir` values containing `srv*` and never downloads symbols itself), it locates the 6 codec call sites and
target functions, `r_clamp`, `r_chk`, `r_vspf`, `r_ts`, `PspSystemPartition` and the `SmPartition` / `+0x8B4` /
`WorkingSetType` / `MemCompression` offsets, `cave` and `cave_ts`, cross-checks Zydis disassembly against the
PDB (or labels private structure fields **"single source only"** when absent from the public PDB), verifies the
call-site argument preparation and `0xF90` capacity constant against a saved baseline profile, and checks every
hard-coded byte / register / immediate / offset that the driver relies on (e.g. `r_vspf` destination must be
`RAX` for the fixed `B8 imm32 90 90` overwrite, `r_ts` first 5 bytes must be `48 89 5C 24 10`).

**"Tool says supported" does not mean "the driver supports this build".** The driver only patches
`10.0.26100.10248` (its `g_rsds_want` RSDS GUID + Age gate); even if `offset_finder` reports `支持` for
another kernel, the driver will refuse it with `KERNEL_BUILD_MISMATCH` unless the driver itself is adapted
and rebuilt. **Any kernel adaptation or change must first be validated in a test VM** (with test signing,
Secure Boot off and PatchGuard disabled, and a restorable VM snapshot) before trusting it elsewhere. Running
`offset_finder` never loads the driver, never touches kernel memory and never touches a VM.

