# zstdpoc — zstd in Windows Memory Compression (PoC)

A small kernel driver that switches the Windows **Memory Compression** store (Store Manager,
"format 0" = LZ4) from LZ4 to **zstd 1.6.0 level 1** — every page compressed into the
compressed store goes through zstd instead of LZ4 — plus a couple of store size-limit lifts.

> Proof of concept for x64 Windows 11. Baseline: kernel `10.0.26100.10248` (ntkrnlmp.pdb
> RSDS `21a72870-b43d-e2bd-731d-cbdaa3a5643f`, age 1). The driver checks that CodeView record
> at load; on any other kernel it patches **nothing** and reports `RSDS_MISMATCH`.
> It needs test signing, Secure Boot off and PatchGuard disabled (e.g. EfiGuard).
> **Unsupported, test VM only — can BSOD.**

## What it patches (at DriverEntry)

Every code patch site is located by a byte-signature scan of the ntoskrnl PE `.text` section
(bounded, page-validity guarded); there are **no hard-coded-RVA fallbacks**. If any required
site or trampoline cave is missing, the driver aborts before modifying the kernel and says so
in `BootStatus`. What is still bound to the exact kernel build (checked by the RSDS gate) are
the data-structure offsets and global pointers listed in the last row.

| # | site | effect |
|---|---|---|
| 1 | Store Manager format-0 codec call sites (6): `LZ4_compress_fast_extState_fastReset` (`sf`), `RtlLz4CompressDictPrefix` (`sc`), `RtlLz4Decompress` (`sd`), `RtlLz4DecompressDictPrefix` (`sq`), `RtlLz4HCCompress` (`sh`), `RtlLz4HCCompressDictPrefix` (`shp`) | all routed to zstd 1.6.0 level 1 (`ZcCompress0/P/HC/HCP`, `ZcDecompress0/P`). Both HC branches are intercepted; `SmGlobals+0x5DC` is left unchanged, so the kernel still selects HC but the requests go through zstd. Hooks are installed **decompression first** (`sd`, `sq`) and compression hooks (`sf`, `sc`, `sh`, `shp`) are installed **only if both decompression hooks succeeded**. Pages already in Store (and any pages written while only decompression hooks are active) are read through magic-based dispatch: zstd magic → zstd, otherwise original LZ4 (`g_orig_dec0`/`g_orig_decP`, `fb_calls`); a zstd-magic hit that fails zstd decode also falls back to LZ4 before returning `0xC00004E0`. A zstd decompressed length other than 4096 returns `0xC0000102`. |
| 2 | `SmPartition +0x8B4`, the `SmpDirtyStoreCreate` clamp immediate, the `SmStStart` check immediate | compressed-store size limit ← `StoreCapMB` (registry, default 128 GB) |
| 3 | `MiStoreExtendVirtualPagefile` | Virtual Store Paging File cap ← `VspfCapPages` (registry, default 16 GB) |
| 4 | `MiTrimOrAgeWorkingSet` entry trampoline (optional; installed only in full `zstd` mode) | Filter: `WorkingSetType == 0` (`[m+0xB8] & 0xF`, process working set) AND Memory Compression process (`[m+0x1FC]` = `EPROCESS.Flags3 & 0x40000000`, where `m` is `MMSUPPORT_INSTANCE*` = `EPROCESS+0x400`). Three-state driver flag `g_trim_skip` (**default `0`**): `0` = tail-jump to original (native trim and aging); `1` (`ts1`) = **return 0 immediately, skipping BOTH trim and WSM-path aging** (plus `0x8`/`0x10` access-bit capture/reset and `MiAgeAweRegions`, while non-hook paths like `MiSelfTrim`/`MiForcedTrim` are unaffected); `2` (`ts2`) = **skip trim only, keep aging** — clear trim bits `r8d &= ~0x385` (clears `0x1` trim amount, `0x4` EmptyWS, `0x80` file-pages trim (`MiTrimWorkingSet` mode 4), `0x300` no-steal trim (`0x100`/`0x200`, mode 2), keeping `0x7A` = `0x2`/`0x8`/`0x10`/`0x20`/`0x40` aging and access-bit flags) and tail-jump to the original function so the kernel executes its own `MiAgeWorkingSet`, lock/unlock, attach/detach and epilogue (locks/attaches stay paired, return value is native). `zstdctl ts0`/`ts1`/`ts2` only writes `g_trim_skip`; `.text` is never rewritten at runtime. |
| — | data offsets tied to the RSDS-validated build: `PspSystemPartition` (`0xFC7EE0`), `SmPartition` (`+0x18`), its store size (`+0x8B4`), the `MiTrimOrAgeWorkingSet` site signature | validated by the RSDS check above |

Compression uses statically allocated, non-paged (`NonPagedPoolNx`) zstd contexts created with
`ZSTD_initStaticCCtx`/`ZSTD_initStaticDCtx` at load and handed out through a lock-free slot
bitmap; there is no pool allocation on the compress/decompress path. Decompression stays at the
**caller's IRQL** (it never raises IRQL): the compressed source is a user-mapped store page view
in the `MemCompression` address space whose pages can sit on the transition list (not resident),
so raising IRQL to `DISPATCH_LEVEL` around `ZSTD_decompressDCtx` turns a normal soft page fault
into bugcheck `0xD1` (observed and root-caused with WinDbg on an earlier build). Before acquiring
a DCtx slot (`d_acquire()`) and only while `KeGetCurrentIrql() <= APC_LEVEL`, `ZcDecompress0/P`
pre-touch every page of `src` (4 KB stride plus the last byte) with read-only `volatile` loads so
non-resident source pages fault in **before** a slot is held. Slot exhaustion is bounded by a
fixed pool of **64 preallocated DCtx slots** (~96 KB each, ~5.86 MiB non-paged pool) plus a bounded
`pause`-retry (up to 2000 tries) in `d_acquire()`; `slot_miss`/`d_err` count any final failure.

All ntoskrnl code/immediate writes go through `wp_write()` **via an MDL writable system alias**
(no CR0 access at all — safe when `CR4.CET=1`, where clearing `CR0.WP` would `#GP(0)`):
`MmIsAddressValid` is checked on **every** touched page up front, then `MmProbeAndLockPages` →
`MmMapLockedPagesSpecifyCache` with `MdlMappingNoExecute` (`0x80000000`; bit0 `BugCheckOnFailure`
= 0 so failure returns `NULL`) → `MmProtectMdlSystemAddress(mdl, PAGE_READWRITE)` (`PAGE_READWRITE`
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
clamp immediate `r_clamp` is at RVA **`0xA4565C`**, inside the **pageable `PAGE` section**
(`0x704000`–`0xB5E928`, `0x60000020`), whereas `r_chk` (`0x3E7E1C`), `r_vspf` (`0x4F6B88`), `r_ts`
(`0x2BA760`) and both trampoline caves are in **non-pageable `.text`** (`0x200000`–`0x70380D`).
`MmLockPagableDataSection` locks `PAGE` (`lk=1`) before scanning/patching so the `r_clamp` patch
cannot fault or silently roll back to `0x40000` on page-in after being discarded.

**Patch order, failure rollback and residency.** Decompression hooks (`sd`, `sq`) are patched
first, then compression hooks (`sf`, `sc`, `sh`, `shp`) — and only if both decompression hooks
succeeded. If any compression hook fails, no further compression hooks are installed and every
installed compression hook is rolled back to its saved original 5 bytes (verified by `memcmp`),
while the decompression hooks (`ZcDecompress0/P`) **stay installed**: zstd pages already in Store
still decode via zstd, and new native-LZ4 pages decode via the LZ4 fallback. Once **any** hook has
ever been written, `DriverEntry` **always returns `STATUS_SUCCESS`**, keeps `DriverUnload = NULL`,
leaves caves and the driver image resident and keeps `PAGE` locked (`zp_unlock_page()` is only
called on pre-hook failure exits where **zero** hooks were written). Degraded states are explicit
in `BootStatus` (`mode=` / `rb=` / `p=`). The overcommit PoC of earlier builds has been removed
(`g_oc_on = 0`); the commit limit stays stock.

The overcommit PoC of earlier builds has been removed (`g_oc_on = 0`); the commit limit stays
stock. `DriverUnload` is `NULL` on purpose: unloading while compressed pages reference the zstd
code would bugcheck, so the driver stays loaded until reboot.

## Requirements

- x64 Windows 11, kernel `10.0.26100.10248` (RSDS-validated; other builds are refused)
- **Test signing ON**, **Secure Boot OFF**
- **PatchGuard disabled** (e.g. [EfiGuard](https://github.com/Mattiwatti/EfiGuard)) — the driver
  patches `ntoskrnl .text`
- Build the driver and sign it yourself: see [BUILD.md](BUILD.md)

## Install

```powershell
# 1) build (see BUILD.md) -> build\zstdpoc.sys, build\zstdctl.exe
# 2) sign zstdpoc.sys with a trusted test certificate (see BUILD.md)
# 3) admin PowerShell:
powershell -ExecutionPolicy Bypass -File install.ps1 -Driver .\build\zstdpoc.sys
# 4) reboot (the service is Start=0); then:
reg query HKLM\SYSTEM\CurrentControlSet\Services\zstdpoc /v BootStatus
.\build\zstdctl.exe C:\zstdctl.txt ; type C:\zstdctl.txt
```

`install.ps1` prints Secure Boot / VBS+HVCI / BitLocker / signature status before installing,
enables test signing if needed (language-independent check), copies the driver to
`System32\drivers\zstdpoc.sys`, creates the `zstdpoc` kernel service (`Start=0`,
`ImagePath=\SystemRoot\System32\drivers\zstdpoc.sys`) and writes the size parameters
(`patch_sizes.ps1`, derived from RAM). It does not touch PatchGuard.

`BootStatus` normal-mode example:

```
ntbase=0xfffff... rsds=ok lk=1 f=0x4ea9d2/0x4ea9c0/0x4eabf5/0x4eabe9 csz=0x12018 dsz=0x176e0 n=16 nd=64 p=111111 mode=zstd lz4only=0 rb=0 ks=4 mb=0x20000 vp=0x400000 ksold=0x0 DONE dev=0x0 sym=0x0
```

- `rsds=ok`: baseline PDB GUID+Age matched; `lk=1`: `PAGE` section locked.
- `n` / `nd`: preallocated CCtx / DCtx slot counts (`nd` is fixed at 64; contexts are also allocated in `LZ4Only` mode).
- `p`: **six digits in fixed order `sf, sc, sd, sq, sh, shp`** indicating hooks **currently active** (`1` = active, `0` = not active). `p=111111` = all six active; `p=000000` = `LZ4Only` (or `FAIL_PATCH` before any hook stuck); `p=001100` = only decompression hooks `sd` and `sq` active (compression rolled back / skipped).
- `mode`: `zstd` (normal 6-hook mode), `lz4only` (registry `LZ4Only=1`), `comp_rb` (compression hook failure → compression hooks rolled back, decompression hooks kept), `dec_partial` (decompression hooks not both installed → **no** compression hooks installed).
- `lz4only`: `0` or `1` (`LZ4Only` registry value). `rb`: rollback/status code — `0` = none, `1` = compression hooks rolled back cleanly (bytes verified original, decompression kept), `2` = compression rollback restore verification failed (driver still stays resident and reports it; `p=` shows per-hook state), `3` = store-size patches failed verification and were rolled back. In normal `zstd` mode `rb` may also be `3` while `p=111111` (codec hooks intact, size patches reverted).
- `ks`: count of active store-size/trim hook sites (`r_clamp`, `r_chk`, `r_vspf` immediates plus `r_ts` trampoline → `4` in normal `zstd` mode with trim trampoline installed, `3` when size patches applied without `r_ts` trampoline such as `LZ4Only` mode, `comp_rb`/`dec_partial` degraded modes, or trim-trampoline write failure). `ksold` is the pre-patch `StoreCapMB` (`SmPartition+0x8B4`).
- Failure tokens **before any hook is written** (kernel left unpatched, `PAGE` unlocked, `DriverEntry` returns failure): `RSDS_MISMATCH`, `ABORT_PAGELOCK`, `ABORT_SIG`, `ABORT_CAVE`, `ABORT_DEC`, `ABORT_SMP`, `ABORT_CTX`, `FAIL_CAVE`, and `FAIL_PATCH` (only reachable if both decompression `patch_call`s failed **without writing any hook**). Once any hook is written, `DriverEntry` always ends in `DONE` and returns `STATUS_SUCCESS` with explicit `mode`/`rb`/`p` values.

## Uninstall

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File uninstall.ps1   # admin; reboot afterwards
```

`DriverUnload` is `NULL`, so `sc stop` does not unload the running driver; the kernel stays
patched until the next reboot.

## Registry parameters (optional)

`HKLM\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters` (read at `DriverEntry`; defaults apply when a value is absent):

```powershell
# enable "relax caps only, keep LZ4" control mode (admin PowerShell, then reboot):
New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters" -Force | Out-Null
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters" -Name LZ4Only -Type DWord -Value 1
# back to normal zstd mode (then reboot):
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters" -Name LZ4Only -Type DWord -Value 0
```

| value | meaning | default | `patch_sizes.ps1` rule |
|---|---|---|---|
| `StoreCapMB` | per-process compressed-store size, MB | `0x20000` (128 GB) | `clamp(max(128 GB, 16 × RAM), 1 TB)` |
| `VspfCapPages` | Virtual Store Paging File cap, 4 KB pages | `0x400000` (16 GB) | `round_up_1GB(max(16 GB, 4 × RAM))`, ≤ `0xFFFFFFFE` |
| `LZ4Only` | DWORD mode switch: `1` = "relax size limits only, still LZ4" (same `.sys` as normal mode, **not** a separate build). Installs **no codec hooks** (`p=000000`, native kernel LZ4 compress and decompress) and **no trim-skip hook**; forces `g_trim_skip=0`; **still preallocates zstd CCtx/DCtx contexts**; still applies `StoreCapMB` / `VspfCapPages` size-limit patches; reports `mode=lz4only lz4only=1` in `BootStatus`. Read only at `DriverEntry` → change requires reboot | `0` | not set by `patch_sizes.ps1` (set manually) |

Lifting `StoreCapMB` costs non-paged pool for the per-store region pointer table
(`StoreCapMB × 8` pointers × 8 bytes): 8 MB at 128 GB, 32 MB at 512 GB (32 GB RAM),
64 MB at 1 TB (≥ 64 GB RAM) — see the header of `patch_sizes.ps1`.

## zstdctl

`zstdctl.exe [outfile]` — read driver counters (default output `C:\zstdctl.txt`):
`comp_calls/comp_bytes/comp_err` (zstd compress), `dec_calls/dec_bytes/dec_err` (zstd
decompress), `fb_calls/fb_err` (LZ4 fallback reads), `slot_miss` (DCtx slot acquire failures),
`hc_calls/hc_dict_calls/hc_err` (HC / HC+dict wrapper calls and errors), `ks_*` (store-size
patches), `ks4` (first byte at the trim site: `e9` = trampoline installed, `0` when trim hook not
installed), `trim_skip` (**`0` = native pass-through (default)**, **`1` = skip trim AND WSM-path
aging**, **`2` = skip trim only, keep aging**).

Runtime toggles: `zstdctl ts0` / `ts1` / `ts2` (sets `g_trim_skip` to 0 / 1 / 2; `.text` is not
rewritten). Values other than 0/1/2 are rejected by the driver (`STATUS_INVALID_PARAMETER`).
`ts0/ts1/ts2` fail cleanly when the trim-skip trampoline is not installed (e.g. `LZ4Only` mode or
`comp_rb` / `dec_partial` degraded modes), leaving `trim_skip` at `0`. `ws` and `wd <sec>` exist
only in a driver built with `-DZP_DEBUG_IOCTLS`; the default build rejects them. `wt0/wt1` and
`oc0/oc1` were removed.

The control device `\Device\ZstdPoc` is created with an explicit DACL granting only SYSTEM and
Administrators full access (SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`, protected DACL) **and**
`FILE_DEVICE_SECURE_OPEN` in `IoCreateDevice`, so the same DACL also applies to relative opens of
the device namespace such as `\\.\ZstdPoc\anything` (non-admin users cannot bypass the ACL via
a trailing path).

## Measured results (3 GB VM, Windows 11 26H2)

### Same-round comparison: native LZ4 vs pure zstd (`ts0` / `ts1`)

All three groups below ran on the **same VM** (VMware, Windows 11 26H2, kernel `10.0.26100.10248`,
**3 GB RAM = 3071 MB, 8 vCPU**) with the **pagefile enabled** (`AutomaticManagedPagefile=True`,
commit limit **4350.7 MB** — these runs are **with** a pagefile, not pagefile-less). Pure-zstd runs
used the `bebd117` build with all six format-0 hooks (`ZSTD` level 1, `SmGlobals+0x5DC` unchanged), 64
preallocated DCtx slots and decompression at the caller's IRQL (`PASSIVE_LEVEL`). **Note on `ts1` in this
historical table:** at `bebd117` the trim hook returned `0` from `MiTrimOrAgeWorkingSet` on every call for
Memory Compression, i.e. `ts1` here skipped **both** background trim and WSM-path `MiAgeWorkingSet` aging
(and access-bit handling); `ts2` did not exist in that build and is **not** represented below. Native LZ4 ran
with the `zstdpoc` service disabled (`Start=4`) and stock trim behavior. Earlier mixed-build
numbers (e.g. 134 vs 120 tabs, or zstd + LZ4 HC readback times) were superseded by this same-round
comparison because those builds still let the kernel's LZ4 HC branches write raw LZ4 pages.

Conditions were identical for every group:

- **Startup condition:** after boot, wait for guest IP to come up, then a fixed **90 s** settle
  before starting; `BootStatus` verified `rsds=ok lk=1 p=111111 nd=64 ... DONE`.
- **Read-back workload:** one clean boot per group, execution order `seq1, rand1, seq2, rand2,
  seq3, rand3` of `vmworkload.exe 2048 <seq|rand> <csv> 4000 768 C:\anon_pages.bin` (2048 MB
  working set, 768 MB extra pressure). Pure-zstd `ts0` set `trim_skip=0` (same trim policy as
  stock native LZ4); `ts1` kept driver default `trim_skip=1` at `bebd117` (Memory Compression working set
  trim **and** WSM-path aging skipped — see note above).
- **Edge browser capacity:** a *separate* clean reboot per run (IP + 90 s), `ts0`/`ts1` state
  verified before launch; same scheduled task/script for all groups (`MaxTabs=300`,
  `SettleSec=2` after each tab, 15 s after the first, Edge started with
  `--disable-features=UseEcoQoSForBackgroundProcess`, stop reason `free<6MB` = physical free
  `< 6 MB`). Browser numbers are **n = 1 run per configuration**.

#### Read-back latency (`vmworkload`, µs/page) and store size

`seq` and `rand` values below are listed in run-index order 1 / 2 / 3 within each mode.

| Metric | Native LZ4 (stock) | Pure zstd `ts0` (trim-skip off) | Pure zstd `ts1` (trim-skip on) |
|---|---|---|---|
| `seq` mean (µs/page), 3 runs (average) | 2.11 / 1.50 / 1.42 (**1.68**) | 2.56 / 2.76 / 1.54 (**2.29**) | 4.13 / 3.24 / 3.19 (**3.52**) |
| `seq` p99 (µs/page), 3 runs | 33.1 / 27.0 / 20.4 | 74.6 / 61.7 / 11.7 | 102.1 / 87.8 / 86.5 |
| `rand` mean (µs/page), 3 runs (average) | 2.85 / 2.54 / 2.57 (**2.65**) | 2.90 / 2.89 / 2.94 (**2.91**) | 4.59 / 4.18 / 3.77 (**4.18**) |
| `rand` p99 (µs/page), 3 runs | 30.2 / 26.0 / 25.6 | 41.5 / 38.3 / 29.1 | 75.0 / 51.0 / 33.8 |
| `before-read WS` range (MB, 6 runs) | 0.3–42.3 | 0.3 (all 6 runs) | 0.3–140.2 (`seq1` 140.2, `rand3` 3.1, rest 0.3) |
| Memory Compression working set before read (MB, range) | 170.3–191.5 | 66.2–143.1 | 251.3–280.4 |
| Memory Compression virtual size before read (MB, range) | 341.8–407.5 | 240.1–276.9 | 251.2–280.4 |
| `bad` / `dec_err` / `fb_calls` / `slot_miss` / `fb_err` | `bad=0` | all **0** | all **0** |

#### zstd compress activity during the read-back workload

Per-run deltas between the `zstdctl` snapshots immediately before and after that run
(`comp_calls` includes all four zstd compress wrappers; `hc_calls` is the subset routed via the
HC wrappers; pages that zstd cannot compress below capacity increment `comp_err` ~0.05–0.06 % and
are stored raw by the kernel, which also do not enter `ZcDecompress0`, together with pages
written out to the pagefile instead of the compressed store).

| Run | `ts0` Δ`comp_calls` | `ts0` B/page (`Δcomp_bytes/Δcomp_calls`) | `ts0` Δ`dec_calls` | `ts1` Δ`comp_calls` | `ts1` B/page | `ts1` Δ`dec_calls` |
|---|---:|---:|---:|---:|---:|---:|
| seq1 | 713,284 | 614.8 | 143,779 | 704,587 | 636.9 | 255,739 |
| rand1 | 591,951 | 565.8 | 99,487 | 621,764 | 577.1 | 170,595 |
| seq2 | 606,471 | 584.0 | 122,614 | 628,534 | 590.9 | 196,773 |
| rand2 | 460,028 | 708.9 | 72,699 | 660,824 | 593.4 | 134,934 |
| seq3 | 373,614 | 829.7 | 34,867 | 602,482 | 576.7 | 170,583 |
| rand3 | 581,118 | 581.0 | 61,072 | 513,369 | 708.8 | 109,701 |
| **Total / weighted mean** | **3,326,466** | **631.7 B/page** | **534,518** | **3,731,560** | **611.6 B/page** | **1,038,325** |

For both groups `hc_calls` rose (HC branch active: e.g. `ts0` `hc_calls` 61,953 → 1,569,112),
`ks_now` stayed `131072`, and `trim_skip` stayed at the configured value throughout.

#### Edge browser capacity

| Group | Final tabs opened | Stop reason | Min free physical during run | Peak MC WS / MC virtual (MB) | `zstdctl` after (errors) |
|---|---:|---|---:|---|---|
| Native LZ4 (stock) | **143** | `free<6MB` | 2.3 MB | 1170.7 / 1381.2 | n/a (driver not loaded) |
| Pure zstd `ts0` | **199** | `free<6MB` | 5.3 MB | 1397.6 / 1571.9 | `fb_calls=0 dec_err=0 slot_miss=0 fb_err=0` |
| Pure zstd `ts1` | **135** | `free<6MB` | 5.2 MB | 838.9 / 838.9 | `fb_calls=0 dec_err=0 slot_miss=0 fb_err=0` |

No run crashed or rebooted unexpectedly (zero new BugCheck / Event 41 / minidump records in every
boot).

**How to read these numbers honestly (with post-hoc A–D corrections):**

- Pure zstd does **not** beat native LZ4 on read-back latency in this pagefile-enabled workload:
  under the same trim policy (`ts0` vs native LZ4), mean read-back is **2.29 vs 1.68 µs/page**
  (`seq`, +36 %) and **2.91 vs 2.65 µs/page** (`rand`, +10 %), and `seq` p99 is also higher. Do not
  read any older mixed-build numbers as "pure zstd beats native LZ4 latency".
- **Do not read the `199 vs 143 (+39 %)` tab counts (or any single-pair `ts0`/`ts1` tab counts) as a
  proven capacity gain attributable to zstd.** Specific reasons, backed by follow-up 1-second
  telemetry re-runs on the same binary/parameters:
  1. **Each browser point is `n = 1` run.** Same binary (`bebd117`), same script and parameters gave
     `ts1 = 135, ts0 = 199` in one round and `ts1 = 164, ts0 = 214` in a repeat round with a 1-second
     lightweight sampler attached — drifts of **+29 and +15 tabs** with no driver change.
  2. **`free<6MB` is a transient single-sample dip, not a steady capacity wall.** The script stops on
     one `FreePhysicalMemory` sample `< 6 MB` taken once per tab. `FreePhysicalMemory` counts only
     Free+Zero pages (**excludes Standby**). In the repeat runs, both groups' `free_mb` was `< 6 MB`
     for **78.7 %** (`ts1`: 374/475) and **78.6 %** (`ts0`: 477/607) of all 1-second samples (54 and 52 of the last 60 samples respectively), yet in the per-tab browser script rows **only the final tab** had `free_mb < 6 MB` (1 of 164 and 1 of 214 rows): `ts1` dipped to `0.7 MB` at tab 164 and rebounded to
     **`162.2 MB`** ~1 s later (`final` snapshot, Edge still running); `ts0` dipped to `4.6 MB` at
     tab 214 and rebounded to **`155.7 MB`** ~1 s later. Commit limit had auto-expanded from
     4351 MB to ~10.8 GB via pagefile growth, and commit free still held ~809 / 1087 MB at stop.
  3. **Equal tab numbers are not equal load, and after tab ~100 process packing differs.** In the
     telemetry re-runs (`ts1` 164 tabs vs `ts0` 214 tabs):
     - **The first 100 tabs are essentially identical in process count and commit load.** At tab
       20 / 40 / 60 / 80 / 100 the total Edge process count (`edge_procs`) is **identical**
       between `ts1` and `ts0` (**28 / 48 / 54 / 59 / 63**), and `commit used` (sampler
       `commit_bytes` in bytes / 1 MiB, aligned to the browser row's millisecond timestamp via
       nearest-in-time 1 s sample) differs by **10 / 10 / 43 / 29 / 18 MB** — maximum **≤43 MB**,
       which is **0.74 %–0.78 %** of the ~5.5–5.9 GB commit used at those points (**< 1 %**):

       | Tab | `edge_procs` (`ts1` / `ts0`) | `commit used` MB (`ts1` / `ts0`) | `abs(diff)` MB | `commit limit` MB (`ts1` / `ts0`) |
       |---:|---:|---:|---:|---:|
       | 20 | 28 / 28 | 3754 / 3744 | 10 | 4351 / 4351 |
       | 40 | 48 / 48 | 5527 / 5517 | 10 | 5825 / 5853 |
       | 60 | 54 / 54 | 5501 / 5458 | 43 | 6382 / 6357 |
       | 80 | 59 / 59 | 5673 / 5702 | 29 | 6498 / 6438 |
       | 100 | 63 / 63 | 5857 / 5839 | 18 | 6635 / 6586 |
     - **After tab ~100 the groups diverge, and `ts0` shows batches of process exits.** At tab 120
       `edge_procs` is `83` (`ts1`) vs `65` (`ts0`) and commit used is `7113` vs `6016` MB; at
       tab 160 it is `123` vs `105`. Across the run, step-to-step drops in `edge_procs`
       (`proc_drops`, count of adjacent per-tab samples where total `msedge.exe` process count
       decreased — an indirect indicator, since Edge internal TabStrip discard flags and
       per-command-line `--type=renderer` counts were **not collected**) numbered **9 for `ts0`**
       (including a batch drop from **108 to 80 processes** between tabs 163→164, and 70→53 at
       tab 107→108) versus **5 for `ts1`** (all before tab 88). Whether each drop is deliberate
       renderer consolidation or pressure eviction/restart was not collected.
     - **At the stopping point the two groups have nearly the same process count and commit
       usage.** `ts1` stopped at 164 tabs (last browser row: `edge_procs` **127**, `commit_free_mb`
       **808.8 MB**; nearest 1 s sampler row at `05:36:08.563` `commit_bytes` = **9967 MB** commit
       used on **10777 MB** commit limit). `ts0` stopped at 214 tabs (last browser row: `edge_procs`
       **125**, `commit_free_mb` **1087.1 MB**; nearest sampler at `05:50:47.626` `commit_bytes` =
       **9700 MB** commit used on **10797 MB** commit limit) — the two groups are only **2
       processes** and **~267 MB (~2.7 %, from the same-instant sampler `commit_bytes`)** apart,
       despite a 50-tab difference.
     - **Conclusion:** the tab-count difference largely reflects **how Edge packs tabs into
       renderer processes**, not a measured difference in memory capacity, so **tab-count
       differences cannot be treated as capacity differences or attributed directly to zstd**.
       Renderer-only process counts and Edge's internal tab-discard flags were **not collected**.
- What **is** established for `ts1` (`trim_skip=1`, skipping both trim and WSM-path aging in that
  build) from Step-2 counter runs: Memory Compression working set stays resident (`MC WS ≈ MC
  Virt`, before-read `MC WS` `261.9–284.8 MB` on `ts1` with `MC WS == MC Virt` to 0.1 MB vs `ts0` before-read `MC Virt − MC WS` of `117.5–199.7 MB`), `\Memory\Pages
  Output/sec` stays `0` during `vmworkload`, and decompression calls increase (`Δdec_calls`
  **881,977** vs **525,474** summed over the 4 runs' own pre/post snapshots, +67.8 %; the 6-run table above shows `1,038,325` vs
  `534,518`), with higher read-back latency and two large single-page stalls (`405.66 ms` and
  `281.79 ms`) whose exact in-kernel wait site is **unknown** without stack/ETW capture.
  **Causal claims remain unproven:** "skipping aging itself caused the slowdown" is a **hypothesis**
  (no trim-only `ts2` multi-sample result yet — `ts2` was added precisely to test it), and
  "compression worker throttling" is likewise **unproven speculation** (per-second `comp_calls`
  rate and worker concurrency were not sampled; `ts1` MC virtual size still grew past 1.29 GB in
  the browser run, and 4-run total `comp_calls` was slightly higher on `ts1`: 2,668,872 vs 2,513,068).

### Counter semantics correction (`Page Writes/sec` vs `Pages Output/sec`)

Earlier analysis mistakenly compared `Page Writes/sec` with `Pages Output/sec` and inferred from
their gap that "most moved pages went into in-memory Store/Standby rather than disk". **That
inference was wrong and is retracted:**

- `\Memory\Page Writes/sec` is a count of **paging write I/O operations per second** (I/O count,
  not pages — a single I/O may write multiple pages).
- `\Memory\Pages Output/sec` is a count of **pages written to the paging file(s) on disk per
  second** (page count per second). **Writing pages into the Memory Compression Store itself is
  not a paging-file write and is not counted by `Pages Output/sec`.**
- Because units differ (I/Os vs pages), the numeric ratio between them cannot be used to estimate
  how many pages went to disk vs stayed in memory. What **is** directly supported by the `ts1`
  counters is narrower: `ts1` performed a large number of compressions (`comp_calls`/`hc_calls`
  grew by millions of pages) while `\Memory\Pages Output/sec` was **0.0**, which proves **writing
  into the compressed Store is not counted by `Pages Output/sec`**; and disk paging-file write
  activity (along with paging-file `% Usage`) stayed near zero on `ts1` in those runs. Page-level
  disk-paging volume should be read from page-based counters (and I/O byte counters with file/store
  attribution caveats), not from `Page Writes/sec` I/O counts.

## Notes / limitations

- Format-0 (LZ4) path only. Pages compressed by LZ4 before load still decompress via LZ4.
- The kernel build is validated by RSDS; a different build is refused. The data offsets in
  the table above remain tied to `10.0.26100.10248`. Every code/immediate site itself is located
  by byte signature with no hard-coded-RVA fallback.
- **Worst-case decompression stack depth (static estimate):** about **2.3 KB** from the hook
  entry through the deepest zstd 1.6.0 path — `ZcDecompress0` **2296 B**, `ZcDecompressP`
  **2312 B** (sum of saved-register/`sub rsp` frames plus 8-byte call return addresses along
  the longest direct/tail-call path; no `___chkstk_ms` or large local array in that reachable
  set). The stack pointer low-water mark was **not measured live** (pre-touch adds only a tiny
  `sink`/loop frame before `d_acquire`).
- **Trade-off — `PAGE` section lock:** locking the pageable `PAGE` section pins its
  **~4.36 MB** (`VirtualSize 0x45a928`) in memory for the lifetime of the boot whenever the
  driver is resident. `r_clamp` (`0xA4565C`) is in `PAGE`, so this removes page-fault risk on
  the `PAGE` write and prevents memory pressure from trimming the page and silently restoring
  the on-disk `0x40000` clamp. (Capacity code `r_chk`/`r_vspf` and `r_ts` are in `.text`.)
- **PatchGuard / CET / HVCI scope:** PatchGuard is still expected to be disabled (e.g. EfiGuard);
  writing `.text` via an MDL alias instead of `CR0.WP` avoids the `CR4.CET=1` `#GP(0)` problem
  with `CR0` writes, but does not hide `.text` modifications from PatchGuard. If HVCI/VBS memory
  integrity is enabled, hypervisor-enforced code-page read-only protections still apply.
- **VM-verified on this branch (3 GB / 8 vCPU Win11 26H2 VM, `10.0.26100.10248`, pagefile on
  (`AutomaticManagedPagefile=True`), built and signed with host test cert, testsigning on):**
  - *Normal `BootStatus`:* `rsds=ok lk=1 p=111111 mode=zstd lz4only=0 rb=0 ks=4 nd=64 ... DONE
    dev=0x0 sym=0x0`; `zstdctl` initial `trim_skip=0` (new default), `ks4=e9`, `ks_now=131072`.
  - *`ts0`/`ts1`/`ts2` toggles:* each returns `set_trimskip N -> ok` and reads back `trim_skip=N`
    (`0/1/2`) without touching `.text`; direct `DeviceIoControl(IOCTL_SET_TS)` with values `3` and
    `99` is rejected with `STATUS_INVALID_PARAMETER` (`GetLastError()=87`) leaving `trim_skip`
    unchanged. Removed commands `wt0`/`oc1` exit with code 2.
  - *`LZ4Only=1` registry mode (same `.sys`):* `BootStatus` shows `p=000000 mode=lz4only
    lz4only=1 rb=0 ks=3 ... DONE dev=0x0 sym=0x0` while still reporting allocated contexts
    (`n=16 nd=64`); `zstdctl ts1` fails (`STATUS_INVALID_DEVICE_REQUEST`) and leaves `trim_skip=0`;
    `vmworkload` 2048 MB (`seq` and `rand`) gives `bad=0` with `comp_calls`, `hc_calls`, `dec_calls`
    and `fb_calls` deltas all **0** (100 % native kernel LZ4 compress and decompress).
  - *Device ACL:* a newly created standard local user (`CheckTokenMembership` Administrators =
    false, `TokenIsElevated` = 0, verified via `LogonUser` + `CreateProcessAsUser`) gets
    `CreateFile` = `INVALID_HANDLE_VALUE` with `GetLastError()` = **5 (`ERROR_ACCESS_DENIED`)** on
    both `\\.\ZstdPoc` and `\\.\ZstdPoc\x`, while Administrator gets a valid handle; the
    temporary user was deleted after the test.
  - *Normal zstd workload:* `vmworkload` 2048 MB + 768 MB pressure (`seq` and `rand`) completes
    with `bad=0`, `dec_err=0`, `fb_err=0`, `slot_miss=0` (`comp_err` counts incompressible pages
    by design) and `fb_calls` delta = 0.
  - *Forced hook-failure fault-injection builds (debug-only, compiled outside this repository
    from an exported source snapshot; no test/diagnostic hooks in this repository):* simulated
    pre-write failure at `zp_patch_hook` for individual call sites, with real MDL writes and
    byte-for-byte (`memcmp`) rollback of all compression hooks already installed:
    | Injected failure | `p` | `mode` | `rb` | Residency & workload |
    |---|---|---|---|---|
    | #1 `sf` | `001100` | `comp_rb` | `1` | `STATUS_SUCCESS`, `DONE`, RUNNING; `bad=0`, new pages LZ4 (`d_comp_calls=0`), reads via kept `sd`/`sq` (`fb_err=0`) |
    | #2 `sc` (after `sf` written) | `001100` | `comp_rb` | `1` | same; `sf` restored byte-identically via MDL `wp_write` |
    | #6 `shp` (after `sf,sc,sh` written) | `001100` | `comp_rb` | `1` | same; all three prior compression hooks restored byte-identically |
    | #3 `sd` (`sq` succeeds) | `000100` | `dec_partial` | `0` | `STATUS_SUCCESS`, `DONE`, RUNNING; **zero** compression hooks installed; `bad=0` |
    | #4 `sq` (`sd` succeeds, symmetric check) | `001000` | `dec_partial` | `0` | `STATUS_SUCCESS`, `DONE`, RUNNING; `bad=0`, retained `sd` serves LZ4 fallback (`fb_err=0`) |
    All five fault-injection boots recorded **0** new BugCheck event-1001, 0 event-41 and 0 new
    `.dmp` files, with `dec_err=fb_err=slot_miss=0` (`ks=3`, `ks4=0`, `trim_skip=0` in every degraded mode).
  - *Pre-existing zstd pages still readable after compression rollback (live rollback test on
    debug build with debug-only IOCTL, initial `p=111111`):* prefilled 1536 MB of private corpus
    pages with 512 MB pressure held, compressing **515,396 new zstd pages** (`comp_calls`
    70,026 → 585,422) and dropping the process working set to **35.8 MB** before any readback.
    Triggered `zp_rollback_comp_keep_dec()` live (`rb_result=1` — all four compression call sites
    verified back to original 5 bytes), then read back all **393,216 held pages**: **`bad=0`**,
    with **`11,013` zstd decompression calls** (`d_dec_calls`) during the post-rollback verify
    window (proving pre-rollback zstd pages were decoded by the retained `ZcDecompress0`), while
    a subsequent fresh 1024 MB workload showed `d_zstd_comp=0` (new pages compressed by native LZ4)
    and `bad=0` (`dec_err=fb_err=slot_miss=0` throughout).
- **Still pending verification:**
  - multi-sample, randomized-order fixed-16 GB pagefile 5-group A/B (`native LZ4` / `LZ4Only` /
    `ts0` / `ts1` / `ts2`) — not yet run on this branch;
  - hour-level soaks (PatchGuard, `0xA`/`0xD1`/`0x12B`, slot exhaustion);
  - crafted `28 B5 2F FD`-prefixed raw LZ4 page test for the magic-collision fallback;
  - high-core-count (more than 32 logical CPUs / multi-NUMA) and Chinese-locale install script
    / testsigning detection tests.
- Long-running stability is not guaranteed. Test VM only. No warranty.
