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
| 1 | Store Manager format-0 codec call sites (6): `LZ4_compress_fast_extState_fastReset`, `RtlLz4CompressDictPrefix`, `RtlLz4HCCompress`, `RtlLz4HCCompressDictPrefix`, `RtlLz4Decompress`, `RtlLz4DecompressDictPrefix` | all routed to zstd 1.6.0 level 1 (`ZcCompress0/P/HC/HCP`, `ZcDecompress0/P`). The two HC branches are intercepted too; `SmGlobals+0x5DC` is left unchanged, so the kernel still selects HC but the requests go through zstd. Pages compressed before the driver was loaded are read back through the original LZ4 (`fb_calls`). A zstd-magic hit that is not a valid zstd frame falls back to LZ4 before failing (`0xC00004E0`); a decompressed length other than 4096 returns `0xC0000102`. |
| 2 | `SmPartition +0x8B4`, the `SmpDirtyStoreCreate` clamp immediate, the `SmStStart` check immediate | compressed-store size limit ← `StoreCapMB` (registry, default 128 GB) |
| 3 | `MiStoreExtendVirtualPagefile` | Virtual Store Paging File cap ← `VspfCapPages` (registry, default 16 GB) |
| 4 | `MiTrimOrAgeWorkingSet` + `EPROCESS.Flags3 & 0x40000000` (Memory Compression process) → return 0 | trim-skip: the Memory Compression working set is not trimmed. The trampoline checks a driver flag (`g_trim_skip`, default on); `zstdctl ts0`/`ts1` flips the flag and never rewrites `.text` at runtime. |
| — | data offsets tied to the RSDS-validated build: `PspSystemPartition` (`0xFC7EE0`), `SmPartition` (`+0x18`), its store size (`+0x8B4`), the `MiTrimOrAgeWorkingSet` site signature | validated by the RSDS check above |

Compression uses statically allocated, non-paged (`NonPagedPoolNx`) zstd contexts created with
`ZSTD_initStaticCCtx`/`ZSTD_initStaticDCtx` at load and handed out through a lock-free slot
bitmap; there is no pool allocation on the compress/decompress path. Decompression runs at the
**caller's IRQL (PASSIVE_LEVEL)**: the compressed source is a user-mapped store page in the
`MemCompression` address space whose pages can sit on the transition list (not resident), so
raising IRQL to `DISPATCH_LEVEL` around `ZSTD_decompressDCtx` turns a normal soft page fault into
bugcheck `0xD1` (observed and root-caused with WinDbg on an earlier build). Slot exhaustion is
instead prevented by a fixed pool of **64 preallocated DCtx slots** (~96 KB each, ~5.86 MiB
non-paged pool) plus a bounded `pause`-retry (up to 2000 tries) in `d_acquire()` that never changes
IRQL; `slot_miss`/`d_err` still count any final failure. All `.text`
writes go through a `KeIpiGenericCall` barrier (every other CPU parked at IPI level) with
per-CPU CR0.WP. The pageable `PAGE` section containing the `SmpDirtyStoreCreate` clamp is
locked with `MmLockPagableDataSection` before scanning/patching and stays locked, so the
IPI-level write cannot fault and memory pressure cannot trim the patch back to the on-disk
`0x40000`.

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

`BootStatus` looks like `ntbase=0xfffff... rsds=ok lk=1 f=.../.../.../... n=<cctx> nd=<dctx> p=111111 ... DONE`
(`nd` is the preallocated DCtx slot count, 64)
when the `PAGE` section was locked (`lk=1`), all six codec sites were patched (`p` has six
digits: fast, dict-fast, decompress, dict-decompress, HC, HC+dict; values other than 1 mean
failed) and the store-size/trim patches were applied. Failures are explicit: `RSDS_MISMATCH`,
`ABORT_PAGELOCK`, `ABORT_SIG`, `ABORT_CAVE`, `ABORT_DEC`, `ABORT_SMP`, `ABORT_CTX`,
`FAIL_PATCH`. Any abort after the lock releases the `PAGE` section again.

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File uninstall.ps1   # admin; reboot afterwards
```

`DriverUnload` is `NULL`, so `sc stop` does not unload the running driver; the kernel stays
patched until the next reboot.

## Registry parameters (optional)

`HKLM\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters` (read at `DriverEntry`):

| value | meaning | default | `patch_sizes.ps1` rule |
|---|---|---|---|
| `StoreCapMB` | per-process compressed-store size, MB | `0x20000` (128 GB) | `clamp(max(128 GB, 16 × RAM), 1 TB)` |
| `VspfCapPages` | Virtual Store Paging File cap, 4 KB pages | `0x400000` (16 GB) | `round_up_1GB(max(16 GB, 4 × RAM))`, ≤ `0xFFFFFFFE` |

Lifting `StoreCapMB` costs non-paged pool for the per-store region pointer table
(`StoreCapMB × 8` pointers × 8 bytes): 8 MB at 128 GB, 32 MB at 512 GB (32 GB RAM),
64 MB at 1 TB (≥ 64 GB RAM) — see the header of `patch_sizes.ps1`.

## zstdctl

`zstdctl.exe [outfile]` — read driver counters (default output `C:\zstdctl.txt`):
`comp_calls/comp_bytes/comp_err` (zstd compress), `dec_calls/dec_bytes/dec_err` (zstd
decompress), `fb_calls/fb_err` (LZ4 fallback), `slot_miss` (DCtx slot acquire failures),
`hc_calls/hc_dict_calls/hc_err` (HC / HC+dict wrapper calls and errors), `ks_*` (store-size
patch), `ks4` (first byte at the trim site: `e9` = trampoline installed), `trim_skip` (1 =
trim-skip on, 0 = off).

Runtime toggles: `zstdctl ts0` / `ts1` (trim-skip off / on). `ws` and `wd <sec>` exist only in
a driver built with `-DZP_DEBUG_IOCTLS`; the default build rejects them. `wt0/wt1` and
`oc0/oc1` were removed.

The control device `\Device\ZstdPoc` is created with an explicit DACL granting only SYSTEM and
Administrators full access (SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`).

## Measured results (3 GB VM, Windows 11 26H2)

### Same-round comparison: native LZ4 vs pure zstd (`ts0` / `ts1`)

All three groups below ran on the **same VM** (VMware, Windows 11 26H2, kernel `10.0.26100.10248`,
**3 GB RAM = 3071 MB, 8 vCPU**) with the **pagefile enabled** (`AutomaticManagedPagefile=True`,
commit limit **4350.7 MB** — these runs are **with** a pagefile, not pagefile-less). Pure-zstd runs
used the build with all six format-0 hooks (`ZSTD` level 1, `SmGlobals+0x5DC` unchanged), 64
preallocated DCtx slots and decompression at the caller's IRQL (`PASSIVE_LEVEL`). Native LZ4 ran
with the `zstdpoc` service disabled (`Start=4`) and stock trim behavior. Earlier mixed-build
numbers (e.g. 134 vs 120 tabs, or zstd + LZ4 HC readback times) were superseded by this same-round
comparison because those builds still let the kernel's LZ4 HC branches write raw LZ4 pages.

Conditions were identical for every group:

- **Startup condition:** after boot, wait for guest IP to come up, then a fixed **90 s** settle
  before starting; `BootStatus` verified `rsds=ok lk=1 p=111111 nd=64 ... DONE`.
- **Read-back workload:** one clean boot per group, execution order `seq1, rand1, seq2, rand2,
  seq3, rand3` of `vmworkload.exe 2048 <seq|rand> <csv> 4000 768 C:\anon_pages.bin` (2048 MB
  working set, 768 MB extra pressure). Pure-zstd `ts0` set `trim_skip=0` (same trim policy as
  stock native LZ4); `ts1` kept driver default `trim_skip=1` (Memory Compression working set
  trim skipped).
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

**How to read these numbers honestly:**

- Pure zstd does **not** beat native LZ4 on read-back latency in this pagefile-enabled workload:
  under the same stock trim policy (`ts0` vs native LZ4), mean read-back is **2.29 vs 1.68 µs/page**
  (`seq`, +36 %) and **2.91 vs 2.65 µs/page** (`rand`, +10 %), and `seq` p99 is also higher.
- Under the **same trim policy** (`ts0` vs native LZ4), pure zstd packs the compressed store more
  tightly (smaller Memory Compression working-set/virtual footprint before read-back) and holds
  **more Edge tabs before `free<6MB`: 199 vs 143 (+39 %)** in this single pair of runs.
- `ts1` (trim-skip on) keeps the Memory Compression working set pinned in RAM: under browser
  pressure it stopped at **135 tabs** (`mc_ws` 714 MB final / 839 MB peak, vs native 1182 / 1171 MB),
  i.e. avoiding MC working-set trim **hurts** tab capacity under a `free<6MB` stop rule even though
  it keeps more compressed pages resident. These are single-VM measurements with `n=1` per browser
  configuration and natural run-to-run variance (e.g. transient `before-read WS` spikes), not a
  controlled multi-sample distribution.

## Notes / limitations

- Format-0 (LZ4) path only. Pages compressed by LZ4 before load still decompress via LZ4.
- The kernel build is validated by RSDS; a different build is refused. The data offsets in
  the table above remain tied to `10.0.26100.10248`.
- **Worst-case decompression stack depth (static estimate):** about **2.3 KB** from the hook
  entry through the deepest zstd 1.6.0 path — `ZcDecompress0` **2296 B**, `ZcDecompressP`
  **2312 B** (sum of saved-register/`sub rsp` frames plus 8-byte call return addresses along
  the longest direct/tail-call path; no `___chkstk_ms` or large local array in that reachable
  set). The stack pointer low-water mark was **not measured live**.
- **Trade-off — `PAGE` section lock:** locking the pageable `PAGE` section pins its
  **~4.36 MB** (`VirtualSize 0x45a928`) in memory for the lifetime of the boot. This removes
  the IPI-level page-fault race on the `s_clamp` write and prevents memory pressure from
  trimming the page and silently restoring the on-disk `0x40000` clamp.
- **Pending verification (not yet done on this build):**
  - hour-level soaks (PatchGuard, `0xA`/`0xD1`/`0x12B`, slot exhaustion);
  - device ACL test from a non-SYSTEM/non-Administrator account;
  - crafted `28 B5 2F FD`-prefixed raw LZ4 page test for the magic-collision fallback;
  - high-core-count (more than 32 logical CPUs / multi-NUMA) and Chinese-locale install script
    / testsigning detection tests.
- Long-running stability is not guaranteed. Test VM only. No warranty.
