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
bitmap; there is no pool allocation on the compress/decompress path. A decompression holds its
slot with IRQL raised to `DISPATCH_LEVEL` (when the caller is below it), so a preempted thread
cannot pin a slot indefinitely; a `slot_miss` counter records any acquire failure. All `.text`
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

`BootStatus` looks like `ntbase=0xfffff... rsds=ok lk=1 f=.../.../.../... p=111111 ... DONE`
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

### Historical results — mixed zstd + LZ4 HC, not pure zstd

The following numbers were measured with the pre-hardening oc0 build (zstd + ts0). That build
hooked only four of the six format-0 call sites: the two LZ4 HC branches were still active and
kept writing raw LZ4 pages into the same store. Therefore these results are **zstd + LZ4 HC
mixed-run** data, not a pure-zstd comparison, and must not be used to claim the current build's
store size, browser capacity or latency:

- **Compressed store size** (same 1 GB of pages, readback workload): zstd 77–113 MB vs LZ4
  115–133 MB of store virtual size — zstd compresses ~20–40 % smaller.
- **Browser test** (Edge, 300-tab cap, EcoQoS disabled): `zstd + ts0` reached **134 tabs** vs
  **120** for stock LZ4 (stop = physical free < 6 MB in both).
- **Read-back latency** (no pagefile, all trimmed pages live in the compressed store):
  zstd **3.23 µs/page** vs LZ4 **2.50 µs/page** (seq), rand 4.38 vs 3.93 — zstd's decompression
  is slower than LZ4's.
- Per-page microbenchmark (4 KB pages, user mode): zstd level 1 **626 B/page** vs LZ4 fast
  **879 B/page**; compress 6.3 vs 2.2 µs/page, decompress 2.3 vs 0.64 µs/page.

### Current HC-takeover build — pure zstd reference

On the current build (all six call sites hooked, `SmGlobals+0x5DC` unchanged), a 3 GB / 8 vCPU
VM run with `vmworkload.exe 2048 seq|rand ... 4000 768` gave:

- startup idle: `comp_calls=24372`, `hc_calls=24372`, `fb_calls=0`, `hc_err=46`;
- three seq/rand rounds: `fb_calls` stayed **0** in every round; `bad=0`, `dec_err=0`,
  `fb_err=0`, `slot_miss=0`, `ks_now=131072`;
- incremental mean compressed bytes/page: **645.8 / 633.2 / 576.4 B/page** for rounds 1–3;
- read-back mean latency: seq **3.65 / 3.89 / 2.68 µs/page**, rand **3.21 / 2.37 / 3.20 µs/page**.

These are single-VM reference numbers, not a same-round native-LZ4 comparison. `zstd + ts1`
(trim-skip ON) has only been exercised on earlier PoC builds, not on this release build.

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
  - same-round native LZ4 control on the latency workload;
  - browser test with 150+ tabs (300-tab cap) on this hardened build;
  - hour-level soaks (PatchGuard, `0xA`/`0xD1`/`0x12B`, slot exhaustion);
  - device ACL test from a non-SYSTEM/non-Administrator account;
  - crafted `28 B5 2F FD`-prefixed raw LZ4 page test for the magic-collision fallback;
  - high-core-count (more than 32 logical CPUs / multi-NUMA) and Chinese-locale install script
    / testsigning detection tests.
- Long-running stability is not guaranteed. Test VM only. No warranty.
