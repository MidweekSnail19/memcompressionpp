# zstdpoc — zstd in Windows Memory Compression (PoC)

A small kernel driver that switches the Windows **Memory Compression** store (Store Manager,
"format 0" = LZ4) from LZ4 to **zstd 1.6.0 level 1** — every page compressed into the
compressed store goes through zstd instead of LZ4 — plus a couple of store size-limit lifts.

> Proof of concept for x64 Windows 11 (tested on kernel `10.0.26100.10248`).
> The driver patches `ntoskrnl` at load; every patch site is found by a byte-signature scan
> (no hard-coded RVAs). It needs test signing, Secure Boot off and PatchGuard disabled
> (e.g. EfiGuard). **Unsupported, test VM only — can BSOD.**

## What it patches (at DriverEntry)

| # | site | effect |
|---|---|---|
| 1 | Store Manager format-0 codec call sites (4): `LZ4_compress_fast_extState_fastReset`, `RtlLz4CompressDictPrefix`, `RtlLz4Decompress`, `RtlLz4DecompressDictPrefix` | routed to zstd 1.6.0 level 1 (`ZcCompress0/P`, `ZcDecompress0/P`). Pages compressed before the driver was loaded are read back through the original LZ4 (`fb_calls`). |
| 2 | `SmPartition +0x8B4`, the `SmpDirtyStoreCreate` clamp immediate, the `SmStStart` check immediate | compressed-store size limit ← `StoreCapMB` (registry, default 128 GB) |
| 3 | `MiStoreExtendVirtualPagefile` | Virtual Store Paging File cap ← `VspfCapPages` (registry, default 16 GB) |
| 4 | `MiTrimOrAgeWorkingSet` + `EPROCESS.Flags3 & 0x40000000` (Memory Compression process) → return 0 | trim-skip: the Memory Compression working set is not trimmed. Applied at load; `zstdctl ts0`/`ts1` toggle. |

The source also contains an overcommit PoC (commit-limit field `part+0x4C98` → `0x7FFFFFFFFFFF`
and the pagefile-extension helpers around it). It is **disabled in this build** (`g_oc_on = 0`):
the commit limit stays stock.

## Requirements

- x64 Windows 11, kernel `10.0.26100.10248` (tested; other builds: signatures may not match →
  the driver logs the failed patch and leaves the kernel untouched — check `BootStatus`)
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

`BootStatus` looks like `ntbase=0xfffff... ... p=1111 ...` when all four codec sites were
patched (`p=<f>/<c>/<d>/<q>`; negative = signature not found).

`install.ps1` copies the driver to `System32\drivers\zstdpoc.sys`, creates the `zstdpoc`
kernel service (`Start=0`, `ImagePath=\SystemRoot\System32\drivers\zstdpoc.sys`) and writes
the size parameters (`patch_sizes.ps1`, derived from RAM). It does not touch PatchGuard.

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File uninstall.ps1   # admin; reboot afterwards
```

## Registry parameters (optional)

`HKLM\SYSTEM\CurrentControlSet\Services\zstdpoc\Parameters` (read at `DriverEntry`):

| value | meaning | default | `patch_sizes.ps1` rule |
|---|---|---|---|
| `StoreCapMB` | per-process compressed-store size, MB | `0x20000` (128 GB) | `clamp(max(128 GB, 16 × RAM), 1 TB)` |
| `VspfCapPages` | Virtual Store Paging File cap, 4 KB pages | `0x400000` (16 GB) | `round_up_1GB(max(16 GB, 4 × RAM))`, ≤ `0xFFFFFFFE` |

## zstdctl

`zstdctl.exe [outfile]` — read driver counters (default output `C:\zstdctl.txt`):
`comp_calls/comp_bytes/comp_err` (zstd compress), `dec_calls/dec_bytes/dec_err` (zstd
decompress), `fb_calls/fb_err` (LZ4 fallback), `ks_*` (store-size patch), `ks4` (first byte at
the trim site: `e9` = trim-skip on, `48` = off).

Runtime toggles: `zstdctl ts0` / `ts1` (trim-skip off / on), `zstdctl oc0` / `oc1` (overcommit —
disabled in this build), `ws` (Memory Compression WS floor), `wd <sec>` (watchdog).

## Measured results (3 GB VM, Windows 11 26H2)

- **Compressed store size** (same 1 GB of pages, readback workload): zstd 77–113 MB vs LZ4
  115–133 MB of store virtual size — zstd compresses ~20–40 % smaller.
- **Browser test** (Edge, 300-tab cap, EcoQoS disabled): `zstd + ts0` reached **134 tabs** vs
  **120** for stock LZ4 (stop = physical free < 6 MB in both).
- **Read-back latency** (no pagefile, all trimmed pages live in the compressed store):
  zstd **3.23 µs/page** vs LZ4 **2.50 µs/page** (seq), rand 4.38 vs 3.93 — zstd's decompression
  is slower than LZ4's.
- Per-page microbenchmark (4 KB pages, user mode): zstd level 1 **626 B/page** vs LZ4 fast
  **879 B/page**; compress 6.3 vs 2.2 µs/page, decompress 2.3 vs 0.64 µs/page.

## Notes / limitations

- Format-0 (LZ4) path only. Pages compressed by LZ4 before load still decompress via LZ4.
- All patch sites are signature-based for this kernel build; an update can invalidate them
  (the driver then simply doesn't patch — see `BootStatus`).
- Long-running stability is not guaranteed. Test VM only. No warranty.
