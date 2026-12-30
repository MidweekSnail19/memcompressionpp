# Building MemCompression++ (zstdmem)

Toolchain used: MSYS2 (ucrt64) gcc 16.2 + binutils, mingw-w64 headers (they ship the DDK
headers, `<ucrt64>/include/ddk/ntddk.h`), linking against the mingw `ntoskrnl` import library.

## Dependencies

| dependency | version | what is needed |
|---|---|---|
| zstd | 1.6.0 | `lib/` from https://github.com/facebook/zstd (`common/`, `compress/`, `decompress/`) |
| Zydis | 4.x  | `src/`, `include/`, `dependencies/zycore/` from https://github.com/zyantific/zydis |
| MSYS2 ucrt64 | gcc, binutils, headers | `pacman -S mingw-w64-ucrt-x86_64-gcc` |

Both libraries are compiled statically into the driver (zstd: `-DZSTD_DISABLE_ASM
-DZSTD_LEGACY_SUPPORT=0`; Zydis: decoder only, `-DZYAN_NO_LIBC`).

## Build

```bash
export PATH=/c/msys64/ucrt64/bin:$PATH
ZSTD_DIR=/path/to/zstd-1.6.0/lib ZYDIS_DIR=/path/to/Zydis ./build.sh
# -> build/zstdmem.sys  build/zstdmemctl.exe

# other modes:
#   ./build.sh clean     remove build/
#   ./build.sh rebuild   remove build/ and compile everything from scratch
```

Incremental builds recompile a zstd/Zydis object only when its source is newer than the
object (or when the compiler/flags stamp `build/.build_flags` changed); `src/zstdmem.c` and
`src/zstdmemctl.c` are always recompiled.

`build.sh` compiles:

- `src/zstdmem.c` (driver; includes `ntddk.h`, `Zydis/Zydis.h`, `zstd.h`) with

      -O2 -mno-red-zone -fno-stack-protector -fno-builtin -fno-tree-vectorize
      -fno-tree-loop-distribute-patterns -D_WIN32_WINNT=0x0A00 -DNTDDI_VERSION=0x0A000000
      -DNDEBUG -DZSTD_DEBUG=0 -DDEBUGLEVEL=0 -DZSTD_DISABLE_ASM -DZSTD_LEGACY_SUPPORT=0
      -DZYAN_NO_LIBC -DZYCORE_STATIC_BUILD -DZYDIS_STATIC_BUILD -DZYDIS_DISABLE_ENCODER
      -DZYDIS_DISABLE_FORMATTER -DZYDIS_DISABLE_AVX512 -DZYDIS_DISABLE_KNC

- the zstd subset (common, compress, decompress — 23 `.c` files; the single-threaded
  one-shot level-1 path does not need `pool.c`, `threading.c` or `zstdmt_compress.c`) and the Zydis decoder
  (`Decoder DecoderData MetaInfo Mnemonic Register Segment SharedData String Utils Zydis`);
- links:

      gcc -shared -nostdlib -Wl,--subsystem,native -Wl,--entry,DriverEntry \
          -o build/zstdmem.sys build/zstdmem.o build/obj_*.o -lntoskrnl -lgcc

- `src/zstdmemctl.c` → `build/zstdmemctl.exe` (normal Win32 console program).

## Signing and loading

The driver is unsigned source. To load it on a test machine:

1. Enable test signing and turn Secure Boot off (firmware), reboot:

       bcdedit /set testsigning on

2. Create a self-signed code-signing certificate, trust it machine-wide, and sign the driver
   (admin PowerShell):

       $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=zstdmem-test" `
            -CertStoreLocation Cert:\CurrentUser\My
       Export-Certificate -Cert $c -FilePath .\zstdmem-test.cer | Out-Null
       Import-Certificate -FilePath .\zstdmem-test.cer -CertStoreLocation Cert:\LocalMachine\Root
       Import-Certificate -FilePath .\zstdmem-test.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
       Set-AuthenticodeSignature -FilePath .\build\zstdmem.sys -Certificate $c -HashAlgorithm SHA256

   (or `signtool sign /fd sha256 /sha1 <thumbprint> build\zstdmem.sys` with the Windows SDK).

3. PatchGuard: the driver patches `ntoskrnl` `.text` at load. With Windows' PatchGuard
   active this can end in bugcheck `0x109`. Use EfiGuard (https://github.com/Mattiwatti/EfiGuard)
   or an equivalent PatchGuard disable — not included here.

4. Install the service (admin PowerShell):

       powershell -ExecutionPolicy Bypass -File install.ps1

   and reboot (`Start=0`). Afterwards check the load status:

       reg query HKLM\SYSTEM\CurrentControlSet\Services\zstdmem /v BootStatus
       zstdmemctl.exe C:\zstdmemctl.txt && type C:\zstdmemctl.txt

   `BootStatus` is a readable `key=value` line. Every write (including early and failure
   writes) emits exactly two leading fields — `status=` and `page_locked=` — with each key
   appearing at most once on the line:

       status=DONE page_locked=1 ntbase=0xfffff... kernel_match=ok site_rvas=0x4ea9d2/0x4ea9c0/0x4eabf5/0x4eabe9 cctx=16 dctx=64 cctx_bytes=0x12018 dctx_bytes=0x176e0 codec_hooks=6/6 limits=3/3 trim_hook=1 trim_mode=normal use_original_lz4=0 rollback=0 max_store_mb=131072 max_vspf_pages=4194304 prev_store_mb=0 device_status=0x0 symlink_status=0x0

   Key fields (`cctx` on 8 vCPU is `16`):
   - `status=DONE`: driver loaded and stays resident (`DriverEntry` returned `STATUS_SUCCESS`).
     Pre-hook failure codes (`KERNEL_BUILD_MISMATCH` when the ntoskrnl CodeView RSDS GUID/Age
     does not match, `ABORT_PAGELOCK`, `ABORT_SIG`, `ABORT_CAVE`, `ABORT_DEC`, `ABORT_SMP`,
     `ABORT_CTX`, `FAIL_CAVE`, and `FAIL_PATCH` when `g_any_hook_written` is still `0`) never
     carry `status=DONE`; on those paths no call-site or trim-entry write was attempted and
     `page_locked=0` (once `g_any_hook_written` is set before a write attempt it is never cleared
     and `DriverEntry` stays resident returning `STATUS_SUCCESS`; if neither decompression hook
     installed, `zp_apply_store_caps` is never called).
     `NT_NOT_FOUND` (`page_locked=0`) means `ntoskrnl.exe` base could not be located. Early
     writes (`status=enter`, `KERNEL_BUILD_MISMATCH`, `NT_NOT_FOUND`, `ABORT_PAGELOCK`) omit
     fields that have not been computed yet; `ABORT_SIG`..`ABORT_CTX` include `ntbase`,
     `site_rvas` and size fields; `FAIL_CAVE` / `FAIL_PATCH` also include hook/size fields.
   - `page_locked=1`: ntoskrnl `PAGE` section locked (`MmLockPagableDataSection`) and kept locked
     at the time this line was written (`0` once unlocked on an abort path, or before locking).
     `kernel_match=ok`: RSDS GUID+Age matched the baseline build.
   - `site_rvas`: the four `0x`-prefixed hex RVAs (relative to `ntbase`) of the signature-found
     call sites in order `site_compress_fast_reset`, `site_compress_dict_prefix`,
     `site_decompress`, `site_decompress_dict_prefix` (the four non-HC format-0 sites).
   - `cctx` / `dctx`: preallocated CCtx / DCtx slot counts (`dctx` is fixed at 64; `cctx` is
     `clamp(2*CPU, 16, 64)` = 16 on 8 vCPU; contexts are also preallocated in `UseOriginalLz4` mode).
     `cctx_bytes` / `dctx_bytes` are per-context sizes in bytes.
   - `codec_hooks=N/6`: how many of the six format-0 codec call sites are currently hooked to
     zstd (`codec_hooks=6/6` in normal mode, `codec_hooks=0/6` in `UseOriginalLz4=1` mode, and
     `codec_hooks=2/6` when only the two decompression hooks remain active).
   - `limits=N/3`: how many of the three store-size limit immediates (`r_clamp`, `r_chk`,
     `r_vspf`) are patched and active (`limits=3/3` when relaxed, `limits=0/3` if reverted).
   - `trim_hook=1` / `0`: whether the `MiTrimOrAgeWorkingSet` trampoline is installed at boot.
     `trim_mode=normal` (default) or `trim_mode=keep-in-ram` (when `Parameters\KeepInRam` is `1`
     and full normal zstd mode installed the trim hook; forced `normal` in `UseOriginalLz4` or
     any degraded `trim_hook=0` mode) records `g_mc_trim_mode` at `DriverEntry`
     time; `BootStatus` is written only at boot, so runtime switches with `zstdmemctl.exe mode
     normal` / `zstdmemctl.exe mode keep-in-ram` are read back from the live `trim_mode` field
     (`trim_mode=normal` or `trim_mode=keep-in-ram`) in `zstdmemctl` stats output.
   - `use_original_lz4`: `1` when registry `Parameters\UseOriginalLz4` was any nonzero DWORD
     at boot (normalized to `0`/`1`; native LZ4
     codec + size-limit relaxation only; no codec/trim hooks). `rollback`: `0` = none, `1` =
     compression hooks rolled back cleanly (bytes verified original, decompression kept),
     `2` = compression rollback restore verification failed, `3` = store-size patches failed
     verification and were rolled back. `max_store_mb` / `max_vspf_pages` are the configured
     limits (`MaxStoreSizeMB`, `MaxStorePagefilePages` registry DWORDs, in decimal),
     `prev_store_mb` is `SmPartition+0x8B4` before patching (decimal MB). `device_status` / `symlink_status`
     are the NTSTATUS codes from `IoCreateDevice` / `IoCreateSymbolicLink` (`0x0` = OK).
