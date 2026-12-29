# Building zstdpoc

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
# -> build/zstdpoc.sys  build/zstdctl.exe

# other modes:
#   ./build.sh clean     remove build/
#   ./build.sh rebuild   remove build/ and compile everything from scratch
```

Incremental builds recompile a zstd/Zydis object only when its source is newer than the
object (or when the compiler/flags stamp `build/.build_flags` changed); `src/zstdpoc.c` and
`src/zstdctl.c` are always recompiled.

`build.sh` compiles:

- `src/zstdpoc.c` (driver; includes `ntddk.h`, `Zydis/Zydis.h`, `zstd.h`) with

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
          -o build/zstdpoc.sys build/zstdpoc.o build/obj_*.o -lntoskrnl -lgcc

- `src/zstdctl.c` → `build/zstdctl.exe` (normal Win32 console program).

## Signing and loading

The driver is unsigned source. To load it on a test machine:

1. Enable test signing and turn Secure Boot off (firmware), reboot:

       bcdedit /set testsigning on

2. Create a self-signed code-signing certificate, trust it machine-wide, and sign the driver
   (admin PowerShell):

       $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=zstdpoc-test" `
            -CertStoreLocation Cert:\CurrentUser\My
       Export-Certificate -Cert $c -FilePath .\zstdpoc-test.cer | Out-Null
       Import-Certificate -FilePath .\zstdpoc-test.cer -CertStoreLocation Cert:\LocalMachine\Root
       Import-Certificate -FilePath .\zstdpoc-test.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
       Set-AuthenticodeSignature -FilePath .\build\zstdpoc.sys -Certificate $c -HashAlgorithm SHA256

   (or `signtool sign /fd sha256 /sha1 <thumbprint> build\zstdpoc.sys` with the Windows SDK).

3. PatchGuard: the driver patches `ntoskrnl` `.text` at load. With Windows' PatchGuard
   active this can end in bugcheck `0x109`. Use EfiGuard (https://github.com/Mattiwatti/EfiGuard)
   or an equivalent PatchGuard disable — not included here.

4. Install the service (admin PowerShell):

       powershell -ExecutionPolicy Bypass -File install.ps1

   and reboot (`Start=0`). Afterwards check the load status:

       reg query HKLM\SYSTEM\CurrentControlSet\Services\zstdpoc /v BootStatus
       zstdctl.exe C:\zstdctl.txt && type C:\zstdctl.txt

   `BootStatus` is `ntbase=... rsds=ok lk=1 f=<sf>/<sc>/<sd>/<sq> ... nd=64 p=111111 mode=zstd lz4only=0 rb=0 ks=4 ... DONE`
   (`n` = preallocated CCtx slots, `nd` = preallocated DCtx slots fixed at 64).  In normal mode all
   six format-0 codec call sites are active (`p` has six digits in order `fast, dict-fast,
   decompress, dict-decompress, HC, HC+dict`, each `1` only while that hook is currently installed
   and active, `0` otherwise).  `LZ4Only` registry mode reports `p=000000 mode=lz4only lz4only=1`
   with native LZ4 codec and size-limit patches only.  `ABORT_*` / `RSDS_MISMATCH` / `FAIL_CAVE`
   / `FAIL_PATCH` without `DONE` are returned only when **zero hooks were ever written** (kernel
   untouched and `PAGE` section unlocked).  Once any hook has been written, `DriverEntry` returns
   `STATUS_SUCCESS` with `DONE`, keeps the driver, caves and `PAGE` section lock resident, and
   records any compression rollback (`mode=comp_rb`, `p` decompression bits `1`, compression bits
   `0`) or incomplete decompression installation (`mode=dec_partial`, compression bits all `0`)
   in `mode` / `p` / `rb` (see README).
