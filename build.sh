#!/bin/bash
# Build zstdpoc.sys and zstdctl.exe with MSYS2 / mingw-w64 (x86_64) gcc.
#
#   ZSTD_DIR   zstd 1.6.0 source, the lib/ directory           (https://github.com/facebook/zstd)
#   ZYDIS_DIR  Zydis source tree, including dependencies/zycore (https://github.com/zyantific/zydis)
#
# Usage:
#   ZSTD_DIR=/path/to/zstd/lib ZYDIS_DIR=/path/to/Zydis ./build.sh
#
# Output: build/zstdpoc.sys, build/zstdctl.exe
set -e
CC=${CC:-gcc}
HERE="$(cd "$(dirname "$0")" && pwd)"
ZSTD_DIR="${ZSTD_DIR:?set ZSTD_DIR to the zstd lib/ directory (zstd 1.6.0)}"
ZYDIS_DIR="${ZYDIS_DIR:?set ZYDIS_DIR to the Zydis source directory (with dependencies/zycore)}"
OUT="${OUT:-$HERE/build}"
mkdir -p "$OUT"
GCCBIN="$(dirname "$(command -v $CC)")"
DDK="$(cd "$GCCBIN/../include/ddk" 2>/dev/null && pwd || true)"
[ -f "$DDK/ntddk.h" ] || { echo "ntddk.h not found under $GCCBIN/../include/ddk (install MSYS2 mingw-w64-ucrt-x86_64 headers)" >&2; exit 1; }

CFLAGS="-O2 -mno-red-zone -fno-stack-protector -fno-builtin -fno-tree-vectorize \
-fno-tree-loop-distribute-patterns -D_WIN32_WINNT=0x0A00 -DNTDDI_VERSION=0x0A000000 -DNDEBUG \
-DZSTD_DEBUG=0 -DDEBUGLEVEL=0 -DZSTD_DISABLE_ASM -DZSTD_LEGACY_SUPPORT=0 \
-I$DDK -I$ZSTD_DIR -I$ZSTD_DIR/common -I$ZSTD_DIR/compress -I$ZSTD_DIR/decompress"

ZYFLAGS="-DZYAN_NO_LIBC -DZYCORE_STATIC_BUILD -DZYDIS_STATIC_BUILD -DZYDIS_DISABLE_ENCODER \
-DZYDIS_DISABLE_FORMATTER -DZYDIS_DISABLE_AVX512 -DZYDIS_DISABLE_KNC \
-I$ZYDIS_DIR/dependencies/zycore/include -I$ZYDIS_DIR/include -I$ZYDIS_DIR/src"

# zstd (common + compress + decompress)
for f in \
  common/debug.c common/entropy_common.c common/error_private.c common/fse_decompress.c \
  common/pool.c common/threading.c common/xxhash.c common/zstd_common.c \
  compress/fse_compress.c compress/hist.c compress/huf_compress.c compress/zstd_compress.c \
  compress/zstd_compress_literals.c compress/zstd_compress_sequences.c compress/zstd_compress_superblock.c \
  compress/zstd_double_fast.c compress/zstd_fast.c compress/zstd_lazy.c compress/zstd_ldm.c \
  compress/zstd_opt.c compress/zstd_preSplit.c compress/zstdmt_compress.c \
  decompress/huf_decompress.c decompress/zstd_ddict.c decompress/zstd_decompress.c decompress/zstd_decompress_block.c ; do
  obj="$OUT/obj_zstd_$(basename "${f%.c}").o"
  [ -f "$obj" ] || $CC $CFLAGS -c "$ZSTD_DIR/$f" -o "$obj"
done

# Zydis (instruction decoder only)
for f in Decoder DecoderData MetaInfo Mnemonic Register Segment SharedData String Utils Zydis ; do
  obj="$OUT/obj_zydis_$f.o"
  [ -f "$obj" ] || $CC $CFLAGS $ZYFLAGS -c "$ZYDIS_DIR/src/$f.c" -o "$obj"
done

# driver
$CC $CFLAGS $ZYFLAGS -c "$HERE/src/zstdpoc.c" -o "$OUT/zstdpoc.o"
$CC -shared -nostdlib -Wl,--subsystem,native -Wl,--entry,DriverEntry \
    -o "$OUT/zstdpoc.sys" "$OUT/zstdpoc.o" "$OUT"/obj_*.o -lntoskrnl -lgcc

# user-mode control tool
$CC -O2 -o "$OUT/zstdctl.exe" "$HERE/src/zstdctl.c"

ls -l "$OUT/zstdpoc.sys" "$OUT/zstdctl.exe"
