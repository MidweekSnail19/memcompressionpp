#!/bin/bash
# Build zstdmem.sys and zstdmemctl.exe with MSYS2 / mingw-w64 (x86_64) gcc.
#
#   ZSTD_DIR   zstd 1.6.0 source, the lib/ directory           (https://github.com/facebook/zstd)
#   ZYDIS_DIR  Zydis source tree, including dependencies/zycore (https://github.com/zyantific/zydis)
#
# Usage:
#   ZSTD_DIR=/path/to/zstd/lib ZYDIS_DIR=/path/to/Zydis ./build.sh            # incremental
#   ZSTD_DIR=/path/to/zstd/lib ZYDIS_DIR=/path/to/Zydis ./build.sh clean      # remove build/
#   ZSTD_DIR=/path/to/zstd/lib ZYDIS_DIR=/path/to/Zydis ./build.sh rebuild    # clean + full build
#
# Incremental rules: a source that is newer than its object is recompiled; changing the
# compiler flags (or the compiler itself) discards all cached objects; src/zstdmem.c is always
# recompiled.  Output: build/zstdmem.sys, build/zstdmemctl.exe
set -e
CC=${CC:-gcc}
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$HERE/build}"
MODE="${1:-build}"

if [ "$MODE" = "clean" ]; then rm -rf "$OUT"; echo "cleaned $OUT"; exit 0; fi
if [ "$MODE" = "rebuild" ]; then rm -rf "$OUT"; fi

ZSTD_DIR="${ZSTD_DIR:?set ZSTD_DIR to the zstd lib/ directory (zstd 1.6.0)}"
ZYDIS_DIR="${ZYDIS_DIR:?set ZYDIS_DIR to the Zydis source directory (with dependencies/zycore)}"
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

# Any change of compiler/flags invalidates every cached object.
STAMP="$OUT/.build_flags"
NOW="$CC $CFLAGS $ZYFLAGS"
if [ -f "$STAMP" ] && [ "$(cat "$STAMP")" != "$NOW" ]; then
  echo "flags changed -> discarding cached objects"
  rm -f "$OUT"/obj_*.o
fi
printf '%s' "$NOW" > "$STAMP"

# compile SRC OBJ [extra flags]: rebuild when the object is missing or older than the source
compile() { # $1 = source, $2 = object, rest = extra flags
  local src="$1" obj="$2"; shift 2
  if [ ! -f "$obj" ] || [ "$src" -nt "$obj" ]; then
    $CC $CFLAGS "$@" -c "$src" -o "$obj"
  fi
}

# zstd (common + compress + decompress).  The subset used by a single-threaded level-1
# one-shot compressor does not need pool.c / threading.c / zstdmt_compress.c (multi-thread).
for f in \
  common/debug.c common/entropy_common.c common/error_private.c common/fse_decompress.c \
  common/xxhash.c common/zstd_common.c \
  compress/fse_compress.c compress/hist.c compress/huf_compress.c compress/zstd_compress.c \
  compress/zstd_compress_literals.c compress/zstd_compress_sequences.c compress/zstd_compress_superblock.c \
  compress/zstd_double_fast.c compress/zstd_fast.c compress/zstd_lazy.c compress/zstd_ldm.c \
  compress/zstd_opt.c compress/zstd_preSplit.c \
  decompress/huf_decompress.c decompress/zstd_ddict.c decompress/zstd_decompress.c decompress/zstd_decompress_block.c ; do
  compile "$ZSTD_DIR/$f" "$OUT/obj_zstd_$(basename "${f%.c}").o"
done

# Zydis (instruction decoder only)
for f in Decoder DecoderData MetaInfo Mnemonic Register Segment SharedData String Utils Zydis ; do
  compile "$ZYDIS_DIR/src/$f.c" "$OUT/obj_zydis_$f.o" $ZYFLAGS
done

# driver: always recompiled
$CC $CFLAGS $ZYFLAGS -c "$HERE/src/zstdmem.c" -o "$OUT/zstdmem.o"
$CC -shared -nostdlib -Wl,--subsystem,native -Wl,--entry,DriverEntry \
    -o "$OUT/zstdmem.sys" "$OUT/zstdmem.o" "$OUT"/obj_*.o -lntoskrnl -lgcc

# user-mode control tool (always recompiled)
$CC -O2 -o "$OUT/zstdmemctl.exe" "$HERE/src/zstdmemctl.c"

ls -l "$OUT/zstdmem.sys" "$OUT/zstdmemctl.exe"
