#!/usr/bin/env bash
# Build offset_finder (user-mode offline PE/PDB analyzer).
# Required environment variables:
#   ZYDIS_DIR  - path to a Zydis v4 source tree (contains include/, src/, dependencies/zycore/include)
# Optional environment variables:
#   CC         - C compiler (default: gcc)
#   BUILD_DIR  - output directory for the executable (default: ./build; never written into tools/ by default outside user choice)
set -euo pipefail

if [[ -z "${ZYDIS_DIR:-}" ]]; then
    echo "error: please set ZYDIS_DIR to the Zydis v4 source directory" >&2
    exit 1
fi
if [[ ! -f "$ZYDIS_DIR/src/Decoder.c" || ! -d "$ZYDIS_DIR/dependencies/zycore/include" ]]; then
    echo "error: ZYDIS_DIR does not look like a Zydis v4 source tree: $ZYDIS_DIR" >&2
    exit 1
fi

CC="${CC:-gcc}"
BUILD_DIR="${BUILD_DIR:-./build}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

mkdir -p "$BUILD_DIR"

ZYDIS_SRCS=(
    Decoder.c DecoderData.c Formatter.c FormatterATT.c FormatterBase.c
    FormatterBuffer.c FormatterIntel.c MetaInfo.c Mnemonic.c Register.c
    Segment.c SharedData.c String.c Utils.c Zydis.c
)
ZYCORE_SRCS=(
    Allocator.c Format.c List.c String.c Vector.c Zycore.c
)

SRCS=(
    "$SCRIPT_DIR/main.c"
    "$SCRIPT_DIR/of_pe.c"
    "$SCRIPT_DIR/of_rules.c"
    "$SCRIPT_DIR/of_pdb.c"
)
for s in "${ZYDIS_SRCS[@]}"; do SRCS+=("$ZYDIS_DIR/src/$s"); done
for s in "${ZYCORE_SRCS[@]}"; do SRCS+=("$ZYDIS_DIR/dependencies/zycore/src/$s"); done

"$CC" -O2 -Wall -Wextra -Werror \
    -DZYCORE_STATIC_BUILD -DZYDIS_STATIC_BUILD \
    -I"$SCRIPT_DIR" \
    -I"$ZYDIS_DIR/include" -I"$ZYDIS_DIR/src" \
    -I"$ZYDIS_DIR/dependencies/zycore/include" \
    "${SRCS[@]}" -o "$BUILD_DIR/offset_finder.exe" \
    -ldbghelp

echo "built: $BUILD_DIR/offset_finder.exe"
