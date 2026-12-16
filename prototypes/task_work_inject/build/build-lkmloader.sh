#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Build the vendored lkmloader for Android arm64-v8a as a static executable.
# KernelSU/KazeSU preinit runs programs without a shell or /apex, so the
# binary must not need a dynamic linker.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$SCRIPT_DIR/kernelsu/lkmloader"
OUT_DIR=""
NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${ANDROID_NDK:-}}}"

usage() {
    cat <<'EOF'
Usage: build-lkmloader.sh --out DIR [--ndk DIR]

Builds a static aarch64 Android (arm64-v8a) lkmloader binary from the
vendored sources in kernelsu/lkmloader/ and copies it to DIR/lkmloader.

Options:
  --out DIR   Output directory (default: dist/bin).
  --ndk DIR   Android NDK root (default: $ANDROID_NDK_HOME, $ANDROID_NDK_ROOT,
              $ANDROID_NDK, or the newest NDK under $ANDROID_HOME/ndk).
  -h, --help  Show this help.
EOF
}

die() {
    echo "build-lkmloader.sh: $*" >&2
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out)
            [[ $# -ge 2 ]] || die "--out requires a value"
            OUT_DIR="$2"
            shift 2
            ;;
        --ndk)
            [[ $# -ge 2 ]] || die "--ndk requires a value"
            NDK_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown argument $1 (try --help)"
            ;;
    esac
done

[[ -n "$OUT_DIR" ]] || OUT_DIR="dist/bin"

if [[ -z "$NDK_DIR" ]]; then
    for candidate in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}"; do
        if [[ -n "$candidate" && -d "$candidate/ndk" ]]; then
            NDK_DIR="$(ls -1d "$candidate"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
            [[ -n "$NDK_DIR" ]] && break
        fi
    done
fi
[[ -n "$NDK_DIR" && -d "$NDK_DIR" ]] || die "Android NDK not found; set ANDROID_NDK_HOME or pass --ndk"

HOST_TAG="linux-x86_64"
if [[ "$(uname -s)" == "Darwin" ]]; then
    HOST_TAG="darwin-x86_64"
fi
TOOLCHAIN="$NDK_DIR/toolchains/llvm/prebuilt/$HOST_TAG"
CXX="$TOOLCHAIN/bin/aarch64-linux-android26-clang++"
[[ -x "$CXX" ]] || die "NDK C++ compiler not found: $CXX"
READELF="$TOOLCHAIN/bin/llvm-readelf"
[[ -x "$READELF" ]] || READELF="$(command -v readelf || true)"

for source in main.cpp loader.cpp vermagic.cpp; do
    [[ -f "$SRC_DIR/src/$source" ]] || die "missing vendored source: $SRC_DIR/src/$source"
done
[[ -f "$SRC_DIR/LICENSE" ]] || die "missing vendored license: $SRC_DIR/LICENSE"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/tr1inj-lkmloader.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
BIN="$TMP/lkmloader"

# -static avoids any dependency on the dynamic linker; preinit only has
# /system mounted and no /apex. The result is a static ET_EXEC ELF, which
# the kernel can exec directly before SELinux policy is loaded.
"$CXX" \
    -std=c++17 \
    -Oz \
    -static \
    -ffunction-sections \
    -fdata-sections \
    -fvisibility=hidden \
    -fvisibility-inlines-hidden \
    -Wall \
    -Wextra \
    -Wpedantic \
    -I"$SRC_DIR/src" \
    "$SRC_DIR/src/main.cpp" \
    "$SRC_DIR/src/loader.cpp" \
    "$SRC_DIR/src/vermagic.cpp" \
    -Wl,--gc-sections \
    -Wl,--strip-all \
    -o "$BIN"

if [[ -n "$READELF" ]]; then
    "$READELF" -h "$BIN" | grep -q 'Machine:.*AArch64' \
        || die "built binary is not AArch64"
    if "$READELF" -l "$BIN" | grep -q 'INTERP'; then
        die "built binary has a dynamic interpreter (not static)"
    fi
    if command -v readelf >/dev/null 2>&1 && readelf -d "$BIN" 2>/dev/null | grep -q 'NEEDED'; then
        die "built binary has dynamic library dependencies"
    fi
fi

mkdir -p "$OUT_DIR"
cp "$BIN" "$OUT_DIR/lkmloader"
chmod 0755 "$OUT_DIR/lkmloader"
echo "wrote $OUT_DIR/lkmloader ($(wc -c < "$OUT_DIR/lkmloader") bytes)"
