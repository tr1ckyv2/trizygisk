#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Build the tr1inj Zygisk companion shared library for arm64-v8a.
# This is the inert API v5 scaffold only; it does not change the module ZIP.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
OUT_DIR=""
NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"

usage() {
    cat <<'EOF'
Usage: build-zygisk.sh --out DIR [--ndk DIR]

Builds libtr1inj_zygisk.so for aarch64-linux-android and copies it to
DIR/arm64-v8a.so. Requires cargo, the aarch64-linux-android Rust target,
and an Android NDK with clang.
EOF
}

die() {
    echo "build-zygisk.sh: $*" >&2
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

[[ -n "$OUT_DIR" ]] || die "--out is required"
command -v cargo >/dev/null 2>&1 || die "cargo is required"
command -v rustc >/dev/null 2>&1 || die "rustc is required"

if [[ -z "$NDK_DIR" ]]; then
    sdk_root="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/usr/local/lib/android/sdk}}"
    if [[ -d "$sdk_root/ndk" ]]; then
        NDK_DIR="$(find "$sdk_root/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
    fi
fi
[[ -n "$NDK_DIR" && -d "$NDK_DIR" ]] || die "Android NDK not found; pass --ndk DIR or set ANDROID_NDK_HOME"

case "$(uname -s)" in
    Linux) host_tag="linux-x86_64" ;;
    Darwin) host_tag="darwin-x86_64" ;;
    *) die "unsupported host: $(uname -s)" ;;
esac
llvm_bin="$NDK_DIR/toolchains/llvm/prebuilt/$host_tag/bin"
[[ -d "$llvm_bin" ]] || die "NDK LLVM bin directory not found: $llvm_bin"

linker=""
for api in 29 26 21; do
    candidate="$llvm_bin/aarch64-linux-android${api}-clang"
    if [[ -x "$candidate" ]]; then
        linker="$candidate"
        break
    fi
done
[[ -n "$linker" ]] || die "aarch64-linux-android clang linker not found under $llvm_bin"

if command -v rustup >/dev/null 2>&1; then
    rustup target list --installed 2>/dev/null | grep -qx 'aarch64-linux-android' \
        || die "Rust target aarch64-linux-android is not installed (run: rustup target add aarch64-linux-android)"
fi

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$linker"
cargo build --locked --release --manifest-path "$REPO_ROOT/Cargo.toml" \
    -p tr1inj-zygisk --target aarch64-linux-android

target_dir="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/aarch64-linux-android/release"
so_path="$target_dir/libtr1inj_zygisk.so"
[[ -f "$so_path" ]] || die "build did not produce $so_path"

nm_tool=""
for candidate in "$llvm_bin/llvm-nm" "$(command -v llvm-nm || true)"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
        nm_tool="$candidate"
        break
    fi
done
[[ -n "$nm_tool" ]] || die "llvm-nm not found for export verification"
exports="$("$nm_tool" -D --defined-only "$so_path")"
for symbol in zygisk_module_entry zygisk_companion_entry; do
    grep -Eq "[[:space:]]${symbol}$" <<<"$exports" || die "export not found: $symbol"
done

mkdir -p "$OUT_DIR"
out_path="$OUT_DIR/arm64-v8a.so"
cp "$so_path" "$out_path"
chmod 0644 "$out_path"
echo "wrote $out_path ($(wc -c < "$out_path") bytes)"
