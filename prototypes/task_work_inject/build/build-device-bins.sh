#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Build static aarch64-musl userspace test binaries for the tr1inj_proto
# WebUI. The binaries run on Android without depending on the device's libc
# or on any files outside the module directory.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
OUT_DIR=""

usage() {
    cat <<'EOF'
Usage: build-device-bins.sh --out DIR

Builds tr1inj_runner and tr1inj_check for aarch64-unknown-linux-musl
(statically linked) and copies them into DIR.
EOF
}

die() {
    echo "build-device-bins.sh: $*" >&2
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out)
            [[ $# -ge 2 ]] || die "--out requires a value"
            OUT_DIR="$2"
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

SYSROOT="$(rustc --print sysroot)"
HOST="$(rustc -vV | sed -n 's/^host: //p')"
RUST_LLD="$SYSROOT/lib/rustlib/$HOST/bin/rust-lld"
[[ -x "$RUST_LLD" ]] || die "rust-lld not found: $RUST_LLD"

TMP_LINKER="$(mktemp -d "${TMPDIR:-/tmp}/tr1inj-lld.XXXXXX")"
trap 'rm -rf "$TMP_LINKER"' EXIT
ln -s "$RUST_LLD" "$TMP_LINKER/ld.lld"

export RUSTFLAGS="-C linker=$TMP_LINKER/ld.lld -C linker-flavor=ld.lld"
cargo build --locked --release --manifest-path "$REPO_ROOT/Cargo.toml" \
    -p tr1inj-check \
    --bin tr1inj_runner --bin tr1inj_check \
    --target aarch64-unknown-linux-musl

TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/aarch64-unknown-linux-musl/release"
mkdir -p "$OUT_DIR"
for bin in tr1inj_runner tr1inj_check; do
    [[ -f "$TARGET_DIR/$bin" ]] || die "build did not produce $TARGET_DIR/$bin"
    cp "$TARGET_DIR/$bin" "$OUT_DIR/$bin"
    chmod 0755 "$OUT_DIR/$bin"
    echo "wrote $OUT_DIR/$bin ($(wc -c < "$OUT_DIR/$bin") bytes)"
done
