#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Build tr1inj_proto.ko against a GKI android16-6.12 tree for stock KMI,
# optionally sign it, and verify it with tr1inj_module_check.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$MODULE_DIR/../.." && pwd)"
CHECK_BIN="${TR1INJ_MODULE_CHECK:-}"

usage() {
    cat <<'EOF'
Usage: build-module.sh --kdir <gki-tree> [options]

Required:
  --kdir DIR            Prepared GKI android16-6.12 aarch64 kernel build tree.
                        Also read from the KDIR environment variable.

Options:
  --mode MODE           out-of-tree (default) or in-tree (copy into KDIR and
                        build under KDIR/drivers/misc/tr1inj_proto_build_<pid>).
  --release RELEASE     Stock kernel release (KMI release), e.g. output of
                        `adb shell uname -r`. Updates KDIR generated release
                        headers when needed. Also read from KERNELRELEASE.
  --out DIR             Output directory (default: <script>/out).
  --testing             Enable TR1INJ_TESTING=1 (test build); default prod.
  --symvers FILE        Module.symvers to check against
                        (default: <KDIR>/Module.symvers).
  --kmi PATH            KMI whitelist file or gki/aarch64/symbols directory
                        (default: <KDIR>/gki/aarch64/symbols).
  --vermagic STRING     Override expected vermagic (advanced; default is
                        derived from --release and KDIR .config).
  --sign-key FILE       Optional private key PEM for scripts/sign-file.
  --sign-cert FILE      Optional X.509 certificate. If omitted: sibling
                        <key>.x509 / <key>.pem->.x509, or a certificate inside
                        the --sign-key PEM is used.
  --sign-hash ALGO      Hash for sign-file (default: KDIR CONFIG_MODULE_SIG_HASH,
                        else sha256).
  --forbid SYMBOL       Extra forbidden imported symbol (repeatable;
                        kallsyms_lookup_name is always forbidden).
  --jobs N              Parallel make jobs (default: nproc).
  -h, --help            Show this help.

Environment:
  KDIR, KERNELRELEASE, TR1INJ_TESTING=1, LLVM (default 1), CROSS_COMPILE, CC,
  TR1INJ_SKIP_BTF=1, CARGO_NET_OFFLINE=true, TR1INJ_MODULE_CHECK=/path/to/bin.

No signing key or certificate is read from or written to the repository.
Without --sign-key the output is unsigned. A stock kernel with
CONFIG_MODULE_SIG_FORCE=y will reject an unsigned or untrusted module.
EOF
}

die() {
    echo "build-module.sh: $*" >&2
    exit 1
}

note() {
    echo "==> $*" >&2
}

KDIR="${KDIR:-}"
MODE="out-of-tree"
RELEASE="${KERNELRELEASE:-}"
OUT_DIR="$SCRIPT_DIR/out"
TESTING="${TR1INJ_TESTING:-0}"
SYMVERS=""
KMI=""
VERMAGIC_OVERRIDE=""
SIGN_KEY=""
SIGN_CERT=""
SIGN_HASH=""
JOBS="$(nproc 2>/dev/null || echo 1)"
FORBIDDEN=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --kdir)
            [[ $# -ge 2 ]] || die "--kdir requires a value"
            KDIR="$2"
            shift 2
            ;;
        --mode)
            [[ $# -ge 2 ]] || die "--mode requires a value"
            MODE="$2"
            shift 2
            ;;
        --release)
            [[ $# -ge 2 ]] || die "--release requires a value"
            RELEASE="$2"
            shift 2
            ;;
        --out)
            [[ $# -ge 2 ]] || die "--out requires a value"
            OUT_DIR="$2"
            shift 2
            ;;
        --testing)
            TESTING=1
            shift
            ;;
        --symvers)
            [[ $# -ge 2 ]] || die "--symvers requires a value"
            SYMVERS="$2"
            shift 2
            ;;
        --kmi)
            [[ $# -ge 2 ]] || die "--kmi requires a value"
            KMI="$2"
            shift 2
            ;;
        --vermagic)
            [[ $# -ge 2 ]] || die "--vermagic requires a value"
            VERMAGIC_OVERRIDE="$2"
            shift 2
            ;;
        --sign-key)
            [[ $# -ge 2 ]] || die "--sign-key requires a value"
            SIGN_KEY="$2"
            shift 2
            ;;
        --sign-cert)
            [[ $# -ge 2 ]] || die "--sign-cert requires a value"
            SIGN_CERT="$2"
            shift 2
            ;;
        --sign-hash)
            [[ $# -ge 2 ]] || die "--sign-hash requires a value"
            SIGN_HASH="$2"
            shift 2
            ;;
        --forbid)
            [[ $# -ge 2 ]] || die "--forbid requires a value"
            FORBIDDEN+=("$2")
            shift 2
            ;;
        --jobs)
            [[ $# -ge 2 ]] || die "--jobs requires a value"
            JOBS="$2"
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

case "$MODE" in
    out-of-tree|in-tree) ;;
    *) die "--mode must be out-of-tree or in-tree" ;;
esac

[[ -n "$KDIR" ]] || die "--kdir <gki-tree> or KDIR is required"
KDIR="$(cd "$KDIR" && pwd)" || die "KDIR does not exist: $KDIR"
[[ -f "$KDIR/Makefile" ]] || die "KDIR is not a kernel tree: $KDIR"
[[ -f "$MODULE_DIR/tr1inj_proto.c" && -f "$MODULE_DIR/Makefile" ]] \
    || die "module source/Makefile not found under $MODULE_DIR"

config_value() {
    local key="$1" value=""
    if [[ -f "$KDIR/.config" ]]; then
        value="$(grep -m1 "^${key}=" "$KDIR/.config" | cut -d= -f2- || true)"
    fi
    if [[ -z "$value" && -f "$KDIR/include/config/auto.conf" ]]; then
        value="$(grep -m1 "^${key}=" "$KDIR/include/config/auto.conf" | cut -d= -f2- || true)"
    fi
    printf '%s' "$value"
}

# Resolve the stock/KMI release: --release > KERNELRELEASE > KDIR kernel.release.
if [[ -z "$RELEASE" && -f "$KDIR/include/config/kernel.release" ]]; then
    RELEASE="$(tr -d ' \t\r\n' < "$KDIR/include/config/kernel.release")"
fi
[[ -n "$RELEASE" ]] || die "kernel release unknown; pass --release <stock-release>"

MAKE_ARGS=(ARCH=arm64 "LLVM=${LLVM:-1}" -j"$JOBS")
if [[ -n "${CROSS_COMPILE:-}" ]]; then
    MAKE_ARGS+=("CROSS_COMPILE=$CROSS_COMPILE")
fi
if [[ -n "${CC:-}" ]]; then
    MAKE_ARGS+=("CC=$CC")
fi

# Keep the generated release headers aligned with the requested stock release.
kernel_release_file="$KDIR/include/config/kernel.release"
utsrelease_file="$KDIR/include/generated/utsrelease.h"
need_release_update=0
if [[ ! -f "$kernel_release_file" ]] \
    || [[ "$(tr -d ' \t\r\n' < "$kernel_release_file")" != "$RELEASE" ]]; then
    need_release_update=1
fi
if [[ ! -f "$utsrelease_file" ]] \
    || ! grep -q "UTS_RELEASE \"$RELEASE\"" "$utsrelease_file"; then
    need_release_update=1
fi
if [[ "$need_release_update" -eq 1 ]]; then
    note "updating generated release headers in KDIR to $RELEASE"
    if [[ "$RELEASE" != "" && -f "$utsrelease_file" ]] \
        && grep -q "UTS_RELEASE" "$utsrelease_file" \
        && ! grep -q "UTS_RELEASE \"$RELEASE\"" "$utsrelease_file"; then
        rm -f "$utsrelease_file"
    fi
    make -C "$KDIR" "${MAKE_ARGS[@]}" KERNELRELEASE="$RELEASE" \
        include/config/kernel.release include/generated/utsrelease.h
    grep -q "UTS_RELEASE \"$RELEASE\"" "$utsrelease_file" \
        || die "failed to update $utsrelease_file to $RELEASE"
fi

# Expected vermagic matches include/linux/vermagic.h and KDIR .config.
if [[ -n "$VERMAGIC_OVERRIDE" ]]; then
    EXPECTED_VERMAGIC="$VERMAGIC_OVERRIDE"
else
    EXPECTED_VERMAGIC="$RELEASE"
    if [[ "$(config_value CONFIG_SMP)" == "y" ]]; then
        EXPECTED_VERMAGIC+=" SMP"
    fi
    if [[ "$(config_value CONFIG_PREEMPT_BUILD)" == "y" ]]; then
        EXPECTED_VERMAGIC+=" preempt"
    elif [[ "$(config_value CONFIG_PREEMPT_RT)" == "y" ]]; then
        EXPECTED_VERMAGIC+=" preempt_rt"
    fi
    if [[ "$(config_value CONFIG_MODULE_UNLOAD)" == "y" ]]; then
        EXPECTED_VERMAGIC+=" mod_unload"
    fi
    if [[ "$(config_value CONFIG_MODVERSIONS)" == "y" ]]; then
        EXPECTED_VERMAGIC+=" modversions"
    fi
    EXPECTED_VERMAGIC+=" aarch64"
fi

# Keep module BTF when a working pahole exists; otherwise skip only module BTF.
BUILD_EXTRA=()
if [[ "${TR1INJ_SKIP_BTF:-0}" == "1" ]] \
    || ! command -v pahole >/dev/null 2>&1 \
    || ! pahole --help >/dev/null 2>&1; then
    BUILD_EXTRA+=(CONFIG_DEBUG_INFO_BTF_MODULES=)
    note "pahole unavailable; skipping module BTF (CONFIG_DEBUG_INFO_BTF_MODULES=)"
fi

STAGE_DIR=""
IN_TREE_DIR=""
cleanup() {
    if [[ -n "$STAGE_DIR" && -d "$STAGE_DIR" ]]; then
        rm -rf "$STAGE_DIR"
    fi
    if [[ -n "$IN_TREE_DIR" && -d "$IN_TREE_DIR" ]]; then
        rm -rf "$IN_TREE_DIR"
    fi
}
trap cleanup EXIT

if [[ "$MODE" == "out-of-tree" ]]; then
    STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tr1inj-o2t.XXXXXX")"
    cp "$MODULE_DIR/Makefile" "$MODULE_DIR/tr1inj_proto.c" "$STAGE_DIR/"
    BUILD_DIR="$STAGE_DIR"
    note "out-of-tree build in $BUILD_DIR"
else
    IN_TREE_DIR="$KDIR/drivers/misc/tr1inj_proto_build_$$"
    mkdir -p "$IN_TREE_DIR"
    cp "$MODULE_DIR/Makefile" "$MODULE_DIR/tr1inj_proto.c" "$IN_TREE_DIR/"
    BUILD_DIR="$IN_TREE_DIR"
    note "in-tree build in $BUILD_DIR"
fi

note "building tr1inj_proto.ko (release=$RELEASE testing=$TESTING)"
make -C "$KDIR" "${MAKE_ARGS[@]}" \
    M="$BUILD_DIR" \
    KERNELRELEASE="$RELEASE" \
    TR1INJ_TESTING="$TESTING" \
    "${BUILD_EXTRA[@]}" \
    modules

BUILT_KO="$BUILD_DIR/tr1inj_proto.ko"
[[ -f "$BUILT_KO" ]] || die "Kbuild did not produce $BUILT_KO"

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
OUT_KO="$OUT_DIR/tr1inj_proto.ko"
cp "$BUILT_KO" "$OUT_KO"
note "wrote $OUT_KO ($(wc -c < "$OUT_KO") bytes)"

if [[ -n "$SIGN_KEY" ]]; then
    [[ -f "$SIGN_KEY" ]] || die "signing key not found: $SIGN_KEY"
    if [[ -z "$SIGN_CERT" ]]; then
        for candidate in "${SIGN_KEY}.x509" "${SIGN_KEY%.pem}.x509" "${SIGN_KEY%.priv}.x509"; do
            if [[ -f "$candidate" ]]; then
                SIGN_CERT="$candidate"
                break
            fi
        done
    fi
    if [[ -z "$SIGN_CERT" ]] && grep -q "BEGIN CERTIFICATE" "$SIGN_KEY" 2>/dev/null; then
        SIGN_CERT="$SIGN_KEY"
    fi
    [[ -n "$SIGN_CERT" ]] || die "--sign-key needs --sign-cert (or a sibling .x509 / cert in the PEM)"
    [[ -f "$SIGN_CERT" ]] || die "signing certificate not found: $SIGN_CERT"
    if [[ -z "$SIGN_HASH" ]]; then
        SIGN_HASH="$(config_value CONFIG_MODULE_SIG_HASH | tr -d '"')"
    fi
    [[ -n "$SIGN_HASH" ]] || SIGN_HASH=sha256
    SIGN_FILE="$KDIR/scripts/sign-file"
    if [[ ! -x "$SIGN_FILE" ]]; then
        note "building KDIR scripts/sign-file"
        make -C "$KDIR" "${MAKE_ARGS[@]}" scripts/sign-file || true
    fi
    [[ -x "$SIGN_FILE" ]] || die "sign-file is not available at $SIGN_FILE"
    note "signing with $SIGN_FILE (hash=$SIGN_HASH)"
    "$SIGN_FILE" "$SIGN_HASH" "$SIGN_KEY" "$SIGN_CERT" "$OUT_KO"
    note "signed $OUT_KO ($(wc -c < "$OUT_KO") bytes)"
else
    note "no --sign-key given: output is unsigned (CONFIG_MODULE_SIG_FORCE devices will reject it)"
fi

if [[ -z "$SYMVERS" ]]; then
    SYMVERS="$KDIR/Module.symvers"
fi
[[ -f "$SYMVERS" ]] || die "Module.symvers not found: $SYMVERS (pass --symvers)"
if [[ -z "$KMI" ]]; then
    for candidate in \
        "$KDIR/gki/aarch64/symbols" \
        "$KDIR/source/gki/aarch64/symbols" \
        "$KDIR/abi_symbollist.raw"; do
        if [[ -e "$candidate" ]]; then
            KMI="$candidate"
            break
        fi
    done
fi
[[ -n "$KMI" && -e "$KMI" ]] || die "KMI whitelist not found; pass --kmi <file-or-dir>"

if [[ -z "$CHECK_BIN" ]]; then
    CHECK_BIN="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/debug/tr1inj_module_check"
    if [[ "${CHECK_BIN#/}" == "$CHECK_BIN" ]]; then
        CHECK_BIN="$(pwd)/$CHECK_BIN"
    fi
    if [[ ! -x "$CHECK_BIN" || -n "$(find "$REPO_ROOT/prototypes/task_work_inject/check/src" -newer "$CHECK_BIN" -name '*.rs' -print -quit)" ]]; then
        command -v cargo >/dev/null 2>&1 || die "cargo is required to build tr1inj_module_check"
        note "building tr1inj_module_check"
        cargo build --quiet --locked --manifest-path "$REPO_ROOT/Cargo.toml" \
            -p tr1inj-check --bin tr1inj_module_check
    fi
fi
[[ -x "$CHECK_BIN" ]] || die "verifier binary not found: $CHECK_BIN"

CHECK_ARGS=(--module "$OUT_KO" --symvers "$SYMVERS" --whitelist "$KMI" --vermagic "$EXPECTED_VERMAGIC")
for symbol in "${FORBIDDEN[@]}"; do
    CHECK_ARGS+=(--forbid "$symbol")
done

note "verifying $OUT_KO against stock KMI"
"$CHECK_BIN" "${CHECK_ARGS[@]}"
