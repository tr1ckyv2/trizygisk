#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Download the exact stock GKI source tag and its official CI artifacts
# (config, Module.symvers, KMI symbol list), then prepare an out-of-tree
# kernel build directory for build-module.sh.

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: prepare-gki-tree.sh --tag TAG --build-id ID --release RELEASE \
                           --src DIR --kdir DIR --work DIR [options]

Required:
  --tag TAG             GKI source tag, e.g. android16-6.12-2026-12_r2
  --build-id ID         ci.android.com kernel_aarch64 build ID, e.g. 17208047
  --release RELEASE     Stock kernel release (uname -r), e.g.
                        6.12.97-android16-7-g68cbc68b62af-ab17208047-4k
  --src DIR             Empty directory for the extracted GKI source tree
  --kdir DIR            Empty directory for the prepared kernel build tree
  --work DIR            Directory for downloaded CI artifacts

Options:
  --cache-dir DIR       Keep reusing a cached source tarball here across builds (optional)
  --jobs N              Parallel make jobs (default: nproc)
  -h, --help            Show this help.

The release string is checked against the tag commit, build ID, and source
Makefile version so a mismatched release/tag/build-id fails before building.
EOF
}

die() {
    echo "prepare-gki-tree.sh: $*" >&2
    exit 1
}

note() {
    echo "==> $*" >&2
}

TAG=""
BUILD_ID=""
RELEASE=""
SRC=""
KDIR=""
WORK=""
CACHE_DIR=""
JOBS="$(nproc 2>/dev/null || echo 1)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tag)
            [[ $# -ge 2 ]] || die "--tag requires a value"
            TAG="$2"
            shift 2
            ;;
        --build-id)
            [[ $# -ge 2 ]] || die "--build-id requires a value"
            BUILD_ID="$2"
            shift 2
            ;;
        --release)
            [[ $# -ge 2 ]] || die "--release requires a value"
            RELEASE="$2"
            shift 2
            ;;
        --src)
            [[ $# -ge 2 ]] || die "--src requires a value"
            SRC="$2"
            shift 2
            ;;
        --kdir)
            [[ $# -ge 2 ]] || die "--kdir requires a value"
            KDIR="$2"
            shift 2
            ;;
        --work)
            [[ $# -ge 2 ]] || die "--work requires a value"
            WORK="$2"
            shift 2
            ;;
        --cache-dir)
            [[ $# -ge 2 ]] || die "--cache-dir requires a value"
            CACHE_DIR="$2"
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

[[ -n "$TAG" ]] || die "--tag is required"
[[ -n "$BUILD_ID" ]] || die "--build-id is required"
[[ -n "$RELEASE" ]] || die "--release is required"
[[ -n "$SRC" ]] || die "--src is required"
[[ -n "$KDIR" ]] || die "--kdir is required"
[[ -n "$WORK" ]] || die "--work is required"
[[ "$BUILD_ID" =~ ^[0-9]+$ ]] || die "--build-id must be numeric: $BUILD_ID"
[[ "$TAG" =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid tag: $TAG"

# Release format: <ver>-android16-<gen>-g<sha12>-ab<build>-4k
[[ "$RELEASE" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-android16-[0-9]+-g([0-9a-f]{12})-ab([0-9]+)-4k$ ]] \
    || die "release does not match android16-6.12 stock format: $RELEASE"
REL_VERSION="${BASH_REMATCH[1]}"
REL_SHA="${BASH_REMATCH[2]}"
REL_BUILD_ID="${BASH_REMATCH[3]}"
[[ "$REL_BUILD_ID" == "$BUILD_ID" ]] \
    || die "release build id $REL_BUILD_ID does not match --build-id $BUILD_ID"

for tool in curl python3 tar make; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done

mkdir -p "$SRC" "$KDIR" "$WORK"
[[ -z "$(ls -A "$SRC")" ]] || die "--src must be empty: $SRC"
[[ -z "$(ls -A "$KDIR")" ]] || die "--kdir must be empty: $KDIR"

note "checking tag $TAG commit against release $RELEASE"
tag_json="$(curl -fsSL --retry 3 "https://android.googlesource.com/kernel/common/+/refs/tags/${TAG}?format=JSON")" \
    || die "cannot fetch tag metadata for $TAG"
tag_sha="$(printf '%s' "$tag_json" | python3 -c '
import json, sys
text = sys.stdin.read()
start = text.find("{")
if start < 0:
    raise SystemExit("no JSON object in tag response")
print(json.loads(text[start:])["commit"])
')" || die "cannot parse tag metadata for $TAG"
[[ "$tag_sha" == "$REL_SHA"* ]] \
    || die "tag $TAG commit $tag_sha does not match release SHA $REL_SHA"
note "tag commit: $tag_sha"

SRC_URL="https://android.googlesource.com/kernel/common/+archive/refs/tags/${TAG}.tar.gz"
SRC_TAR="$WORK/gki-src.tar.gz"
if [[ -n "$CACHE_DIR" ]]; then
    mkdir -p "$CACHE_DIR"
    SRC_TAR="$CACHE_DIR/gki-${TAG}.tar.gz"
    if [[ -s "$SRC_TAR" ]] && tar -tzf "$SRC_TAR" >/dev/null 2>&1; then
        note "using cached source archive $SRC_TAR"
    else
        rm -f "$SRC_TAR"
        note "downloading GKI source $TAG (cached to $SRC_TAR)"
        tmp_tar="$SRC_TAR.part.$$"
        if ! curl -fsSL --retry 3 -o "$tmp_tar" "$SRC_URL"; then
            rm -f "$tmp_tar"
            die "cannot download GKI source tag $TAG"
        fi
        mv "$tmp_tar" "$SRC_TAR"
    fi
else
    note "downloading GKI source $TAG"
    curl -fsSL --retry 3 -o "$SRC_TAR" "$SRC_URL" \
        || die "cannot download GKI source tag $TAG"
fi
tar -xzf "$SRC_TAR" -C "$SRC" || die "cannot extract GKI source tag $TAG"
if [[ -z "$CACHE_DIR" ]]; then
    rm -f "$SRC_TAR"
fi

src_version="$(awk -F' = ' '
    /^VERSION = / { v = $2 }
    /^PATCHLEVEL = / { p = $2 }
    /^SUBLEVEL = / { s = $2 }
    END { print v "." p "." s }
' "$SRC/Makefile")"
[[ "$src_version" == "$REL_VERSION" ]] \
    || die "source version $src_version does not match release version $REL_VERSION"
note "source version: $src_version"

artifact_base="https://ci.android.com/builds/submitted/${BUILD_ID}/kernel_aarch64/latest/raw"
if [[ -n "$CACHE_DIR" ]]; then
    artifact_cache="$CACHE_DIR/gki-artifacts-${BUILD_ID}"
    mkdir -p "$artifact_cache"
    for artifact in kernel_aarch64_dot_config kernel_aarch64_Module.symvers abi_symbollist.raw; do
        if [[ -s "$artifact_cache/$artifact" ]]; then
            note "using cached CI artifact $artifact (build $BUILD_ID)"
        else
            note "downloading official CI artifact $artifact (build $BUILD_ID) to cache"
            tmp_artifact="$artifact_cache/$artifact.part.$$"
            if ! curl -fsSL --retry 3 -o "$tmp_artifact" "$artifact_base/$artifact"; then
                rm -f "$tmp_artifact"
                die "cannot download $artifact for build $BUILD_ID"
            fi
            mv "$tmp_artifact" "$artifact_cache/$artifact"
        fi
        cp "$artifact_cache/$artifact" "$WORK/$artifact"
    done
else
    note "downloading official CI artifacts for build $BUILD_ID"
    for artifact in kernel_aarch64_dot_config kernel_aarch64_Module.symvers abi_symbollist.raw; do
        curl -fsSL --retry 3 -o "$WORK/$artifact" "$artifact_base/$artifact" \
            || die "cannot download $artifact for build $BUILD_ID"
    done
fi
grep -q $'\tmodule_layout\t' "$WORK/kernel_aarch64_Module.symvers" \
    || die "official Module.symvers has no module_layout entry"
grep -qx 'CONFIG_MODVERSIONS=y' "$WORK/kernel_aarch64_dot_config" \
    || die "official config does not enable CONFIG_MODVERSIONS"
[[ -s "$WORK/abi_symbollist.raw" ]] || die "official KMI symbol list is empty"

# CONFIG_MODULE_SIG_PROTECT_LIST points at this generated build input. An empty
# list is correct for building an external module: no module is marked as a
# protected exporter, and modpost only needs the file to exist.
: > "$SRC/protected_module_names_list"

cp "$WORK/kernel_aarch64_dot_config" "$KDIR/.config"

MAKE_ARGS=(ARCH=arm64 LLVM=1 LLVM_IAS=1 -j"$JOBS")
if [[ -n "${CROSS_COMPILE:-}" ]]; then
    MAKE_ARGS+=("CROSS_COMPILE=$CROSS_COMPILE")
fi

note "preparing kernel build tree in $KDIR"
make -C "$SRC" O="$KDIR" "${MAKE_ARGS[@]}" olddefconfig \
    || die "olddefconfig failed"
make -C "$SRC" O="$KDIR" "${MAKE_ARGS[@]}" modules_prepare \
    || die "modules_prepare failed"

cp "$WORK/kernel_aarch64_Module.symvers" "$KDIR/Module.symvers"

note "prepared GKI tree"
echo "GKI_SRC=$SRC"
echo "GKI_KDIR=$KDIR"
echo "GKI_SYMVERS=$WORK/kernel_aarch64_Module.symvers"
echo "GKI_KMI_WHITELIST=$WORK/abi_symbollist.raw"
