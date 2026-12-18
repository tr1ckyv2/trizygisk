#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Download a custom kernel source repository at a chosen commit, configure it
# with its own defconfig, build vmlinux objects and modpost, and emit the
# tree's own Module.symvers for build-module.sh.

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: prepare-custom-tree.sh --repo OWNER/NAME --ref REF --release RELEASE \
                              --src DIR --kdir DIR --work DIR [options]

Required:
  --repo OWNER/NAME     GitHub kernel repository, e.g. Dodge-CLO/android_kernel_oneplus_sm8750
  --ref REF             Branch, tag, or full commit used when --commit is omitted
  --release RELEASE     Target kernel release from `uname -r`, e.g.
                        6.12.97-android16-7-g49288a0ab172-dirty-4k
  --src DIR             Empty directory for the extracted kernel source
  --kdir DIR            Empty directory for the configured kernel build tree
  --work DIR            Directory for temporary download artifacts

Options:
  --commit FULL_SHA     Full 40-character commit SHA to build (optional; empty uses --ref)
  --defconfig NAME      arm64 defconfig name under arch/arm64/configs (default: gki_defconfig)
  --cache-dir DIR       Keep reusing a cached source tarball here across builds (optional)
  --jobs N              Parallel make jobs (default: nproc)
  -h, --help            Show this help.

The source is built with the tree's own defconfig and LLVM toolchain. The
resulting $KDIR/vmlinux.symvers is copied to $KDIR/Module.symvers; no stock
GKI Module.symvers is used. When RELEASE contains -g<12 hex> and is not dirty
(-dirty), the commit must match that prefix so a wrong release fails before
download. A -dirty release may use a later commit that contains local-tree
fixes; the release string is still passed unchanged to build-module.sh.
EOF
}

die() {
    echo "prepare-custom-tree.sh: $*" >&2
    exit 1
}

note() {
    echo "==> $*" >&2
}

REPO=""
REF=""
COMMIT=""
RELEASE=""
SRC=""
KDIR=""
WORK=""
DEFCONFIG="gki_defconfig"
CACHE_DIR=""
JOBS="$(nproc 2>/dev/null || echo 1)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo)
            [[ $# -ge 2 ]] || die "--repo requires a value"
            REPO="$2"
            shift 2
            ;;
        --ref)
            [[ $# -ge 2 ]] || die "--ref requires a value"
            REF="$2"
            shift 2
            ;;
        --commit)
            [[ $# -ge 2 ]] || die "--commit requires a value"
            COMMIT="$2"
            shift 2
            ;;
        --release)
            [[ $# -ge 2 ]] || die "--release requires a value"
            RELEASE="$2"
            shift 2
            ;;
        --defconfig)
            [[ $# -ge 2 ]] || die "--defconfig requires a value"
            DEFCONFIG="$2"
            shift 2
            ;;
        --cache-dir)
            [[ $# -ge 2 ]] || die "--cache-dir requires a value"
            CACHE_DIR="$2"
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

[[ -n "$REPO" ]] || die "--repo is required"
[[ -n "$REF" ]] || die "--ref is required"
[[ -n "$RELEASE" ]] || die "--release is required"
[[ -n "$SRC" ]] || die "--src is required"
[[ -n "$KDIR" ]] || die "--kdir is required"
[[ -n "$WORK" ]] || die "--work is required"
[[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] \
    || die "invalid repo (expected OWNER/NAME): $REPO"
[[ "$REF" =~ ^[A-Za-z0-9._/-]+$ && "$REF" != *..* ]] \
    || die "invalid ref: $REF"
[[ "$DEFCONFIG" =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid defconfig name: $DEFCONFIG"
[[ "$RELEASE" =~ ^[A-Za-z0-9._+~-]+$ ]] || die "invalid release string: $RELEASE"
[[ "$RELEASE" =~ ^([0-9]+\.[0-9]+\.[0-9]+)- ]] \
    || die "release must start with <major>.<minor>.<patch>-: $RELEASE"
REL_VERSION="${BASH_REMATCH[1]}"
[[ "$JOBS" =~ ^[0-9]+$ && "$JOBS" -ge 1 ]] || die "--jobs must be a positive integer"
[[ -z "$COMMIT" ]] || [[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] \
    || die "--commit must be a full 40-character lowercase SHA: $COMMIT"

for tool in awk curl git make python3 tar; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done

if [[ -n "$COMMIT" ]]; then
    RESOLVED="$COMMIT"
else
    remote="https://github.com/${REPO}.git"
    refs="$(git ls-remote "$remote" \
        "refs/heads/${REF}" "refs/tags/${REF}" "refs/tags/${REF}^{}" 2>/dev/null || true)"
    branch_sha="$(printf '%s\n' "$refs" | awk -v r="refs/heads/${REF}" '$2 == r { print $1 }' | head -n1)"
    tag_sha="$(printf '%s\n' "$refs" | awk -v r="refs/tags/${REF}^{}" '$2 == r { print $1 }' | head -n1)"
    if [[ -z "$tag_sha" ]]; then
        tag_sha="$(printf '%s\n' "$refs" | awk -v r="refs/tags/${REF}" '$2 == r { print $1 }' | head -n1)"
    fi
    RESOLVED="${branch_sha:-$tag_sha}"
    [[ -n "$RESOLVED" ]] || die "cannot resolve ref '$REF' in $REPO (use --commit with a full SHA for an unadvertised commit)"
fi
[[ "$RESOLVED" =~ ^[0-9a-f]{40}$ ]] || die "resolved commit is not a 40-character SHA: $RESOLVED"

if [[ "$RELEASE" =~ -g([0-9a-f]{12}) ]]; then
    REL_SHA="${BASH_REMATCH[1]}"
    if [[ "$RESOLVED" != "$REL_SHA"* ]]; then
        if [[ "$RELEASE" == *-dirty* ]]; then
            note "warning: dirty release $RELEASE SHA $REL_SHA differs from commit $RESOLVED; using explicit release"
        else
            die "release $RELEASE SHA $REL_SHA does not match commit $RESOLVED"
        fi
    fi
fi

mkdir -p "$SRC" "$KDIR" "$WORK"
[[ -z "$(ls -A "$SRC")" ]] || die "--src must be empty: $SRC"
[[ -z "$(ls -A "$KDIR")" ]] || die "--kdir must be empty: $KDIR"
SRC="$(cd "$SRC" && pwd)"
KDIR="$(cd "$KDIR" && pwd)"
WORK="$(cd "$WORK" && pwd)"

SRC_URL="https://codeload.github.com/${REPO}/tar.gz/${RESOLVED}"
SRC_TAR="$WORK/custom-src.tar.gz"
if [[ -n "$CACHE_DIR" ]]; then
    mkdir -p "$CACHE_DIR"
    cache_key="${REPO//\//_}-${RESOLVED}"
    SRC_TAR="$CACHE_DIR/custom-${cache_key}.tar.gz"
    if [[ -s "$SRC_TAR" ]] && tar -tzf "$SRC_TAR" >/dev/null 2>&1; then
        note "using cached source archive $SRC_TAR"
    else
        rm -f "$SRC_TAR"
        note "downloading $REPO at $RESOLVED (cached to $SRC_TAR)"
        tmp_tar="$SRC_TAR.part.$$"
        if ! curl -fsSL --retry 3 -o "$tmp_tar" "$SRC_URL"; then
            rm -f "$tmp_tar"
            die "cannot download source for $REPO@$RESOLVED"
        fi
        mv "$tmp_tar" "$SRC_TAR"
    fi
else
    note "downloading $REPO at $RESOLVED"
    curl -fsSL --retry 3 -o "$SRC_TAR" "$SRC_URL" \
        || die "cannot download source for $REPO@$RESOLVED"
fi
tar -xzf "$SRC_TAR" -C "$SRC" --strip-components=1 \
    || die "cannot extract source for $REPO@$RESOLVED"
if [[ -z "$CACHE_DIR" ]]; then
    rm -f "$SRC_TAR"
fi

[[ -f "$SRC/Makefile" ]] || die "kernel Makefile not found in $SRC"
src_version="$(awk -F' = ' '
    /^VERSION = / { v = $2 }
    /^PATCHLEVEL = / { p = $2 }
    /^SUBLEVEL = / { s = $2 }
    END { print v "." p "." s }
' "$SRC/Makefile")"
[[ "$src_version" == "$REL_VERSION" ]] \
    || die "source version $src_version does not match release version $REL_VERSION"
[[ -f "$SRC/arch/arm64/configs/$DEFCONFIG" ]] \
    || die "defconfig not found: arch/arm64/configs/$DEFCONFIG"
[[ -d "$SRC/gki/aarch64/symbols" ]] \
    || die "KMI symbol directory not found: $SRC/gki/aarch64/symbols"
[[ -n "$(find "$SRC/gki/aarch64/symbols" -maxdepth 1 -type f -print -quit)" ]] \
    || die "KMI symbol directory is empty: $SRC/gki/aarch64/symbols"

note "configuring $DEFCONFIG"
MAKE_ARGS=(ARCH=arm64 LLVM=1 LLVM_IAS=1 -j"$JOBS")
if [[ -n "${CROSS_COMPILE:-}" ]]; then
    MAKE_ARGS+=("CROSS_COMPILE=$CROSS_COMPILE")
fi
if [[ -n "${CC:-}" ]]; then
    MAKE_ARGS+=("CC=$CC")
fi
make -C "$SRC" O="$KDIR" "${MAKE_ARGS[@]}" "$DEFCONFIG" \
    || die "defconfig $DEFCONFIG failed"
make -C "$SRC" O="$KDIR" "${MAKE_ARGS[@]}" olddefconfig \
    || die "olddefconfig failed"
make -C "$SRC" O="$KDIR" "${MAKE_ARGS[@]}" modules_prepare \
    || die "modules_prepare failed"

note "building vmlinux objects and generating $KDIR/vmlinux.symvers"
make -C "$SRC" O="$KDIR" "${MAKE_ARGS[@]}" vmlinux_o \
    || die "vmlinux_o build failed"
make -C "$SRC" O="$KDIR" "${MAKE_ARGS[@]}" modpost \
    || die "modpost failed"

[[ -s "$KDIR/vmlinux.symvers" ]] || die "modpost did not produce $KDIR/vmlinux.symvers"
cp "$KDIR/vmlinux.symvers" "$KDIR/Module.symvers"
grep -q $'\tmodule_layout\t' "$KDIR/Module.symvers" \
    || die "tree Module.symvers has no module_layout entry"
MODULE_LAYOUT="$(awk -F'\t' '$2 == "module_layout" { print $1; exit }' "$KDIR/Module.symvers")"
[[ -n "$MODULE_LAYOUT" ]] || die "cannot read module_layout CRC from $KDIR/Module.symvers"

note "prepared custom kernel tree"
echo "CUSTOM_COMMIT=$RESOLVED"
echo "CUSTOM_SRC=$SRC"
echo "CUSTOM_KDIR=$KDIR"
echo "CUSTOM_SYMVERS=$KDIR/Module.symvers"
echo "CUSTOM_KMI_WHITELIST=$SRC/gki/aarch64/symbols"
echo "CUSTOM_MODULE_LAYOUT=$MODULE_LAYOUT"
