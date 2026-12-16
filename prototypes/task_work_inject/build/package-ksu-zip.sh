#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Package one or more verified tr1inj_proto.ko files into a KernelSU/KazeSU
# installable module ZIP.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE_DIR="$SCRIPT_DIR/kernelsu"

usage() {
    cat <<'EOF'
Usage: package-ksu-zip.sh --version SHA --out ZIP --ko KMI=KO --release KMI=RELEASE [options]

Required:
  --version SHA          Module version (short commit SHA).
  --out ZIP              Output KernelSU module ZIP path.
  --ko KMI=PATH          Verified module for KMI (repeatable), e.g.
                         android16-6.12=out/android16-6.12/tr1inj_proto.ko
  --release KMI=RELEASE  Stock kernel release baked into that KMI's vermagic
                         (repeatable; one per --ko).

Options:
  --author NAME          module.prop author (default: tr1ckyv2).
  --description TEXT     module.prop description.
  --kernel-source TEXT   Kernel source label shown in README.md
                         (default: Stok GKI (Android Common Kernel android16-6.12)).
  --kernel-commit TEXT   Kernel commit shown in README.md (default: -).
  --module-layout CRC    module_layout CRC shown in README.md (default: -).
  -h, --help             Show this help.

ZIP contents: module.prop, README.md, customize.sh, preinit/preinit.conf,
ko/<KMI>/tr1inj_proto.ko.
EOF
}

die() {
    echo "package-ksu-zip.sh: $*" >&2
    exit 1
}

VERSION=""
OUT=""
AUTHOR="tr1ckyv2"
DESCRIPTION="Experimental tr1inj kernel-module prototype for stock GKI (not a Zygisk module)."
KERNEL_SOURCE="Stok GKI (Android Common Kernel android16-6.12)"
KERNEL_COMMIT="-"
MODULE_LAYOUT="-"
KO_KMIS=()
KO_PATHS=()
REL_KMIS=()
REL_VALUES=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            [[ $# -ge 2 ]] || die "--version requires a value"
            VERSION="$2"
            shift 2
            ;;
        --out)
            [[ $# -ge 2 ]] || die "--out requires a value"
            OUT="$2"
            shift 2
            ;;
        --author)
            [[ $# -ge 2 ]] || die "--author requires a value"
            AUTHOR="$2"
            shift 2
            ;;
        --description)
            [[ $# -ge 2 ]] || die "--description requires a value"
            DESCRIPTION="$2"
            shift 2
            ;;
        --kernel-source)
            [[ $# -ge 2 ]] || die "--kernel-source requires a value"
            KERNEL_SOURCE="$2"
            shift 2
            ;;
        --kernel-commit)
            [[ $# -ge 2 ]] || die "--kernel-commit requires a value"
            KERNEL_COMMIT="$2"
            shift 2
            ;;
        --module-layout)
            [[ $# -ge 2 ]] || die "--module-layout requires a value"
            MODULE_LAYOUT="$2"
            shift 2
            ;;
        --ko)
            [[ $# -ge 2 ]] || die "--ko requires KMI=PATH"
            spec="$2"
            [[ "$spec" == *=* ]] || die "--ko needs KMI=PATH: $spec"
            kmi="${spec%%=*}"
            path="${spec#*=}"
            KO_KMIS+=("$kmi")
            KO_PATHS+=("$path")
            shift 2
            ;;
        --release)
            [[ $# -ge 2 ]] || die "--release requires KMI=RELEASE"
            spec="$2"
            [[ "$spec" == *=* ]] || die "--release needs KMI=RELEASE: $spec"
            kmi="${spec%%=*}"
            rel="${spec#*=}"
            REL_KMIS+=("$kmi")
            REL_VALUES+=("$rel")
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

[[ -n "$VERSION" ]] || die "--version is required"
[[ "$VERSION" =~ ^[0-9a-fA-F]{4,40}$ ]] || die "--version must be a commit SHA prefix: $VERSION"
[[ -n "$OUT" ]] || die "--out is required"
[[ ${#KO_KMIS[@]} -gt 0 ]] || die "at least one --ko KMI=PATH is required"
[[ "$AUTHOR" != *$'\n'* ]] || die "--author must be a single line"
[[ "$DESCRIPTION" != *$'\n'* ]] || die "--description must be a single line"
[[ -n "$KERNEL_SOURCE" && "$KERNEL_SOURCE" != *$'\n'* ]] \
    || die "--kernel-source must be a non-empty single line"
[[ -n "$KERNEL_COMMIT" && "$KERNEL_COMMIT" != *$'\n'* ]] \
    || die "--kernel-commit must be a non-empty single line"
[[ -n "$MODULE_LAYOUT" && "$MODULE_LAYOUT" != *$'\n'* ]] \
    || die "--module-layout must be a non-empty single line"
[[ -f "$TEMPLATE_DIR/README.md.in" && -f "$TEMPLATE_DIR/customize.sh" \
    && -f "$TEMPLATE_DIR/preinit.conf" ]] || die "packaging templates missing under $TEMPLATE_DIR"

declare -A REL_MAP=()
for ((i = 0; i < ${#REL_KMIS[@]}; i++)); do
    kmi="${REL_KMIS[$i]}"
    rel="${REL_VALUES[$i]}"
    [[ "$kmi" =~ ^[a-z0-9][a-z0-9.-]*$ ]] || die "invalid KMI name: $kmi"
    [[ "$rel" =~ ^[A-Za-z0-9._+~-]+$ ]] || die "invalid release string: $rel"
    [[ -z "${REL_MAP[$kmi]+set}" ]] || die "duplicate --release for $kmi"
    REL_MAP["$kmi"]="$rel"
done

declare -A SEEN_KMIS=()
for ((i = 0; i < ${#KO_KMIS[@]}; i++)); do
    kmi="${KO_KMIS[$i]}"
    path="${KO_PATHS[$i]}"
    [[ "$kmi" =~ ^[a-z0-9][a-z0-9.-]*$ ]] || die "invalid KMI name: $kmi"
    [[ -z "${SEEN_KMIS[$kmi]+set}" ]] || die "duplicate --ko for $kmi"
    SEEN_KMIS["$kmi"]=1
    [[ -z "${REL_MAP[$kmi]+set}" ]] || continue
    die "missing --release for $kmi"
done
for kmi in "${REL_KMIS[@]}"; do
    [[ -n "${SEEN_KMIS[$kmi]+set}" ]] || die "--release without matching --ko for $kmi"
done

for ((i = 0; i < ${#KO_KMIS[@]}; i++)); do
    path="${KO_PATHS[$i]}"
    [[ -f "$path" && -s "$path" ]] || die "module file missing or empty: $path"
done

TMP="$(mktemp -d "${TMPDIR:-/tmp}/tr1inj-ksu.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
STAGE="$TMP/stage"
mkdir -p "$STAGE/preinit" "$STAGE/ko"

KMIS=""
RELEASES=""
CASES="$TMP/cases"
: > "$CASES"
for ((i = 0; i < ${#KO_KMIS[@]}; i++)); do
    kmi="${KO_KMIS[$i]}"
    path="${KO_PATHS[$i]}"
    rel="${REL_MAP[$kmi]}"
    kmis_join="${KMIS:+$KMIS, }$kmi"
    KMIS="$kmis_join"
    rel_join="${RELEASES:+$RELEASES; }$kmi=$rel"
    RELEASES="$rel_join"
    printf "    '%s') tr1inj_kmi='%s' ;;\n" "$rel" "$kmi" >> "$CASES"
    mkdir -p "$STAGE/ko/$kmi"
    cp "$path" "$STAGE/ko/$kmi/tr1inj_proto.ko"
    chmod 0644 "$STAGE/ko/$kmi/tr1inj_proto.ko"
done

cat > "$STAGE/module.prop" <<EOF
id=tr1inj_proto
name=tr1inj_proto (experimental kernel module)
version=$VERSION
author=$AUTHOR
description=$DESCRIPTION
EOF

escape_sed() {
    printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g'
}

sed \
    -e "s|@VERSION@|$(escape_sed "$VERSION")|g" \
    -e "s|@KMIS@|$(escape_sed "$KMIS")|g" \
    -e "s|@RELEASES@|$(escape_sed "$RELEASES")|g" \
    -e "s|@KERNEL_SOURCE@|$(escape_sed "$KERNEL_SOURCE")|g" \
    -e "s|@KERNEL_COMMIT@|$(escape_sed "$KERNEL_COMMIT")|g" \
    -e "s|@MODULE_LAYOUT@|$(escape_sed "$MODULE_LAYOUT")|g" \
    "$TEMPLATE_DIR/README.md.in" > "$STAGE/README.md"

awk -v casesfile="$CASES" '
    $0 == "@RELEASE_CASES@" {
        while ((getline line < casesfile) > 0) print line
        close(casesfile)
        next
    }
    { print }
' "$TEMPLATE_DIR/customize.sh" \
    | sed \
        -e "s|@KMIS@|$(escape_sed "$KMIS")|g" \
        -e "s|@RELEASES@|$(escape_sed "$RELEASES")|g" \
        > "$STAGE/customize.sh"
chmod 0755 "$STAGE/customize.sh"

cp "$TEMPLATE_DIR/preinit.conf" "$STAGE/preinit/preinit.conf"

mkdir -p "$(dirname "$OUT")"
OUT_ABS="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"
rm -f "$OUT_ABS"
ZIP_FILES=(README.md customize.sh module.prop preinit/preinit.conf)
for ((i = 0; i < ${#KO_KMIS[@]}; i++)); do
    ZIP_FILES+=("ko/${KO_KMIS[$i]}/tr1inj_proto.ko")
done
(
    cd "$STAGE"
    zip -q -X "$OUT_ABS" "${ZIP_FILES[@]}"
)
echo "wrote $OUT_ABS ($(wc -c < "$OUT_ABS") bytes; KMIs: $KMIS)"
