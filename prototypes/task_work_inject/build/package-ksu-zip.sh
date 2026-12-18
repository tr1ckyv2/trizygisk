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
  --lkmloader PATH       Static aarch64 lkmloader binary for
                         preinit/bin/lkmloader (required).
  --zygisk-so PATH       Zygisk arm64-v8a shared library for
                         zygisk/arm64-v8a.so (required).

Options:
  --author NAME          module.prop author (default: tr1ckyv2).
  --description TEXT     module.prop description.
  --kernel-source TEXT   Kernel source label shown in README.md
                         (default: Stok GKI (Android Common Kernel android16-6.12)).
  --kernel-commit TEXT   Kernel commit shown in README.md (default: -).
  --module-layout CRC    module_layout CRC shown in README.md (default: -).
  --build-type TYPE      prod (default) or testing (TR1INJ_TESTING=1).
  --kernel-config FILE   Full .config used for the build; selected
                         layout-sensitive keys are embedded in WebUI meta.js.
  --bin NAME=PATH        Executable for webroot/bin/NAME (repeatable), e.g.
                         tr1inj_runner=dist/bin/tr1inj_runner.
  -h, --help             Show this help.

ZIP contents: module.prop, README.md, LICENSE.lkmloader, customize.sh,
preinit/preinit.conf, preinit/bin/lkmloader, ko/<KMI>/tr1inj_proto.ko,
zygisk/arm64-v8a.so, webroot/{index.html,style.css,app.js,meta.js,bins}.
EOF
}

die() {
    echo "package-ksu-zip.sh: $*" >&2
    exit 1
}

VERSION=""
OUT=""
AUTHOR="tr1ckyv2"
DESCRIPTION="Experimental tr1inj kernel-module prototype for stock GKI with an inert Zygisk API v5 module."
KERNEL_SOURCE="Stok GKI (Android Common Kernel android16-6.12)"
KERNEL_COMMIT="-"
MODULE_LAYOUT="-"
KO_KMIS=()
KO_PATHS=()
REL_KMIS=()
REL_VALUES=()
BUILD_TYPE="prod"
KERNEL_CONFIG=""
LOADER_PATH=""
ZYGISK_PATH=""
BIN_NAMES=()
BIN_PATHS=()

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
        --build-type)
            [[ $# -ge 2 ]] || die "--build-type requires a value"
            BUILD_TYPE="$2"
            shift 2
            ;;
        --kernel-config)
            [[ $# -ge 2 ]] || die "--kernel-config requires a value"
            KERNEL_CONFIG="$2"
            shift 2
            ;;
        --lkmloader)
            [[ $# -ge 2 ]] || die "--lkmloader requires a value"
            LOADER_PATH="$2"
            shift 2
            ;;
        --zygisk-so)
            [[ $# -ge 2 ]] || die "--zygisk-so requires a value"
            ZYGISK_PATH="$2"
            shift 2
            ;;
        --bin)
            [[ $# -ge 2 ]] || die "--bin requires NAME=PATH"
            spec="$2"
            [[ "$spec" == *=* ]] || die "--bin needs NAME=PATH: $spec"
            bin_name="${spec%%=*}"
            bin_path="${spec#*=}"
            BIN_NAMES+=("$bin_name")
            BIN_PATHS+=("$bin_path")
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
[[ -n "$LOADER_PATH" ]] || die "--lkmloader is required"
[[ -f "$LOADER_PATH" && -s "$LOADER_PATH" ]] \
    || die "--lkmloader file missing or empty: $LOADER_PATH"
[[ -n "$ZYGISK_PATH" ]] || die "--zygisk-so is required"
[[ -f "$ZYGISK_PATH" && -s "$ZYGISK_PATH" ]] \
    || die "--zygisk-so file missing or empty: $ZYGISK_PATH"
[[ "$AUTHOR" != *$'\n'* ]] || die "--author must be a single line"
[[ "$DESCRIPTION" != *$'\n'* ]] || die "--description must be a single line"
[[ -n "$KERNEL_SOURCE" && "$KERNEL_SOURCE" != *$'\n'* ]] \
    || die "--kernel-source must be a non-empty single line"
[[ -n "$KERNEL_COMMIT" && "$KERNEL_COMMIT" != *$'\n'* ]] \
    || die "--kernel-commit must be a non-empty single line"
[[ -n "$MODULE_LAYOUT" && "$MODULE_LAYOUT" != *$'\n'* ]] \
    || die "--module-layout must be a non-empty single line"
case "$BUILD_TYPE" in
    prod|testing) ;;
    *) die "--build-type must be prod or testing: $BUILD_TYPE" ;;
esac
[[ -z "$KERNEL_CONFIG" || -f "$KERNEL_CONFIG" ]] \
    || die "kernel config not found: $KERNEL_CONFIG"
[[ -f "$TEMPLATE_DIR/README.md.in" && -f "$TEMPLATE_DIR/customize.sh" \
    && -f "$TEMPLATE_DIR/preinit.conf" && -f "$TEMPLATE_DIR/lkmloader/LICENSE" \
    && -f "$TEMPLATE_DIR/webroot/index.html" \
    && -f "$TEMPLATE_DIR/webroot/style.css" && -f "$TEMPLATE_DIR/webroot/app.js" ]] \
    || die "packaging templates missing under $TEMPLATE_DIR"

for ((i = 0; i < ${#BIN_NAMES[@]}; i++)); do
    bin_name="${BIN_NAMES[$i]}"
    bin_path="${BIN_PATHS[$i]}"
    [[ "$bin_name" =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid --bin name: $bin_name"
    [[ -f "$bin_path" && -s "$bin_path" ]] || die "--bin file missing or empty: $bin_path"
done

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
mkdir -p "$STAGE/preinit/bin" "$STAGE/ko" "$STAGE/webroot" "$STAGE/zygisk"
cp "$LOADER_PATH" "$STAGE/preinit/bin/lkmloader"
chmod 0755 "$STAGE/preinit/bin/lkmloader"
cp "$ZYGISK_PATH" "$STAGE/zygisk/arm64-v8a.so"
chmod 0644 "$STAGE/zygisk/arm64-v8a.so"
# MIT requires the copyright and permission notice to travel with copies.
cp "$TEMPLATE_DIR/lkmloader/LICENSE" "$STAGE/LICENSE.lkmloader"
chmod 0644 "$STAGE/LICENSE.lkmloader"
cp "$TEMPLATE_DIR/webroot/index.html" "$STAGE/webroot/index.html"
cp "$TEMPLATE_DIR/webroot/style.css" "$STAGE/webroot/style.css"
cp "$TEMPLATE_DIR/webroot/app.js" "$STAGE/webroot/app.js"
chmod 0644 "$STAGE/webroot/index.html" "$STAGE/webroot/style.css" "$STAGE/webroot/app.js"

if [[ ${#BIN_NAMES[@]} -gt 0 ]]; then
    mkdir -p "$STAGE/webroot/bin"
    for ((i = 0; i < ${#BIN_NAMES[@]}; i++)); do
        cp "${BIN_PATHS[$i]}" "$STAGE/webroot/bin/${BIN_NAMES[$i]}"
        chmod 0755 "$STAGE/webroot/bin/${BIN_NAMES[$i]}"
    done
fi

KMIS=""
RELEASES=""
CASES="$TMP/cases"
KMIS_META="$TMP/kmis.tsv"
: > "$CASES"
: > "$KMIS_META"
for ((i = 0; i < ${#KO_KMIS[@]}; i++)); do
    kmi="${KO_KMIS[$i]}"
    path="${KO_PATHS[$i]}"
    rel="${REL_MAP[$kmi]}"
    kmis_join="${KMIS:+$KMIS, }$kmi"
    KMIS="$kmis_join"
    rel_join="${RELEASES:+$RELEASES; }$kmi=$rel"
    RELEASES="$rel_join"
    printf "    '%s')\n        tr1inj_kmi='%s'\n        ;;\n" "$kmi" "$kmi" >> "$CASES"
    mkdir -p "$STAGE/ko/$kmi"
    cp "$path" "$STAGE/ko/$kmi/tr1inj_proto.ko"
    chmod 0644 "$STAGE/ko/$kmi/tr1inj_proto.ko"
    ko_sha="$(sha256sum "$path" | awk '{print $1}')"
    [[ "$ko_sha" =~ ^[0-9a-f]{64}$ ]] || die "cannot compute sha256 for $path"
    ko_size="$(wc -c < "$path" | tr -d ' ')"
    printf '%s\t%s\t%s\t%s\t%s\n' "$kmi" "$rel" "$ko_sha" "$ko_size" "ko/$kmi/tr1inj_proto.ko" >> "$KMIS_META"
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
    $0 == "@KMI_CASES@" {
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

LOADER_SHA="$(sha256sum "$LOADER_PATH" | awk '{print $1}')"
[[ "$LOADER_SHA" =~ ^[0-9a-f]{64}$ ]] || die "cannot compute sha256 for $LOADER_PATH"
LOADER_SIZE="$(wc -c < "$LOADER_PATH" | tr -d ' ')"
ZYGISK_SHA="$(sha256sum "$ZYGISK_PATH" | awk '{print $1}')"
[[ "$ZYGISK_SHA" =~ ^[0-9a-f]{64}$ ]] || die "cannot compute sha256 for $ZYGISK_PATH"
ZYGISK_SIZE="$(wc -c < "$ZYGISK_PATH" | tr -d ' ')"
json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\t'/\\t}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\n'/\\n}"
    printf '%s' "$s"
}

CONFIG_KEYS="MODVERSIONS GENDWARFKSYMS GENKSYMS EXTENDED_MODVERSIONS BASIC_MODVERSIONS MODULE_UNLOAD MODULE_FORCE_UNLOAD MODULE_SIG MODULE_SIG_FORCE MODULE_SIG_PROTECT MODULE_SIG_PROTECT_LIST MODULE_SIG_HASH MODULE_SCMVERSION MODULE_SRCVERSION_ALL MODULE_COMPRESS TRIM_UNUSED_KSYMS RUST LIVEPATCH KALLSYMS KALLSYMS_ALL KPROBES TRACEPOINTS EVENT_TRACING FTRACE TRACING FUNCTION_TRACER FTRACE_MCOUNT_RECORD DEBUG_INFO_BTF DEBUG_INFO_BTF_MODULES CFI_CLANG STACKTRACE_BUILD_ID ARCH_USES_CFI_TRAPS MODULE_FORCE_LOAD MODULE_ALLOW_MISSING_NAMESPACE_IMPORTS GENERIC_BUG SYSFS TREE_SRCU BPF_EVENTS JUMP_LABEL HAVE_STATIC_CALL_INLINE KUNIT PRINTK_INDEX CONSTRUCTORS FUNCTION_ERROR_INJECTION DYNAMIC_DEBUG_CORE"
CONFIG_TSV="$TMP/config.tsv"
: > "$CONFIG_TSV"
if [[ -n "$KERNEL_CONFIG" ]]; then
    awk -v keys="$CONFIG_KEYS" '
        BEGIN {
            count = split(keys, names, " ")
            for (i = 1; i <= count; i++) keep["CONFIG_" names[i]] = 1
        }
        /^CONFIG_[A-Za-z0-9_]+=/ {
            key = $0
            sub(/=.*/, "", key)
            if (key in keep) {
                value = $0
                sub(/^[^=]*=/, "", value)
                print key "\t" value
            }
        }
        /^# CONFIG_[A-Za-z0-9_]+ is not set$/ {
            key = $0
            sub(/^# /, "", key)
            sub(/ is not set$/, "", key)
            if (key in keep) print key "\tn"
        }
    ' "$KERNEL_CONFIG" > "$CONFIG_TSV"
fi

{
    printf 'window.TR1INJ_META = {\n'
    printf '  "id": "tr1inj_proto",\n'
    printf '  "version": "%s",\n' "$(json_escape "$VERSION")"
    printf '  "buildType": "%s",\n' "$(json_escape "$BUILD_TYPE")"
    printf '  "kernelSource": "%s",\n' "$(json_escape "$KERNEL_SOURCE")"
    printf '  "kernelCommit": "%s",\n' "$(json_escape "$KERNEL_COMMIT")"
    printf '  "moduleLayout": "%s",\n' "$(json_escape "$MODULE_LAYOUT")"
    printf '  "webuiVersion": 3,\n'
    printf '  "loadMethod": "lkmloader",\n'
    printf '  "lkmloader": {"path": "preinit/bin/lkmloader", "sha256": "%s", "size": %s},\n' \
        "$(json_escape "$LOADER_SHA")" "$LOADER_SIZE"
    printf '  "zygisk": {"path": "zygisk/arm64-v8a.so", "sha256": "%s", "size": %s},\n' \
        "$(json_escape "$ZYGISK_SHA")" "$ZYGISK_SIZE"
    printf '  "expectedConfig": {\n'
    json_count=0
    while IFS=$'\t' read -r cfg_key cfg_value; do
        [[ -n "$cfg_key" ]] || continue
        if [[ "$json_count" -gt 0 ]]; then printf ',\n'; fi
        printf '    "%s": "%s"' "$(json_escape "$cfg_key")" "$(json_escape "$cfg_value")"
        json_count=$((json_count + 1))
    done < "$CONFIG_TSV"
    if [[ "$json_count" -gt 0 ]]; then printf '\n'; fi
    printf '  },\n'
    printf '  "kmis": [\n'
    kmi_count=0
    while IFS=$'\t' read -r m_kmi m_rel m_sha m_size m_path; do
        [[ -n "$m_kmi" ]] || continue
        if [[ "$kmi_count" -gt 0 ]]; then printf ',\n'; fi
        printf '    {"kmi": "%s", "release": "%s", "sha256": "%s", "size": %s, "koPath": "%s"}' \
            "$(json_escape "$m_kmi")" "$(json_escape "$m_rel")" "$(json_escape "$m_sha")" \
            "$m_size" "$(json_escape "$m_path")"
        kmi_count=$((kmi_count + 1))
    done < "$KMIS_META"
    if [[ "$kmi_count" -gt 0 ]]; then printf '\n'; fi
    printf '  ]\n'
    printf '};\n'
} > "$STAGE/webroot/meta.js"
chmod 0644 "$STAGE/webroot/meta.js"

mkdir -p "$(dirname "$OUT")"
OUT_ABS="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"
rm -f "$OUT_ABS"
ZIP_FILES=(README.md LICENSE.lkmloader customize.sh module.prop \
    preinit/preinit.conf preinit/bin/lkmloader zygisk/arm64-v8a.so \
    webroot/index.html webroot/style.css webroot/app.js webroot/meta.js)
for ((i = 0; i < ${#KO_KMIS[@]}; i++)); do
    ZIP_FILES+=("ko/${KO_KMIS[$i]}/tr1inj_proto.ko")
done
for ((i = 0; i < ${#BIN_NAMES[@]}; i++)); do
    ZIP_FILES+=("webroot/bin/${BIN_NAMES[$i]}")
done
(
    cd "$STAGE"
    zip -q -X "$OUT_ABS" "${ZIP_FILES[@]}"
)
echo "wrote $OUT_ABS ($(wc -c < "$OUT_ABS") bytes; KMIs: $KMIS)"
