#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Tests for package-ksu-zip.sh without a real kernel module or device.

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$(cd "$TEST_DIR/.." && pwd)"
SCRIPT="$BUILD_DIR/package-ksu-zip.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

pass() {
    echo "PASS: $*"
}

[[ -x "$SCRIPT" ]] || fail "package-ksu-zip.sh is missing or not executable"

KMI="android16-6.12"
RELEASE="6.12.97-android16-7-g68cbc68b62af-ab17208047-4k"
SHA="abc1234"

mkdir -p "$TMP/ko/$KMI"
printf 'fake-kernel-module-bytes' > "$TMP/ko/$KMI/tr1inj_proto.ko"

"$SCRIPT" \
    --version "$SHA" \
    --ko "$KMI=$TMP/ko/$KMI/tr1inj_proto.ko" \
    --release "$KMI=$RELEASE" \
    --out "$TMP/tr1inj.zip"

[[ -f "$TMP/tr1inj.zip" ]] || fail "zip was not created"

mapfile -t entries < <(unzip -Z1 "$TMP/tr1inj.zip" | sort)
expected=$'README.md\ncustomize.sh\nko/android16-6.12/tr1inj_proto.ko\nmodule.prop\npreinit/preinit.conf'
[[ "${entries[*]}" == "$(echo "$expected" | tr '\n' ' ' | sed 's/ $//')" ]] \
    || fail "unexpected zip entries: ${entries[*]}"
pass "zip has expected entries"

unzip -p "$TMP/tr1inj.zip" module.prop > "$TMP/module.prop"
grep -qx 'id=tr1inj_proto' "$TMP/module.prop" || fail "bad module id"
grep -qx "version=$SHA" "$TMP/module.prop" || fail "bad module version"
grep -q '^name=.\+' "$TMP/module.prop" || fail "missing module name"
grep -q '^author=.\+' "$TMP/module.prop" || fail "missing module author"
grep -q '^description=.\+' "$TMP/module.prop" || fail "missing description"
pass "module.prop has required fields"

unzip -p "$TMP/tr1inj.zip" README.md > "$TMP/README.md"
grep -q "$SHA" "$TMP/README.md" || fail "README lacks version"
grep -q "$RELEASE" "$TMP/README.md" || fail "README lacks release"
grep -q "$KMI" "$TMP/README.md" || fail "README lacks KMI"
grep -q 'Zygisk' "$TMP/README.md" || fail "README lacks non-Zygisk note"
grep -q 'tetikleyici' "$TMP/README.md" || fail "README lacks trigger note"
grep -q 'imzasız' "$TMP/README.md" || fail "README lacks unsigned note"
grep -q 'lkmloader' "$TMP/README.md" || fail "README lacks lkmloader note"
! grep -q '@[A-Z_]*@' "$TMP/README.md" || fail "README has unreplaced placeholder"
pass "README documents version, release, scope, signing, and loader"

unzip -p "$TMP/tr1inj.zip" preinit/preinit.conf > "$TMP/preinit.conf"
grep -qx 'insmod? kmod/tr1inj_proto.ko' "$TMP/preinit.conf" \
    || fail "preinit.conf does not load kmod/tr1inj_proto.ko tolerantly"
pass "preinit.conf loads module without blocking boot on failure"

mkdir -p "$TMP/module" "$TMP/fakebin"
unzip -q "$TMP/tr1inj.zip" -d "$TMP/module"
cat > "$TMP/fakebin/uname" <<'EOF'
#!/bin/sh
echo "6.12.97-android16-7-g68cbc68b62af-ab17208047-4k"
EOF
chmod +x "$TMP/fakebin/uname"

(
    export PATH="$TMP/fakebin:$PATH"
    export MODPATH="$TMP/module"
    ui_print() { echo "$*"; }
    abort() { echo "ABORT: $*" >&2; exit 1; }
    . "$MODPATH/customize.sh"
) > "$TMP/install.log" 2>&1 || {
    cat "$TMP/install.log" >&2
    fail "customize.sh failed on a matching 6.12 kernel"
}
cmp "$TMP/ko/$KMI/tr1inj_proto.ko" "$TMP/module/preinit/kmod/tr1inj_proto.ko" \
    || fail "customize.sh did not copy the KMI module for preinit"
pass "customize.sh selects and copies the matching module"

cat > "$TMP/fakebin/uname" <<'EOF'
#!/bin/sh
echo "6.6.50-android15-8-test"
EOF
chmod +x "$TMP/fakebin/uname"
if (
    export PATH="$TMP/fakebin:$PATH"
    export MODPATH="$TMP/module"
    ui_print() { echo "$*"; }
    abort() { echo "ABORT: $*" >&2; exit 1; }
    . "$MODPATH/customize.sh"
) > "$TMP/install-bad.log" 2>&1; then
    fail "customize.sh accepted a non-6.12 kernel"
fi
grep -q 'ABORT:' "$TMP/install-bad.log" || fail "customize.sh did not abort with a message"
pass "customize.sh rejects a different kernel version"

cat > "$TMP/fakebin/uname" <<'EOF'
#!/bin/sh
echo "6.12.97-android16-7-gdeadbeef0000-dirty-4k"
EOF
chmod +x "$TMP/fakebin/uname"
if (
    export PATH="$TMP/fakebin:$PATH"
    export MODPATH="$TMP/module"
    ui_print() { echo "$*"; }
    abort() { echo "ABORT: $*" >&2; exit 1; }
    . "$MODPATH/customize.sh"
) > "$TMP/install-other-6.12.log" 2>&1; then
    fail "customize.sh accepted a different 6.12 release"
fi
grep -q 'ABORT:' "$TMP/install-other-6.12.log" \
    || fail "customize.sh did not abort for a different 6.12 release"
pass "customize.sh requires the exact release string"

CUSTOM_SOURCE="Dodge-CLO/android_kernel_oneplus_sm8750@celerity-6.12"
CUSTOM_COMMIT="532e80b86c8845b61c8c35bfc0a915df827d8410"
CUSTOM_RELEASE="6.12.97-android16-7-g49288a0ab172-dirty-4k"
"$SCRIPT" \
    --version "$SHA" \
    --ko "$KMI=$TMP/ko/$KMI/tr1inj_proto.ko" \
    --release "$KMI=$CUSTOM_RELEASE" \
    --kernel-source "$CUSTOM_SOURCE" \
    --kernel-commit "$CUSTOM_COMMIT" \
    --module-layout "0x63e1ce9f" \
    --description "Experimental prototype for custom kernel (not a Zygisk module)." \
    --out "$TMP/tr1inj-custom.zip"

unzip -p "$TMP/tr1inj-custom.zip" README.md > "$TMP/README-custom.md"
grep -qF "$CUSTOM_SOURCE" "$TMP/README-custom.md" || fail "custom README lacks kernel source"
grep -qF "$CUSTOM_COMMIT" "$TMP/README-custom.md" || fail "custom README lacks kernel commit"
grep -qF "$CUSTOM_RELEASE" "$TMP/README-custom.md" || fail "custom README lacks custom release"
grep -qF "0x63e1ce9f" "$TMP/README-custom.md" || fail "custom README lacks module_layout"
! grep -q '@[A-Z_]*@' "$TMP/README-custom.md" || fail "custom README has unreplaced placeholder"
unzip -p "$TMP/tr1inj-custom.zip" module.prop > "$TMP/module-custom.prop"
grep -qx 'description=Experimental prototype for custom kernel (not a Zygisk module).' \
    "$TMP/module-custom.prop" || fail "custom module.prop description mismatch"
unzip -p "$TMP/tr1inj-custom.zip" customize.sh > "$TMP/customize-custom.sh"
grep -qF "$CUSTOM_RELEASE" "$TMP/customize-custom.sh" || fail "custom customize.sh lacks exact release"
! grep -q '6.12\.\*' "$TMP/customize-custom.sh" || fail "custom customize.sh still uses a KMI glob"
pass "custom metadata and exact release reach the ZIP"

mkdir -p "$TMP/module-custom" "$TMP/fakebin"
unzip -q "$TMP/tr1inj-custom.zip" -d "$TMP/module-custom"
cat > "$TMP/fakebin/uname" <<'EOF'
#!/bin/sh
echo "6.12.97-android16-7-g49288a0ab172-dirty-4k"
EOF
chmod +x "$TMP/fakebin/uname"
(
    export PATH="$TMP/fakebin:$PATH"
    export MODPATH="$TMP/module-custom"
    ui_print() { echo "$*"; }
    abort() { echo "ABORT: $*" >&2; exit 1; }
    . "$MODPATH/customize.sh"
) > "$TMP/install-custom.log" 2>&1 || {
    cat "$TMP/install-custom.log" >&2
    fail "custom customize.sh failed on the custom release"
}
cmp "$TMP/ko/$KMI/tr1inj_proto.ko" "$TMP/module-custom/preinit/kmod/tr1inj_proto.ko" \
    || fail "custom customize.sh did not copy the module for preinit"
pass "customize.sh accepts the exact custom release"

if "$SCRIPT" --version "$SHA" --out "$TMP/noko.zip" >/dev/null 2>&1; then
    fail "packaging without --ko unexpectedly succeeded"
fi
if "$SCRIPT" \
    --version "$SHA" \
    --ko "bad/kmi=$TMP/ko/$KMI/tr1inj_proto.ko" \
    --release "bad/kmi=$RELEASE" \
    --out "$TMP/badkmi.zip" >/dev/null 2>&1; then
    fail "packaging with an invalid KMI name unexpectedly succeeded"
fi
pass "invalid packaging arguments fail"

echo "ALL PACKAGE TESTS PASSED"
