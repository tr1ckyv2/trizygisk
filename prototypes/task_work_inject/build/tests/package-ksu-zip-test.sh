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
printf 'CONFIG_MODVERSIONS=y\n# CONFIG_LIVEPATCH is not set\nCONFIG_UNRELATED=foo\n' > "$TMP/kernel.config"
printf '#!/bin/sh\necho fake-runner\n' > "$TMP/fake-runner"
chmod 0755 "$TMP/fake-runner"
printf 'fake-lkmloader-binary-bytes' > "$TMP/fake-lkmloader"
chmod 0755 "$TMP/fake-lkmloader"
printf 'fake-zygisk-arm64-so-bytes' > "$TMP/fake-zygisk.so"
chmod 0644 "$TMP/fake-zygisk.so"
KO_SHA="$(sha256sum "$TMP/ko/$KMI/tr1inj_proto.ko" | awk '{print $1}')"
LOADER_SHA="$(sha256sum "$TMP/fake-lkmloader" | awk '{print $1}')"
LOADER_SIZE="$(wc -c < "$TMP/fake-lkmloader" | tr -d ' ')"
ZYGISK_SHA="$(sha256sum "$TMP/fake-zygisk.so" | awk '{print $1}')"
ZYGISK_SIZE="$(wc -c < "$TMP/fake-zygisk.so" | tr -d ' ')"

"$SCRIPT" \
    --version "$SHA" \
    --ko "$KMI=$TMP/ko/$KMI/tr1inj_proto.ko" \
    --release "$KMI=$RELEASE" \
    --lkmloader "$TMP/fake-lkmloader" \
    --zygisk-so "$TMP/fake-zygisk.so" \
    --kernel-config "$TMP/kernel.config" \
    --bin "tr1inj_runner=$TMP/fake-runner" \
    --out "$TMP/tr1inj.zip"

[[ -f "$TMP/tr1inj.zip" ]] || fail "zip was not created"

mapfile -t entries < <(unzip -Z1 "$TMP/tr1inj.zip" | sort)
expected=$'LICENSE.lkmloader\nREADME.md\ncustomize.sh\nko/android16-6.12/tr1inj_proto.ko\nmodule.prop\npreinit/bin/lkmloader\npreinit/preinit.conf\nwebroot/app.js\nwebroot/bin/tr1inj_runner\nwebroot/index.html\nwebroot/meta.js\nwebroot/style.css\nzygisk/arm64-v8a.so'
[[ "${entries[*]}" == "$(echo "$expected" | tr '\n' ' ' | sed 's/ $//')" ]] \
    || fail "unexpected zip entries: ${entries[*]}"
pass "zip has expected entries (including webroot and bin)"

for web_file in webroot/index.html webroot/style.css webroot/app.js webroot/meta.js; do
    unzip -p "$TMP/tr1inj.zip" "$web_file" > "$TMP/web-check"
    [[ -s "$TMP/web-check" ]] || fail "$web_file is missing or empty in zip"
done
! grep -qE 'https?://' "$TMP/web-check" || true
unzip -p "$TMP/tr1inj.zip" webroot/index.html > "$TMP/index.html"
unzip -p "$TMP/tr1inj.zip" webroot/app.js > "$TMP/app.js"
unzip -p "$TMP/tr1inj.zip" webroot/style.css > "$TMP/style.css"
! grep -qE 'https?://' "$TMP/index.html" "$TMP/app.js" "$TMP/style.css" \
    || fail "webroot contains an external URL"
pass "webroot files are present and have no external URLs"

grep -q 'zygisk_target_conf=' "$TMP/app.js" || fail "app.js lacks zygisk_target_conf report field"
grep -q 'zygisk_hook_conf=' "$TMP/app.js" || fail "app.js lacks zygisk_hook_conf report field"
grep -q 'tr1inj_zygisk' "$TMP/app.js" || fail "app.js lacks tr1inj_zygisk logcat filter"
grep -q 'stepZygisk' "$TMP/app.js" || fail "app.js lacks stepZygisk"
grep -q 'deriveKmi' "$TMP/app.js" || fail "app.js lacks KMI derivation"
! grep -q 'birebir aynı' "$TMP/app.js" || fail "app.js still requires an exact release match"
pass "app.js includes Zygisk diagnostics, report fields, and KMI matching"

unzip -p "$TMP/tr1inj.zip" webroot/meta.js > "$TMP/meta.js"
grep -q '"version": "'"$SHA"'"' "$TMP/meta.js" || fail "meta.js lacks version"
grep -q '"release": "'"$RELEASE"'"' "$TMP/meta.js" || fail "meta.js lacks release"
grep -q '"sha256": "'"$KO_SHA"'"' "$TMP/meta.js" || fail "meta.js lacks ko sha256"
grep -q '"CONFIG_MODVERSIONS": "y"' "$TMP/meta.js" || fail "meta.js lacks CONFIG_MODVERSIONS"
grep -q '"CONFIG_LIVEPATCH": "n"' "$TMP/meta.js" || fail "meta.js lacks CONFIG_LIVEPATCH=n"
grep -q '"loadMethod": "lkmloader"' "$TMP/meta.js" || fail "meta.js lacks loadMethod"
grep -qF '"path": "preinit/bin/lkmloader", "sha256": "'"$LOADER_SHA"'", "size": '"$LOADER_SIZE" "$TMP/meta.js" \
    || fail "meta.js lacks lkmloader path/sha256/size"
grep -qF '"path": "zygisk/arm64-v8a.so", "sha256": "'"$ZYGISK_SHA"'", "size": '"$ZYGISK_SIZE" "$TMP/meta.js" \
    || fail "meta.js lacks zygisk path/sha256/size"
! grep -q 'CONFIG_UNRELATED' "$TMP/meta.js" || fail "meta.js leaks unrelated config keys"
! grep -q '@[A-Z_]*@' "$TMP/meta.js" || fail "meta.js has an unreplaced placeholder"
pass "meta.js embeds version, release, sha256, and selected config"

unzip -p "$TMP/tr1inj.zip" module.prop > "$TMP/module.prop"
grep -qx 'id=tr1inj_proto' "$TMP/module.prop" || fail "bad module id"
grep -qx "version=$SHA" "$TMP/module.prop" || fail "bad module version"
grep -q '^name=.\+' "$TMP/module.prop" || fail "missing module name"
grep -q '^author=.\+' "$TMP/module.prop" || fail "missing module author"
grep -q '^description=.\+' "$TMP/module.prop" || fail "missing description"
grep -qx 'description=Experimental tr1inj kernel-module prototype for stock GKI with an inert Zygisk API v5 module.' \
    "$TMP/module.prop" || fail "default module.prop description mismatch"
pass "module.prop has required fields"

if command -v node >/dev/null 2>&1; then
    node "$TEST_DIR/webui-release-test.js" "$TMP/app.js" \
        || fail "WebUI release KMI test failed on packaged app.js"
    pass "packaged app.js passes WebUI release/KMI test"
fi

unzip -p "$TMP/tr1inj.zip" README.md > "$TMP/README.md"
grep -q "$SHA" "$TMP/README.md" || fail "README lacks version"
grep -q "$RELEASE" "$TMP/README.md" || fail "README lacks release"
grep -q "$KMI" "$TMP/README.md" || fail "README lacks KMI"
grep -q 'Zygisk' "$TMP/README.md" || fail "README lacks Zygisk note"
grep -q 'zygisk/arm64-v8a.so' "$TMP/README.md" || fail "README lacks zygisk file note"
grep -q 'tetikleyici' "$TMP/README.md" || fail "README lacks trigger note"
grep -q 'imzasız' "$TMP/README.md" || fail "README lacks unsigned note"
grep -q 'lkmloader' "$TMP/README.md" || fail "README lacks lkmloader note"
grep -q 'Rouyashiki/lkmloader' "$TMP/README.md" || fail "README lacks lkmloader credit"
grep -q 'Anatdx' "$TMP/README.md" || fail "README lacks lkmloader copyright"
grep -q 'WebUI' "$TMP/README.md" || fail "README lacks WebUI section"
grep -q 'device-smoke' "$TMP/README.md" || fail "README lacks device-smoke note"
grep -q 'TR1INJ_TESTING' "$TMP/README.md" || fail "README lacks TR1INJ_TESTING note"
! grep -q '@[A-Z_]*@' "$TMP/README.md" || fail "README has unreplaced placeholder"
pass "README documents version, release, scope, signing, and loader"

unzip -p "$TMP/tr1inj.zip" LICENSE.lkmloader > "$TMP/LICENSE.lkmloader"
cmp "$BUILD_DIR/kernelsu/lkmloader/LICENSE" "$TMP/LICENSE.lkmloader" \
    || fail "LICENSE.lkmloader differs from the vendored MIT license"
grep -q 'Copyright (c) 2026 Anatdx' "$TMP/LICENSE.lkmloader" \
    || fail "LICENSE.lkmloader lacks upstream copyright notice"
unzip -p "$TMP/tr1inj.zip" preinit/preinit.conf > "$TMP/preinit.conf"
grep -qx 'exec? -t 15000 bin/lkmloader kmod/tr1inj_proto.ko' "$TMP/preinit.conf" \
    || fail "preinit.conf does not load kmod/tr1inj_proto.ko with lkmloader"
! grep -q 'insmod' "$TMP/preinit.conf" || fail "preinit.conf still uses insmod"
unzip -p "$TMP/tr1inj.zip" preinit/bin/lkmloader > "$TMP/loader-check"
cmp "$TMP/fake-lkmloader" "$TMP/loader-check" || fail "preinit/bin/lkmloader differs from input"
[[ "$(zipinfo -l "$TMP/tr1inj.zip" preinit/bin/lkmloader | awk '{print $1}')" == "-rwxr-xr-x" ]] \
    || fail "preinit/bin/lkmloader is not executable in zip"
pass "preinit.conf and lkmloader are packaged for preinit"

unzip -p "$TMP/tr1inj.zip" zygisk/arm64-v8a.so > "$TMP/zygisk-check"
cmp "$TMP/fake-zygisk.so" "$TMP/zygisk-check" || fail "zygisk/arm64-v8a.so differs from input"
[[ "$(zipinfo -l "$TMP/tr1inj.zip" zygisk/arm64-v8a.so | awk '{print $1}')" == "-rw-r--r--" ]] \
    || fail "zygisk/arm64-v8a.so has unexpected mode in zip"
pass "zygisk/arm64-v8a.so is packaged read-only"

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
[[ -f "$TMP/module/webroot/index.html" ]] \
    || fail "webroot/index.html is not installed under the module path"
[[ -x "$TMP/module/webroot/bin/tr1inj_runner" ]] \
    || fail "webroot/bin/tr1inj_runner is not executable after install"
[[ -x "$TMP/module/preinit/bin/lkmloader" ]] \
    || fail "preinit/bin/lkmloader is not executable after install"
cmp "$TMP/fake-zygisk.so" "$TMP/module/zygisk/arm64-v8a.so" \
    || fail "customize.sh did not keep zygisk/arm64-v8a.so"
grep -q 'Zygisk API v5' "$TMP/install.log" || fail "customize.sh did not mention Zygisk module"
cmp "$TMP/fake-lkmloader" "$TMP/module/preinit/bin/lkmloader" \
    || fail "customize.sh modified preinit/bin/lkmloader"
grep -q 'lkmloader' "$TMP/install.log" || fail "customize.sh did not mention lkmloader"
pass "customize.sh selects the matching module and installs executable webroot and lkmloader"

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
(
    export PATH="$TMP/fakebin:$PATH"
    export MODPATH="$TMP/module"
    ui_print() { echo "$*"; }
    abort() { echo "ABORT: $*" >&2; exit 1; }
    . "$MODPATH/customize.sh"
) > "$TMP/install-other-6.12.log" 2>&1 || {
    cat "$TMP/install-other-6.12.log" >&2
    fail "customize.sh rejected a different release in the same KMI"
}
cmp "$TMP/ko/$KMI/tr1inj_proto.ko" "$TMP/module/preinit/kmod/tr1inj_proto.ko" \
    || fail "customize.sh did not copy the module for a same-KMI custom release"
pass "customize.sh accepts a custom release in the same KMI"

cat > "$TMP/fakebin/uname" <<'EOF'
#!/bin/sh
echo "6.12.97-android15-7-gdeadbeef0000-dirty-4k"
EOF
chmod +x "$TMP/fakebin/uname"
if (
    export PATH="$TMP/fakebin:$PATH"
    export MODPATH="$TMP/module"
    ui_print() { echo "$*"; }
    abort() { echo "ABORT: $*" >&2; exit 1; }
    . "$MODPATH/customize.sh"
) > "$TMP/install-other-kmi.log" 2>&1; then
    fail "customize.sh accepted a different android generation for 6.12"
fi
grep -q 'ABORT:' "$TMP/install-other-kmi.log" \
    || fail "customize.sh did not abort for a different KMI"
pass "customize.sh rejects a different KMI (android15-6.12)"

cat > "$TMP/fakebin/uname" <<'EOF'
#!/bin/sh
echo "6.12.97-custom"
EOF
chmod +x "$TMP/fakebin/uname"
if (
    export PATH="$TMP/fakebin:$PATH"
    export MODPATH="$TMP/module"
    ui_print() { echo "$*"; }
    abort() { echo "ABORT: $*" >&2; exit 1; }
    . "$MODPATH/customize.sh"
) > "$TMP/install-bad-kmi-format.log" 2>&1; then
    fail "customize.sh accepted a release without an android KMI"
fi
grep -q "KMI'si belirlenemedi" "$TMP/install-bad-kmi-format.log" \
    || fail "customize.sh did not report an unrecognized KMI"
pass "customize.sh rejects a release whose KMI cannot be derived"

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
    --lkmloader "$TMP/fake-lkmloader" \
    --zygisk-so "$TMP/fake-zygisk.so" \
    --description "Experimental prototype for custom kernel with an inert Zygisk module." \
    --out "$TMP/tr1inj-custom.zip"

unzip -p "$TMP/tr1inj-custom.zip" README.md > "$TMP/README-custom.md"
grep -qF "$CUSTOM_SOURCE" "$TMP/README-custom.md" || fail "custom README lacks kernel source"
grep -qF "$CUSTOM_COMMIT" "$TMP/README-custom.md" || fail "custom README lacks kernel commit"
grep -qF "$CUSTOM_RELEASE" "$TMP/README-custom.md" || fail "custom README lacks custom release"
grep -qF "0x63e1ce9f" "$TMP/README-custom.md" || fail "custom README lacks module_layout"
! grep -q '@[A-Z_]*@' "$TMP/README-custom.md" || fail "custom README has unreplaced placeholder"
unzip -p "$TMP/tr1inj-custom.zip" webroot/meta.js > "$TMP/meta-custom.js"
grep -qF '"kernelSource": "'"$CUSTOM_SOURCE"'"' "$TMP/meta-custom.js" || fail "custom meta.js lacks kernel source"
grep -qF '"kernelCommit": "'"$CUSTOM_COMMIT"'"' "$TMP/meta-custom.js" || fail "custom meta.js lacks kernel commit"
grep -qF '"moduleLayout": "0x63e1ce9f"' "$TMP/meta-custom.js" || fail "custom meta.js lacks module_layout"
grep -qF '"release": "'"$CUSTOM_RELEASE"'"' "$TMP/meta-custom.js" || fail "custom meta.js lacks release"
unzip -p "$TMP/tr1inj-custom.zip" module.prop > "$TMP/module-custom.prop"
grep -qx 'description=Experimental prototype for custom kernel with an inert Zygisk module.' \
    "$TMP/module-custom.prop" || fail "custom module.prop description mismatch"
unzip -p "$TMP/tr1inj-custom.zip" zygisk/arm64-v8a.so > "$TMP/zygisk-custom-check"
cmp "$TMP/fake-zygisk.so" "$TMP/zygisk-custom-check" \
    || fail "custom zip zygisk/arm64-v8a.so differs from input"
unzip -p "$TMP/tr1inj-custom.zip" customize.sh > "$TMP/customize-custom.sh"
grep -qF "'android16-6.12')" "$TMP/customize-custom.sh" \
    || fail "customize.sh lacks the KMI matching case"
! grep -qF '@KMI_CASES@' "$TMP/customize-custom.sh" \
    || fail "customize.sh has an unreplaced KMI placeholder"
! grep -qF "$CUSTOM_RELEASE" "$TMP/customize-custom.sh" \
    || fail "customize.sh still matches an exact release string"
pass "custom metadata reaches the ZIP and customize.sh checks KMI"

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
[[ -x "$TMP/module-custom/preinit/bin/lkmloader" ]] \
    || fail "custom customize.sh did not make preinit/bin/lkmloader executable"
cmp "$TMP/fake-zygisk.so" "$TMP/module-custom/zygisk/arm64-v8a.so" \
    || fail "custom customize.sh did not keep zygisk/arm64-v8a.so"
pass "customize.sh accepts the custom release in KMI android16-6.12"

cat > "$TMP/fakebin/uname" <<'EOF'
#!/bin/sh
echo "6.12.97-android16-7-g68cbc68b62af-ab17208047-4k"
EOF
chmod +x "$TMP/fakebin/uname"
(
    export PATH="$TMP/fakebin:$PATH"
    export MODPATH="$TMP/module-custom"
    ui_print() { echo "$*"; }
    abort() { echo "ABORT: $*" >&2; exit 1; }
    . "$MODPATH/customize.sh"
) > "$TMP/install-custom-stock.log" 2>&1 || {
    cat "$TMP/install-custom-stock.log" >&2
    fail "custom customize.sh rejected a stock release in the same KMI"
}
cmp "$TMP/ko/$KMI/tr1inj_proto.ko" "$TMP/module-custom/preinit/kmod/tr1inj_proto.ko" \
    || fail "custom customize.sh did not copy the module for a stock release"
pass "custom ZIP is accepted on a stock release in the same KMI"

if "$SCRIPT" --version "$SHA" --out "$TMP/noko.zip" >/dev/null 2>&1; then
    fail "packaging without --ko unexpectedly succeeded"
fi
if "$SCRIPT" \
    --version "$SHA" \
    --ko "$KMI=$TMP/ko/$KMI/tr1inj_proto.ko" \
    --release "$KMI=$RELEASE" \
    --out "$TMP/noloader.zip" >/dev/null 2>&1; then
    fail "packaging without --lkmloader unexpectedly succeeded"
fi
if "$SCRIPT" \
    --version "$SHA" \
    --ko "$KMI=$TMP/ko/$KMI/tr1inj_proto.ko" \
    --release "$KMI=$RELEASE" \
    --lkmloader "$TMP/fake-lkmloader" \
    --out "$TMP/nozygisk.zip" >/dev/null 2>&1; then
    fail "packaging without --zygisk-so unexpectedly succeeded"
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
