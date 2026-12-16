#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Argument validation tests for prepare-custom-tree.sh (no network access).

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$TEST_DIR/../prepare-custom-tree.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

pass() {
    echo "PASS: $*"
}

[[ -f "$SCRIPT" ]] || fail "prepare-custom-tree.sh is missing"

bash "$SCRIPT" --help >/dev/null || fail "--help failed"
pass "--help works"

mkdir -p "$TMP/bin" "$TMP/src" "$TMP/kdir" "$TMP/work"
cat > "$TMP/bin/curl" <<'EOF'
#!/bin/sh
touch "$CURL_CALLED"
exit 99
EOF
chmod +x "$TMP/bin/curl"

COMMIT="532e80b86c8845b61c8c35bfc0a915df827d8410"
BAD_RELEASE="6.12.97-android16-7-g000000000000-4k"
MATCH_RELEASE="6.12.97-android16-7-g532e80b86c88-4k"
DIRTY_RELEASE="6.12.97-android16-7-g49288a0ab172-dirty-4k"

if CURL_CALLED="$TMP/curl-called" PATH="$TMP/bin:$PATH" \
    bash "$SCRIPT" \
    --repo "invalid" \
    --ref "celerity-6.12" \
    --commit "$COMMIT" \
    --release "$MATCH_RELEASE" \
    --src "$TMP/src" \
    --kdir "$TMP/kdir" \
    --work "$TMP/work" >"$TMP/badrepo.log" 2>&1; then
    fail "invalid --repo was accepted"
fi
grep -q 'invalid repo' "$TMP/badrepo.log" || fail "invalid --repo gave no clear error"
pass "invalid repository is rejected"

if CURL_CALLED="$TMP/curl-called" PATH="$TMP/bin:$PATH" \
    bash "$SCRIPT" \
    --repo "Dodge-CLO/android_kernel_oneplus_sm8750" \
    --ref "celerity-6.12" \
    --commit "$COMMIT" \
    --release "$BAD_RELEASE" \
    --src "$TMP/src" \
    --kdir "$TMP/kdir" \
    --work "$TMP/work" >"$TMP/mismatch.log" 2>&1; then
    fail "release/commit mismatch was accepted"
fi
grep -q 'does not match commit' "$TMP/mismatch.log" \
    || fail "release/commit mismatch gave no clear error"
[[ ! -e "$TMP/curl-called" ]] || fail "mismatch check downloaded source before failing"
pass "release SHA mismatch is rejected before download"

if CURL_CALLED="$TMP/curl-called" PATH="$TMP/bin:$PATH" \
    bash "$SCRIPT" \
    --repo "Dodge-CLO/android_kernel_oneplus_sm8750" \
    --ref "celerity-6.12" \
    --commit "not-a-sha" \
    --release "$MATCH_RELEASE" \
    --src "$TMP/src" \
    --kdir "$TMP/kdir" \
    --work "$TMP/work" >"$TMP/badcommit.log" 2>&1; then
    fail "invalid --commit was accepted"
fi
grep -q '40-character' "$TMP/badcommit.log" || fail "invalid --commit gave no clear error"
[[ ! -e "$TMP/curl-called" ]] || fail "commit validation downloaded source before failing"
pass "non-40-character commit is rejected"

rm -f "$TMP/curl-called"
if CURL_CALLED="$TMP/curl-called" PATH="$TMP/bin:$PATH" \
    bash "$SCRIPT" \
    --repo "Dodge-CLO/android_kernel_oneplus_sm8750" \
    --ref "celerity-6.12" \
    --commit "$COMMIT" \
    --release "$MATCH_RELEASE" \
    --src "$TMP/src" \
    --kdir "$TMP/kdir" \
    --work "$TMP/work" >"$TMP/network.log" 2>&1; then
    fail "fake curl failure was ignored"
fi
[[ -e "$TMP/curl-called" ]] || fail "valid arguments did not reach the source download"
pass "valid arguments reach source download"

rm -f "$TMP/curl-called"
if CURL_CALLED="$TMP/curl-called" PATH="$TMP/bin:$PATH" \
    bash "$SCRIPT" \
    --repo "Dodge-CLO/android_kernel_oneplus_sm8750" \
    --ref "celerity-6.12" \
    --commit "$COMMIT" \
    --release "$DIRTY_RELEASE" \
    --src "$TMP/src" \
    --kdir "$TMP/kdir" \
    --work "$TMP/work" >"$TMP/dirty.log" 2>&1; then
    fail "fake curl failure was ignored for dirty release"
fi
grep -q 'warning: dirty release' "$TMP/dirty.log" \
    || fail "dirty release mismatch gave no warning"
[[ -e "$TMP/curl-called" ]] || fail "dirty release did not reach source download"
pass "dirty release with later commit warns and continues"

echo "ALL PREPARE CUSTOM TREE TESTS PASSED"
