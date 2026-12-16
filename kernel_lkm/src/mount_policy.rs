// SPDX-License-Identifier: GPL-2.0-only

//! Mount-view and path visibility policy.
//!
//! The kernel does not perform mounts. It pins every view to one canonical,
//! root-only directory below `VIEW_ROOT_PREFIX` and rejects paths that could
//! alias or overmount system, app-data or other module paths. The userspace
//! broker must use the same byte-for-byte path and provide the root inode
//! identity when it registers or refreshes a view.

use kernel::prelude::*;

pub(crate) const PATH_MAX: usize = 128;
pub(crate) const NAME_LEN: usize = 32;
pub(crate) const MIN_APP_UID: u32 = 10_000;

pub(crate) const VIEW_ROOT_PREFIX: &[u8] = b"/data/adb/gki_linker/views/";
pub(crate) const POLICY_PROFILE: &[u8] = b"kasumi-next-v1";

/// Paths that a linker view must never shadow, replace or overmount.
const PROTECTED_PREFIXES: [&[u8]; 10] = [
    b"/system",
    b"/vendor",
    b"/apex",
    b"/product",
    b"/odm",
    b"/data/data",
    b"/data/user",
    b"/data/adb/modules",
    b"/data/adb/ksu",
    b"/data/adb/magisk",
];

static_assert!(VIEW_ROOT_PREFIX.len() + 20 < PATH_MAX);

fn is_ascii_alnum(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn is_protected_path(path: &[u8]) -> bool {
    PROTECTED_PREFIXES.iter().any(|prefix| {
        path == *prefix
            || (path.starts_with(prefix) && path.get(prefix.len()).copied() == Some(b'/'))
    })
}

/// Writes the only accepted canonical root for `view_id` into `out`.
///
/// The result is `VIEW_ROOT_PREFIX` followed by the decimal view id, with
/// no leading slash duplication, dot segments or trailing slash. Returns
/// the number of valid bytes at the start of `out`.
pub(crate) fn expected_view_root(view_id: u64, out: &mut [u8; PATH_MAX]) -> usize {
    *out = [0u8; PATH_MAX];

    let mut pos = VIEW_ROOT_PREFIX.len();
    out[..pos].copy_from_slice(VIEW_ROOT_PREFIX);

    let mut digits = [0u8; 20];
    let mut value = view_id;
    let mut count = 0usize;

    loop {
        digits[count] = b'0' + (value % 10) as u8;
        value /= 10;
        count += 1;
        if value == 0 {
            break;
        }
    }

    while count > 0 {
        count -= 1;
        out[pos] = digits[count];
        pos += 1;
    }

    pos
}

/// Validates that a userspace view root is exactly the canonical root for
/// `view_id`, with NUL padding to the end of the field.
pub(crate) fn validate_view_root(view_id: u64, path: &[u8; PATH_MAX]) -> Result<()> {
    if view_id == 0 {
        return Err(EINVAL);
    }

    let mut expected = [0u8; PATH_MAX];
    let len = expected_view_root(view_id, &mut expected);

    if path[..len] != expected[..len] {
        return Err(EINVAL);
    }
    if path[len..].iter().any(|&byte| byte != 0) {
        return Err(EINVAL);
    }
    if is_protected_path(&expected[..len]) {
        return Err(EPERM);
    }

    Ok(())
}

/// Validates an app label stored in a fixed 32-byte, NUL-padded field.
///
/// The label is the Android package name (for example `com.example.app`).
/// It is metadata for matching and audit; it must never contain a path
/// separator or a second NUL-terminated value.
pub(crate) fn validate_app_id(app_id: &[u8; NAME_LEN]) -> Result<()> {
    let end = app_id.iter().position(|&byte| byte == 0).ok_or(EINVAL)?;
    if end == 0 {
        return Err(EINVAL);
    }
    if app_id[end..].iter().any(|&byte| byte != 0) {
        return Err(EINVAL);
    }

    let name = &app_id[..end];
    if !is_ascii_alnum(name[0]) {
        return Err(EINVAL);
    }
    for &byte in &name[1..] {
        if !(is_ascii_alnum(byte) || byte == b'.' || byte == b'_' || byte == b'-') {
            return Err(EINVAL);
        }
    }

    Ok(())
}

/// Validates the identity fields that address a target process.
pub(crate) fn validate_target_key(pid: u32, start_time: u64) -> Result<()> {
    if pid <= 1 || start_time == 0 {
        return Err(EINVAL);
    }
    Ok(())
}

/// Restricts targets to Android app processes. Root and system UIDs below
/// `AID_APP_START` (10000) are rejected by policy.
pub(crate) fn validate_target_identity(pid: u32, uid: u32, start_time: u64) -> Result<()> {
    validate_target_key(pid, start_time)?;
    if uid < MIN_APP_UID {
        return Err(EPERM);
    }
    Ok(())
}
