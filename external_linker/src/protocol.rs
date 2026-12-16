// SPDX-License-Identifier: GPL-2.0-only

//! Wire ABI and userspace mirror of the mount-view path policy.
//!
//! Every struct in this file must match `kernel_lkm/src/bridge.rs`
//! byte-for-byte. Tests at the bottom of this file pin sizes, ioctl numbers
//! and policy edge cases.

use core::mem::size_of;

use crate::LinkerError;

pub const ABI_VERSION: u32 = 1;
pub const IOCTL_MAGIC: u32 = 0xEC;

pub const MAX_TARGETS: u32 = 64;
pub const MAX_VIEWS: u32 = 16;

pub const PATH_LEN: usize = 128;
pub const NAME_LEN: usize = 32;
pub const MAX_APP_ID_LEN: usize = NAME_LEN - 1;

pub const DEVICE_NAME: &str = "/dev/gki_linker";
pub const DEVICE_NAME_LEN: usize = 16;
pub const POLICY_PROFILE: &str = "kasumi-next-v1";
pub const POLICY_PROFILE_LEN: usize = 16;

pub const VIEW_ROOT_PREFIX: &str = "/data/adb/gki_linker/views/";
pub const VIEW_ROOT_BASE: &str = "/data/adb/gki_linker/views";

pub const MIN_APP_UID: u32 = 10_000;

pub const ABI_FLAG_STRICT_VIEW_ROOT: u32 = 1;
pub const VIEW_KEY_FLAG_FORCE: u32 = 1;

pub const CAP_VIEWS: u64 = 1 << 0;
pub const CAP_TARGETS: u64 = 1 << 1;
pub const CAP_BIND: u64 = 1 << 2;
pub const CAP_FORCE_CLEANUP: u64 = 1 << 3;
pub const CAP_CALLER_TGID: u64 = 1 << 4;
pub const REQUIRED_CAPABILITIES: u64 =
    CAP_VIEWS | CAP_TARGETS | CAP_BIND | CAP_FORCE_CLEANUP | CAP_CALLER_TGID;

/// Paths that a view must never shadow, replace or overmount. Mirrors
/// `PROTECTED_PREFIXES` in `kernel_lkm/src/mount_policy.rs`.
pub const PROTECTED_PREFIXES: &[&str] = &[
    "/system",
    "/vendor",
    "/apex",
    "/product",
    "/odm",
    "/data/data",
    "/data/user",
    "/data/adb/modules",
    "/data/adb/ksu",
    "/data/adb/magisk",
];

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u32, nr: u32, size: usize) -> u32 {
    assert!(dir <= 3);
    assert!(ty <= 0xff);
    assert!(nr <= 0xff);
    assert!(size <= 0x3fff);

    (dir << 30) | ((size as u32) << 16) | (ty << 8) | nr
}

const fn ioctl_read(size: usize, nr: u32) -> u32 {
    ioc(IOC_READ, IOCTL_MAGIC, nr, size)
}

const fn ioctl_write(size: usize, nr: u32) -> u32 {
    ioc(IOC_WRITE, IOCTL_MAGIC, nr, size)
}

const fn ioctl_read_write(size: usize, nr: u32) -> u32 {
    ioc(IOC_READ | IOC_WRITE, IOCTL_MAGIC, nr, size)
}

pub const GKI_LINKER_GET_ABI: u32 = ioctl_read(size_of::<AbiInfo>(), 0x00);
pub const GKI_LINKER_VIEW_REGISTER: u32 = ioctl_write(size_of::<ViewSpec>(), 0x10);
pub const GKI_LINKER_VIEW_REMOVE: u32 = ioctl_write(size_of::<ViewKey>(), 0x11);
pub const GKI_LINKER_TARGET_REGISTER: u32 = ioctl_write(size_of::<TargetSpec>(), 0x20);
pub const GKI_LINKER_TARGET_LOOKUP: u32 = ioctl_read_write(size_of::<TargetLookup>(), 0x21);
pub const GKI_LINKER_TARGET_REMOVE: u32 = ioctl_write(size_of::<TargetKey>(), 0x22);
pub const GKI_LINKER_BIND: u32 = ioctl_read_write(size_of::<BindRequest>(), 0x30);
pub const GKI_LINKER_UNBIND: u32 = ioctl_write(size_of::<UnbindRequest>(), 0x31);

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbiInfo {
    pub abi_version: u32,
    pub ioctl_magic: u32,
    pub max_targets: u32,
    pub max_views: u32,
    pub path_max: u32,
    pub flags: u32,
    pub device_name: [u8; DEVICE_NAME_LEN],
    pub policy_profile: [u8; POLICY_PROFILE_LEN],
    pub capabilities: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewSpec {
    pub abi_version: u32,
    pub flags: u32,
    pub view_id: u64,
    pub generation: u64,
    pub root_dev: u64,
    pub root_ino: u64,
    pub root_path: [u8; PATH_LEN],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewKey {
    pub abi_version: u32,
    pub flags: u32,
    pub view_id: u64,
    pub generation: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetSpec {
    pub abi_version: u32,
    pub flags: u32,
    pub pid: u32,
    pub uid: u32,
    pub start_time: u64,
    pub view_id: u64,
    pub app_id: [u8; NAME_LEN],
    pub reserved: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetKey {
    pub abi_version: u32,
    pub flags: u32,
    pub pid: u32,
    pub reserved0: u32,
    pub start_time: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetLookup {
    pub abi_version: u32,
    pub flags: u32,
    pub pid: u32,
    pub uid: u32,
    pub start_time: u64,
    pub view_id: u64,
    pub view_generation: u64,
    pub binding_id: u64,
    pub binding_linker_pid: u32,
    pub reserved0: u32,
    pub binding_view_generation: u64,
    pub app_id: [u8; NAME_LEN],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindRequest {
    pub abi_version: u32,
    pub flags: u32,
    pub pid: u32,
    pub reserved0: u32,
    pub start_time: u64,
    pub view_id: u64,
    pub view_generation: u64,
    pub linker_pid: u32,
    pub reserved1: u32,
    pub binding_id: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnbindRequest {
    pub abi_version: u32,
    pub flags: u32,
    pub pid: u32,
    pub reserved0: u32,
    pub start_time: u64,
    pub binding_id: u64,
    pub linker_pid: u32,
    pub reserved1: u32,
}

/// Marker for C-layout values that contain only plain integers and arrays,
/// have no implicit padding, and accept every bit pattern.
///
/// # Safety
///
/// Implementors must have no uninitialized padding and no invalid bit
/// patterns. They are copied byte-for-byte across the ioctl boundary.
pub unsafe trait Plain: Copy + 'static {}

macro_rules! impl_plain {
    ($($ty:ty),+ $(,)?) => {
        $(
            // SAFETY: The type is a repr(C) record of integers and arrays
            // with explicit reserved fields and no implicit padding.
            unsafe impl Plain for $ty {}
        )+
    };
}

impl_plain!(
    AbiInfo,
    ViewSpec,
    ViewKey,
    TargetSpec,
    TargetLookup,
    TargetKey,
    BindRequest,
    UnbindRequest,
);

/// Returns a zero-initialized `Plain` value.
pub(crate) fn zeroed<T: Plain>() -> T {
    // SAFETY: `Plain` guarantees that all-zero is a valid value.
    unsafe { core::mem::MaybeUninit::<T>::zeroed().assume_init() }
}

/// Views a `Plain` value as the mutable byte buffer passed to `ioctl`.
pub(crate) fn as_bytes_mut<T: Plain>(value: &mut T) -> &mut [u8] {
    // SAFETY: `Plain` has no padding, so all bytes of `T` are initialized
    // and writable. The returned slice is bounded to the size of `T`.
    unsafe {
        core::slice::from_raw_parts_mut(core::ptr::from_mut(value).cast::<u8>(), size_of::<T>())
    }
}

/// Decodes a NUL-terminated, zero-padded string field.
pub fn decode_field(field: &[u8]) -> Result<&str, LinkerError> {
    let Some(end) = field.iter().position(|&byte| byte == 0) else {
        return Err(LinkerError::Protocol(
            "field is not NUL-terminated".to_owned(),
        ));
    };
    if field[end..].iter().any(|&byte| byte != 0) {
        return Err(LinkerError::Protocol(
            "field contains data after its NUL terminator".to_owned(),
        ));
    }
    core::str::from_utf8(&field[..end])
        .map_err(|_| LinkerError::Protocol("field is not valid UTF-8".to_owned()))
}

fn is_protected_path(path: &str) -> bool {
    PROTECTED_PREFIXES.iter().any(|prefix| {
        path == *prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Returns the only canonical root path accepted for `view_id`.
pub fn expected_view_root(view_id: u64) -> Result<String, LinkerError> {
    if view_id == 0 {
        return Err(LinkerError::Policy(
            "view_id must be greater than zero".to_owned(),
        ));
    }

    let path = format!("{VIEW_ROOT_PREFIX}{view_id}");
    if is_protected_path(&path) {
        return Err(LinkerError::Policy(format!(
            "view root {path} is inside a protected path"
        )));
    }
    Ok(path)
}

/// Encodes the canonical root path for `view_id` into the fixed ABI field.
pub fn view_root_bytes(view_id: u64) -> Result<[u8; PATH_LEN], LinkerError> {
    let path = expected_view_root(view_id)?;
    let bytes = path.as_bytes();
    if bytes.len() >= PATH_LEN {
        return Err(LinkerError::Policy(
            "view root path does not fit in the ABI field".to_owned(),
        ));
    }

    let mut field = [0u8; PATH_LEN];
    field[..bytes.len()].copy_from_slice(bytes);
    Ok(field)
}

/// Validates a view root field exactly as the kernel does.
pub fn validate_view_root(view_id: u64, field: &[u8; PATH_LEN]) -> Result<(), LinkerError> {
    let expected = expected_view_root(view_id)?;
    let actual = decode_field(field)?;
    if actual != expected {
        return Err(LinkerError::Policy(format!(
            "view root {actual:?} is not the canonical path {expected:?}"
        )));
    }
    Ok(())
}

fn validate_app_id_ascii(app_id: &str) -> bool {
    let bytes = app_id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_APP_ID_LEN {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-')
}

/// Checks that an app label fits the ABI field and its character policy.
pub fn validate_app_id_str(app_id: &str) -> Result<(), LinkerError> {
    if !validate_app_id_ascii(app_id) {
        return Err(LinkerError::Policy(format!(
            "invalid app label {app_id:?}: expected 1..={MAX_APP_ID_LEN} ASCII characters \
             (letters, digits, '.', '_' or '-'), starting with a letter or digit"
        )));
    }
    Ok(())
}

/// Encodes an app label into the fixed, zero-padded ABI field.
pub fn encode_app_id(app_id: &str) -> Result<[u8; NAME_LEN], LinkerError> {
    validate_app_id_str(app_id)?;
    let mut field = [0u8; NAME_LEN];
    field[..app_id.len()].copy_from_slice(app_id.as_bytes());
    Ok(field)
}

/// Decodes and validates an app label from the fixed ABI field.
pub fn decode_app_id(field: &[u8; NAME_LEN]) -> Result<String, LinkerError> {
    let app_id = decode_field(field)?;
    validate_app_id_str(app_id)?;
    Ok(app_id.to_owned())
}

/// Validates target identity fields accepted by the kernel.
pub fn validate_target_key(pid: u32, start_time: u64) -> Result<(), LinkerError> {
    if pid <= 1 || start_time == 0 {
        return Err(LinkerError::Policy(
            "target pid must be greater than 1 and start_time must be non-zero".to_owned(),
        ));
    }
    Ok(())
}

/// Restricts targets to Android app UIDs (`uid >= 10000`).
pub fn validate_target_identity(pid: u32, uid: u32, start_time: u64) -> Result<(), LinkerError> {
    validate_target_key(pid, start_time)?;
    if uid < MIN_APP_UID {
        return Err(LinkerError::Policy(format!(
            "target uid {uid} is below the app range (minimum {MIN_APP_UID})"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_sizes_are_fixed() {
        assert_eq!(size_of::<AbiInfo>(), 64);
        assert_eq!(size_of::<ViewSpec>(), 168);
        assert_eq!(size_of::<ViewKey>(), 24);
        assert_eq!(size_of::<TargetSpec>(), 72);
        assert_eq!(size_of::<TargetLookup>(), 96);
        assert_eq!(size_of::<TargetKey>(), 24);
        assert_eq!(size_of::<BindRequest>(), 56);
        assert_eq!(size_of::<UnbindRequest>(), 40);
    }

    #[test]
    fn ioctl_numbers_encode_direction_size_and_magic() {
        let cases = [
            (GKI_LINKER_GET_ABI, IOC_READ, 64, 0x00),
            (GKI_LINKER_VIEW_REGISTER, IOC_WRITE, 168, 0x10),
            (GKI_LINKER_VIEW_REMOVE, IOC_WRITE, 24, 0x11),
            (GKI_LINKER_TARGET_REGISTER, IOC_WRITE, 72, 0x20),
            (GKI_LINKER_TARGET_LOOKUP, IOC_READ | IOC_WRITE, 96, 0x21),
            (GKI_LINKER_TARGET_REMOVE, IOC_WRITE, 24, 0x22),
            (GKI_LINKER_BIND, IOC_READ | IOC_WRITE, 56, 0x30),
            (GKI_LINKER_UNBIND, IOC_WRITE, 40, 0x31),
        ];

        for (number, dir, size, nr) in cases {
            assert_eq!((number >> 30) & 0x3, dir);
            assert_eq!((number >> 16) & 0x3fff, size);
            assert_eq!((number >> 8) & 0xff, IOCTL_MAGIC);
            assert_eq!(number & 0xff, nr);
        }
    }

    #[test]
    fn only_canonical_view_roots_are_accepted() {
        let mut field = view_root_bytes(42).unwrap();
        assert!(validate_view_root(42, &field).is_ok());
        assert_eq!(
            decode_field(&field).unwrap(),
            "/data/adb/gki_linker/views/42"
        );

        let other = view_root_bytes(43).unwrap();
        assert!(validate_view_root(42, &other).is_err());

        // A prefix traversal or trailing component is rejected.
        let bad = b"/data/adb/gki_linker/views/42/../x\0";
        let mut bad_field = [0u8; PATH_LEN];
        bad_field[..bad.len()].copy_from_slice(bad);
        assert!(validate_view_root(42, &bad_field).is_err());

        // Non-zero bytes after the NUL terminator are rejected.
        field[PATH_LEN - 1] = 1;
        assert!(validate_view_root(42, &field).is_err());

        assert!(expected_view_root(0).is_err());
    }

    #[test]
    fn app_labels_are_bounded_and_path_free() {
        assert!(validate_app_id_str("com.example.app").is_ok());
        assert!(validate_app_id_str("a").is_ok());
        assert!(validate_app_id_str("").is_err());
        assert!(validate_app_id_str(".hidden").is_err());
        assert!(validate_app_id_str("com/example").is_err());
        assert!(validate_app_id_str("com.example:remote").is_err());
        assert!(validate_app_id_str(&"a".repeat(MAX_APP_ID_LEN + 1)).is_err());

        let encoded = encode_app_id("com.example.app").unwrap();
        assert_eq!(decode_app_id(&encoded).unwrap(), "com.example.app");
    }

    #[test]
    fn target_identity_requires_app_range() {
        assert!(validate_target_identity(4242, 10_000, 77).is_ok());
        assert!(validate_target_identity(4242, 1000, 77).is_err());
        assert!(validate_target_identity(1, 10_000, 77).is_err());
        assert!(validate_target_identity(4242, 10_000, 0).is_err());
    }
}
