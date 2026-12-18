// SPDX-License-Identifier: GPL-2.0-only

//! Explicit target selector for the Zygisk module.
//!
//! The module stays inert unless the module directory contains
//! `zygisk/target.conf` with at least one process name. Neither the ZIP nor
//! the module creates that file by default.

use std::ffi::{CString, c_char, c_int};
use std::fs::File;
use std::io::Read;
use std::os::fd::{FromRawFd, RawFd};

pub const TARGET_CONFIG_PATH: &str = "zygisk/target.conf";
const O_RDONLY: c_int = 0;
const O_CLOEXEC: c_int = 0o2000000;
const MAX_CONFIG_LEN: u64 = 16 * 1024;

unsafe extern "C" {
    fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
}

/// Parse one process name per line; blank lines and `#` comments are ignored.
pub fn parse_targets(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// Exact process-name match against the configured selector list.
pub fn target_matches(text: &str, process_name: &str) -> bool {
    !process_name.is_empty() && parse_targets(text).iter().any(|name| name == process_name)
}

/// Read a small configuration file relative to the module directory fd.
pub(crate) fn read_config_file(module_dir_fd: RawFd, relative_path: &str) -> Option<String> {
    if module_dir_fd < 0 {
        return None;
    }
    let path = CString::new(relative_path).ok()?;
    let fd = unsafe { openat(module_dir_fd, path.as_ptr(), O_RDONLY | O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_CONFIG_LEN + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_CONFIG_LEN {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Read `zygisk/target.conf` relative to the module directory fd.
pub fn read_target_config(module_dir_fd: RawFd) -> Option<String> {
    read_config_file(module_dir_fd, TARGET_CONFIG_PATH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_ignores_comments_and_blank_lines() {
        let text = "\n# comment\ncom.example.app\n  com.example.app:service  \n\n";
        assert_eq!(
            parse_targets(text),
            vec!["com.example.app", "com.example.app:service"]
        );
        assert!(target_matches(text, "com.example.app"));
        assert!(target_matches(text, "com.example.app:service"));
        assert!(!target_matches(text, "com.example.app:other"));
        assert!(!target_matches(text, "com.example.app2"));
        assert!(!target_matches(text, ""));
        assert!(!target_matches("", "com.example.app"));
        assert!(!target_matches("# com.example.app\n", "com.example.app"));
    }

    #[test]
    fn invalid_module_dir_is_rejected() {
        assert!(read_target_config(-1).is_none());
    }
}
