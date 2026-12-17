// SPDX-License-Identifier: GPL-2.0-only

//! Small Android logcat wrapper for the `tr1inj_zygisk` tag.
//!
//! On Android the messages go to logcat through `__android_log_write`. On
//! host test builds the calls are no-ops so unit tests stay quiet.

use std::ffi::CString;

const LOG_TAG: &[u8] = b"tr1inj_zygisk\0";

const ANDROID_LOG_INFO: i32 = 4;
const ANDROID_LOG_WARN: i32 = 5;

/// Write an info line to the `tr1inj_zygisk` logcat tag.
pub fn info(message: &str) {
    write_line(ANDROID_LOG_INFO, message);
}

/// Write a warning line to the `tr1inj_zygisk` logcat tag.
pub fn warn(message: &str) {
    write_line(ANDROID_LOG_WARN, message);
}

#[cfg(target_os = "android")]
fn write_line(priority: i32, message: &str) {
    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(
            prio: i32,
            tag: *const std::ffi::c_char,
            text: *const std::ffi::c_char,
        ) -> i32;
    }
    let Ok(text) = CString::new(message) else {
        return;
    };
    unsafe {
        __android_log_write(priority, LOG_TAG.as_ptr().cast(), text.as_ptr());
    }
}

#[cfg(not(target_os = "android"))]
fn write_line(_priority: i32, _message: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_logging_is_a_noop() {
        info("info message");
        warn("warn message");
        assert_eq!(LOG_TAG, b"tr1inj_zygisk\0");
    }
}
