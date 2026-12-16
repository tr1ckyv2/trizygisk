// SPDX-License-Identifier: GPL-2.0-only

//! Crash signal handler moved from the C worker.

use std::ffi::{c_char, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};

/// Old C helper installed SIGSEGV/SIGBUS with `SA_SIGINFO` only.
pub const CRASH_SA_FLAGS: c_int = libc::SA_SIGINFO;

const CRASH_SIGNALS: [c_int; 2] = [libc::SIGSEGV, libc::SIGBUS];
static CRASH_MARKER: AtomicPtr<u64> = AtomicPtr::new(ptr::null_mut());

unsafe extern "C" {
    fn dprintf(fd: c_int, format: *const c_char, ...) -> c_int;
}

/// Return the faulting instruction pointer from the signal context.
#[cfg(target_arch = "x86_64")]
pub fn crash_pc(uc: &libc::ucontext_t) -> usize {
    uc.uc_mcontext.gregs[libc::REG_RIP as usize] as usize
}

/// Return the faulting instruction pointer from the signal context.
#[cfg(target_arch = "aarch64")]
pub fn crash_pc(uc: &libc::ucontext_t) -> usize {
    uc.uc_mcontext.pc as usize
}

/// Return the faulting instruction pointer from the signal context.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn crash_pc(_uc: &libc::ucontext_t) -> usize {
    0
}

/// Return the faulting stack pointer from the signal context.
#[cfg(target_arch = "x86_64")]
pub fn crash_sp(uc: &libc::ucontext_t) -> usize {
    uc.uc_mcontext.gregs[libc::REG_RSP as usize] as usize
}

/// Return the faulting stack pointer from the signal context.
#[cfg(target_arch = "aarch64")]
pub fn crash_sp(uc: &libc::ucontext_t) -> usize {
    uc.uc_mcontext.sp as usize
}

/// Return the faulting stack pointer from the signal context.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn crash_sp(_uc: &libc::ucontext_t) -> usize {
    0
}

extern "C" fn crash_handler(sig: c_int, si: *mut libc::siginfo_t, ctx: *mut c_void) {
    let (code, addr) = if si.is_null() {
        (0, ptr::null_mut())
    } else {
        unsafe { ((*si).si_code, (*si).si_addr()) }
    };
    let (pc, sp) = if ctx.is_null() {
        (0, 0)
    } else {
        let uc = unsafe { &*ctx.cast::<libc::ucontext_t>() };
        (crash_pc(uc), crash_sp(uc))
    };
    let marker_ptr = CRASH_MARKER.load(Ordering::Acquire);
    let marker = if marker_ptr.is_null() {
        0
    } else {
        unsafe { ptr::read_volatile(marker_ptr) }
    };

    unsafe {
        dprintf(
            2,
            c"CHILD signal=%d code=%d addr=%p pc=%p sp=%p marker=0x%llx\n".as_ptr(),
            sig,
            code,
            addr,
            pc as *const c_void,
            sp as *const c_void,
            marker as libc::c_ulonglong,
        );
        libc::_exit(99);
    }
}

/// Install the SIGSEGV/SIGBUS crash handler and remember the marker address.
pub fn install_crash_handler(marker: *const u64) {
    CRASH_MARKER.store(marker.cast_mut(), Ordering::Release);
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = crash_handler as *const () as usize;
    sa.sa_flags = CRASH_SA_FLAGS;
    for sig in CRASH_SIGNALS {
        unsafe {
            libc::sigaction(sig, &sa, ptr::null_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    const TEST_MARKER_VALUE: u64 = 0x1122_3344_5566_7788;
    const FAKE_PC: usize = 0x1122_3344_5566_7788;
    const FAKE_SP: usize = 0x0102_0304_0506_0708;
    const TRIGGER_RANGE: usize = 512;
    const SEGV_MAPERR: i32 = 1;
    static TEST_MARKER: AtomicU64 = AtomicU64::new(TEST_MARKER_VALUE);

    #[inline(never)]
    fn trigger_segv() {
        let _ = std::hint::black_box(&TEST_MARKER).load(Ordering::Relaxed);
        unsafe {
            std::ptr::write_volatile(std::ptr::null_mut::<u8>(), 0x41);
        }
        std::hint::black_box(0);
    }

    fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
        line.split_whitespace().skip(1).find_map(|token| {
            let (name, value) = token.split_once('=')?;
            (name == key).then_some(value)
        })
    }

    fn parse_hex(value: &str) -> usize {
        let digits = value.strip_prefix("0x").unwrap_or(value);
        usize::from_str_radix(digits, 16).unwrap_or_else(|err| panic!("invalid hex {value}: {err}"))
    }

    #[test]
    fn flags_match_old_c_behavior() {
        assert_eq!(CRASH_SA_FLAGS, libc::SA_SIGINFO);
        assert_eq!(CRASH_SA_FLAGS & libc::SA_ONSTACK, 0);
    }

    #[test]
    fn crash_pc_sp_extract_arch_fields() {
        let mut uc: libc::ucontext_t = unsafe { std::mem::zeroed() };
        #[cfg(target_arch = "x86_64")]
        {
            uc.uc_mcontext.gregs[libc::REG_RIP as usize] = FAKE_PC as _;
            uc.uc_mcontext.gregs[libc::REG_RSP as usize] = FAKE_SP as _;
        }
        #[cfg(target_arch = "aarch64")]
        {
            uc.uc_mcontext.pc = FAKE_PC as _;
            uc.uc_mcontext.sp = FAKE_SP as _;
        }
        assert_eq!(crash_pc(&uc), FAKE_PC);
        assert_eq!(crash_sp(&uc), FAKE_SP);
    }

    #[test]
    fn crash_child_trigger() {
        if std::env::var_os("TR1INJ_CRASH_CHILD").is_none() {
            return;
        }
        install_crash_handler(TEST_MARKER.as_ptr());
        println!("TRIGGER_FN=0x{:x}", trigger_segv as *const () as usize);
        let _ = std::io::stdout().flush();
        trigger_segv();
    }

    #[test]
    fn crash_handler_reports_real_child_pc_and_sp() {
        let exe = std::env::current_exe().expect("current test executable");
        let output = Command::new(&exe)
            .args([
                "--exact",
                "crash::tests::crash_child_trigger",
                "--nocapture",
            ])
            .env("TR1INJ_CRASH_CHILD", "1")
            .output()
            .expect("spawn crash child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(99),
            "status={:?}\nstdout={stdout}\nstderr={stderr}",
            output.status
        );
        let line = stderr
            .lines()
            .find(|line| line.starts_with("CHILD signal="))
            .unwrap_or_else(|| panic!("missing crash line\nstdout={stdout}\nstderr={stderr}"));
        let signal: i32 = field(line, "signal")
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| panic!("bad signal in {line}"));
        let code: i32 = field(line, "code")
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| panic!("bad code in {line}"));
        let pc = parse_hex(field(line, "pc").unwrap_or_else(|| panic!("missing pc in {line}")));
        let sp = parse_hex(field(line, "sp").unwrap_or_else(|| panic!("missing sp in {line}")));
        let marker =
            parse_hex(field(line, "marker").unwrap_or_else(|| panic!("missing marker in {line}")))
                as u64;
        let trigger_marker = "TRIGGER_FN=0x";
        let trigger_pos = stdout
            .find(trigger_marker)
            .unwrap_or_else(|| panic!("missing trigger address\nstdout={stdout}\nstderr={stderr}"));
        let trigger_digits: String = stdout[trigger_pos + trigger_marker.len()..]
            .chars()
            .take_while(char::is_ascii_hexdigit)
            .collect();
        let trigger = usize::from_str_radix(&trigger_digits, 16).expect("trigger address");

        assert_eq!(signal, libc::SIGSEGV);
        assert_eq!(code, SEGV_MAPERR);
        assert!(
            pc >= trigger && pc < trigger + TRIGGER_RANGE,
            "pc=0x{pc:x} outside trigger=0x{trigger:x}..+{TRIGGER_RANGE}"
        );
        assert_ne!(sp, 0, "sp must be non-zero: {line}");
        assert_eq!(marker, TEST_MARKER_VALUE);
    }
}
