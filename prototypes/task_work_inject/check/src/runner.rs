// SPDX-License-Identifier: GPL-2.0-only

//! Test-runner implementation for the tr1inj prototype.
//!
//! `tr1inj_runner` owns module lifecycle, sysfs parameter I/O, dmesg
//! parsing, `/dev/tr1inj` open plus the low-UID ioctl probe, scenario
//! process launch, output repair for the internal hide_lost placeholder,
//! and result reporting. The C worker keeps only the scenario logic and
//! child process interactions.

use crate::{TEST_PARAMS, check_module};
use std::ffi::{CStr, c_char, c_int, c_ulong};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::Duration;

/// Linux `_IOWR('T', 1, struct tr1inj_req)` for the 32-byte inject request.
pub const PROTO_IOC_INJECT: u64 = 0xc0205401;

pub const HIDE_LOST_PLACEHOLDER: &str = "ROOT hide_lost=@RUNNER@";

const MODULE_NAME: &str = "tr1inj_proto";
const MODULE_PATH: &str = "/tr1inj_proto.ko";
const WORKER_PATH: &str = "/tr1inj_test";
const DEVICE_PATH: &str = "/dev/tr1inj";
const DEVICE_FD_ENV: &str = "TR1INJ_DEV_FD";
const INJECT_MAGIC: u64 = 0x5452314a4e4a4543;
const EPERM: i32 = 1;
const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;
const F_GETFD: c_int = 1;

static PROBE_MARKER: u64 = 0;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct Tr1InjReq {
    pub pid: u32,
    pub reserved: u32,
    pub marker_addr: u64,
    pub magic: u64,
    pub addr: u64,
}

unsafe extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn strerror(errnum: c_int) -> *const c_char;
    fn __errno_location() -> *mut c_int;
}

fn filter_module_logs(dmesg: &str) -> Vec<&str> {
    dmesg
        .lines()
        .filter(|line| line.contains("tr1inj_proto:") && !line.contains("loading out-of-tree"))
        .collect()
}

fn is_bug_line(line: &str) -> bool {
    ["BUG:", "kernel panic", "Oops", "Call trace"]
        .iter()
        .any(|needle| line.contains(needle))
}

fn has_bug_line(lines: &[&str]) -> bool {
    lines.iter().any(|line| is_bug_line(line))
}

fn replace_hide_lost_line(line: &str, lost: i32) -> Option<String> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed != HIDE_LOST_PLACEHOLDER {
        return None;
    }
    Some(format!(
        "ROOT hide_lost={lost} lost_ok={}",
        u8::from(lost == 0)
    ))
}

fn debug_logs_present(lines: &[&str]) -> bool {
    let has = |needle: &str| lines.iter().any(|line| line.contains(needle));
    has("tr1inj_proto: injected ")
        && has("tr1inj_proto: released ")
        && has("tr1inj_proto: kretprobe missed=0")
        && has("tr1inj_proto: unloaded")
}

fn default_logs_ok(lines: &[&str]) -> bool {
    lines.len() == 1 && lines[0].contains("tr1inj_proto: ready")
}

fn param_path(name: &str) -> String {
    format!("/sys/module/{MODULE_NAME}/parameters/{name}")
}

fn shell_status(status: ExitStatus) -> i32 {
    match status.code() {
        Some(code) => code,
        None => 128 + status.signal().unwrap_or(0),
    }
}

fn report_rc(label: &str, rc: i32, expected: i32, ok: &mut bool) {
    println!("{label}={rc}");
    if rc != expected {
        *ok = false;
    }
}

fn write_stdout(line: &str) {
    println!("{line}");
    let _ = io::stdout().flush();
}

fn emit_bytes(bytes: &[u8]) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(bytes);
    let _ = out.flush();
}

fn load_module(path: &str) -> i32 {
    match Command::new("/lkmloader").arg(path).status() {
        Ok(status) => shell_status(status),
        Err(err) => {
            eprintln!("FAIL lkmloader: {err}");
            127
        }
    }
}

fn unload_module() -> i32 {
    match Command::new("/bin/busybox")
        .args(["rmmod", MODULE_NAME])
        .status()
    {
        Ok(status) => shell_status(status),
        Err(err) => {
            eprintln!("FAIL rmmod: {err}");
            127
        }
    }
}

fn create_device_node() {
    if Path::new(DEVICE_PATH).exists() {
        return;
    }
    let Ok(dev) = fs::read_to_string("/sys/class/misc/tr1inj/dev") else {
        return;
    };
    let dev = dev.trim();
    let Some((major, minor)) = dev.split_once(':') else {
        return;
    };
    let _ = Command::new("/bin/busybox")
        .args(["mknod", DEVICE_PATH, "c", major, minor])
        .status();
}

fn write_param(name: &str, value: &str) -> Result<(), i32> {
    let path = param_path(name);
    let mut file = match OpenOptions::new().write(true).open(&path) {
        Ok(file) => file,
        Err(err) => {
            let code = err.raw_os_error().unwrap_or(-1);
            println!("FAIL param {name} open errno={code}");
            return Err(code);
        }
    };
    if let Err(err) = file.write_all(value.as_bytes()) {
        let code = err.raw_os_error().unwrap_or(-1);
        println!("FAIL param {name} write errno={code}");
        return Err(code);
    }
    Ok(())
}

fn write_force_tw_fail() -> Result<(), i32> {
    let path = param_path("force_tw_fail");
    let mut file = match OpenOptions::new().write(true).open(&path) {
        Ok(file) => file,
        Err(err) => {
            let code = err.raw_os_error().unwrap_or(-1);
            println!("FAIL force_tw_fail open errno={code}");
            return Err(code);
        }
    };
    if let Err(err) = file.write_all(b"1") {
        let code = err.raw_os_error().unwrap_or(-1);
        println!("FAIL force_tw_fail write errno={code}");
        return Err(code);
    }
    Ok(())
}

fn read_param(name: &str) -> Result<String, i32> {
    fs::read_to_string(param_path(name))
        .map(|value| value.trim().to_string())
        .map_err(|err| err.raw_os_error().unwrap_or(-1))
}

fn read_lost() -> i32 {
    match fs::read_to_string(param_path("hide_lost")) {
        Ok(value) => value.trim().parse::<i32>().unwrap_or(-1),
        Err(_) => -1,
    }
}

fn reset_race_params() {
    let _ = write_param("pre_lock_delay_ms", "0");
    let _ = write_param("lock_hold_ms", "0");
    let _ = write_param("post_unlock_delay_ms", "0");
}

fn clear_dmesg() {
    let _ = Command::new("/bin/busybox")
        .args(["dmesg", "-c"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn read_dmesg() -> String {
    match Command::new("/bin/busybox").arg("dmesg").output() {
        Ok(output) => String::from_utf8_lossy(&output.stdout).into_owned(),
        Err(_) => String::new(),
    }
}

fn strerror_string(errnum: i32) -> String {
    let ptr = unsafe { strerror(errnum as c_int) };
    if ptr.is_null() {
        return "unknown error".to_string();
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

fn open_device() -> Result<File, i32> {
    match OpenOptions::new().read(true).open(DEVICE_PATH) {
        Ok(file) => Ok(file),
        Err(err) => {
            let code = err.raw_os_error().unwrap_or(-1);
            let text = strerror_string(code);
            println!("FAIL open /dev/tr1inj errno={code} ({text})");
            Err(code)
        }
    }
}

fn low_uid_probe(file: &File) -> i32 {
    let mut req = Tr1InjReq {
        pid: std::process::id(),
        marker_addr: &PROBE_MARKER as *const u64 as u64,
        magic: INJECT_MAGIC,
        ..Default::default()
    };
    unsafe {
        *__errno_location() = 0;
    }
    let r = unsafe {
        ioctl(
            file.as_raw_fd(),
            PROTO_IOC_INJECT as c_ulong,
            &mut req as *mut Tr1InjReq,
        )
    };
    let err = unsafe { *__errno_location() };
    let rejected = r != 0 && err == EPERM;
    println!(
        "ROOT low_uid_target r={} errno={} rejected={}",
        r as i64,
        err,
        u8::from(rejected)
    );
    if rejected { 0 } else { 1 }
}

fn clear_cloexec(fd: RawFd) -> Result<(), i32> {
    let flags = unsafe { fcntl(fd, F_GETFD) };
    if flags < 0 {
        return Err(unsafe { *__errno_location() });
    }
    if (flags & FD_CLOEXEC) != 0 && unsafe { fcntl(fd, F_SETFD, flags & !FD_CLOEXEC) } < 0 {
        return Err(unsafe { *__errno_location() });
    }
    Ok(())
}

fn run_scenario(flag: Option<&str>) -> i32 {
    let file = match open_device() {
        Ok(file) => file,
        Err(_) => return 1,
    };
    if low_uid_probe(&file) != 0 {
        return 1;
    }

    match flag {
        Some("--execrace-stale") => {
            for (name, value) in [
                ("pre_lock_delay_ms", "900"),
                ("lock_hold_ms", "0"),
                ("post_unlock_delay_ms", "0"),
            ] {
                if write_param(name, value).is_err() {
                    return 1;
                }
            }
        }
        Some("--execrace-cb") => {
            for (name, value) in [
                ("pre_lock_delay_ms", "0"),
                ("lock_hold_ms", "900"),
                ("post_unlock_delay_ms", "900"),
            ] {
                if write_param(name, value).is_err() {
                    return 1;
                }
            }
        }
        Some("--failtw") => {
            if write_force_tw_fail().is_err() {
                return 1;
            }
        }
        _ => {}
    }

    if let Err(code) = clear_cloexec(file.as_raw_fd()) {
        println!("FAIL fcntl errno={code}");
        return 1;
    }

    let mut command = Command::new(WORKER_PATH);
    if let Some(arg) = flag {
        command.arg(arg);
    }
    command.env(DEVICE_FD_ENV, file.as_raw_fd().to_string());
    // Only the procpaths scenarios need live output repair for hide_lost.
    // Other scenarios inherit the console directly so a surviving grandchild
    // cannot keep the runner blocked on a pipe after the root worker exits.
    let capture_output = matches!(flag, Some("--procpaths") | Some("--procpaths2"));
    command.stdout(if capture_output {
        Stdio::piped()
    } else {
        Stdio::inherit()
    });
    command.stderr(Stdio::inherit());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            println!("FAIL spawn {WORKER_PATH}: {err}");
            return 127;
        }
    };
    let race = matches!(flag, Some("--execrace-stale") | Some("--execrace-cb"));
    let mut reset_done = false;
    let mut last_lost: Option<i32> = None;

    if capture_output {
        if let Some(stdout) = child.stdout.take() {
            let mut reader = BufReader::new(stdout);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(err) => {
                        eprintln!("FAIL stdout read: {err}");
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                if race && !reset_done && text.starts_with("ROOT execrace-") {
                    reset_race_params();
                    reset_done = true;
                }
                let trimmed = text.trim_end_matches(['\r', '\n']);
                if trimmed == HIDE_LOST_PLACEHOLDER {
                    let lost = read_lost();
                    last_lost = Some(lost);
                    if let Some(line) = replace_hide_lost_line(&text, lost) {
                        write_stdout(&line);
                    }
                } else {
                    emit_bytes(&buf);
                }
            }
        }
    }

    let rc = match child.wait() {
        Ok(status) => shell_status(status),
        Err(err) => {
            eprintln!("FAIL waitpid: {err}");
            1
        }
    };
    if race && !reset_done {
        reset_race_params();
    }
    if let Some(lost) = last_lost {
        if lost != 0 && rc == 0 {
            return 1;
        }
    }
    rc
}

fn check_dmesg_clean(dmesg: &str) -> bool {
    let lines: Vec<&str> = dmesg.lines().collect();
    let bug_lines: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| is_bug_line(line))
        .collect();
    for line in bug_lines {
        println!("FAIL dmesg bug pattern: {line}");
    }
    !has_bug_line(&lines)
}

fn print_default_logs(dmesg: &str) -> bool {
    let logs = filter_module_logs(dmesg);
    for line in &logs {
        println!("{line}");
    }
    default_logs_ok(&logs)
}

fn print_debug_param(expected: &str, ok: &mut bool) {
    match read_param("debug") {
        Ok(value) => {
            println!("{value}");
            if value != expected {
                *ok = false;
            }
        }
        Err(code) => {
            println!("FAIL param debug read errno={code}");
            *ok = false;
        }
    }
}

/// Full test-build suite replaced from the old shell init script.
pub fn run_suite() -> i32 {
    let mut ok = true;
    clear_dmesg();

    let rc = load_module(MODULE_PATH);
    report_rc("lkmloader_rc", rc, 0, &mut ok);
    create_device_node();

    println!("=== DEFAULT LOAD LOGS ===");
    if !print_default_logs(&read_dmesg()) {
        println!("FAIL default load logs not single ready");
        ok = false;
    }
    println!("=== DEFAULT DEBUG PARAM ===");
    print_debug_param("N", &mut ok);
    if write_param("debug", "1").is_err() {
        ok = false;
    }

    let rc = run_scenario(None);
    report_rc("tr1inj_test_rc", rc, 0, &mut ok);
    let rc = run_scenario(Some("--procpaths"));
    report_rc("tr1inj_procpaths_rc", rc, 0, &mut ok);
    let rc = run_scenario(Some("--procpaths2"));
    report_rc("tr1inj_procpaths2_rc", rc, 0, &mut ok);
    let rc = run_scenario(Some("--execrace-stale"));
    report_rc("tr1inj_stale_rc", rc, 0, &mut ok);
    let rc = run_scenario(Some("--execrace-cb"));
    report_rc("tr1inj_cb_rc", rc, 0, &mut ok);

    let rc = unload_module();
    report_rc("rmmod_after_race_rc", rc, 0, &mut ok);

    let reloads: [(&str, &str, &str, &str); 3] = [
        (
            "reload_exec_rc",
            "--exec",
            "tr1inj_exec_rc",
            "rmmod_after_exec_rc",
        ),
        (
            "reload_unmap_rc",
            "--unmap",
            "tr1inj_unmap_rc",
            "rmmod_after_unmap_rc",
        ),
        (
            "reload_failtw_rc",
            "--failtw",
            "tr1inj_failtw_rc",
            "rmmod_after_failtw_rc",
        ),
    ];
    for (load_label, flag, test_label, rmmod_label) in reloads {
        let rc = load_module(MODULE_PATH);
        report_rc(load_label, rc, 0, &mut ok);
        create_device_node();
        if write_param("debug", "1").is_err() {
            ok = false;
        }
        let rc = run_scenario(Some(flag));
        report_rc(test_label, rc, 0, &mut ok);
        let rc = unload_module();
        report_rc(rmmod_label, rc, 0, &mut ok);
    }

    let rc = load_module(MODULE_PATH);
    report_rc("reload_hold_rc", rc, 0, &mut ok);
    create_device_node();
    if write_param("debug", "1").is_err() {
        ok = false;
    }
    let rc = run_scenario(Some("--hold"));
    report_rc("tr1inj_hold_rc", rc, 0, &mut ok);
    let rc = unload_module();
    report_rc("rmmod_while_alive_rc", rc, 1, &mut ok);
    thread::sleep(Duration::from_secs(4));
    let rc = unload_module();
    report_rc("rmmod_after_exit_rc", rc, 0, &mut ok);

    let dmesg = read_dmesg();
    if !check_dmesg_clean(&dmesg) {
        ok = false;
    }
    let logs = filter_module_logs(&dmesg);
    if !debug_logs_present(&logs) {
        println!("FAIL debug=1 module logs missing");
        ok = false;
    }

    println!("=== DONE ===");
    if ok { 0 } else { 1 }
}

/// Production-module smoke path replaced from the old shell init script.
pub fn run_prod_smoke() -> i32 {
    let mut ok = true;
    clear_dmesg();

    match check_module(MODULE_PATH) {
        Ok(passed) => {
            println!("rust_module_rc={}", u8::from(!passed));
            if !passed {
                ok = false;
            }
        }
        Err(err) => {
            eprintln!("tr1inj_check: {err}");
            println!("rust_module_rc=1");
            ok = false;
        }
    }

    let rc = load_module(MODULE_PATH);
    report_rc("prod_load_rc", rc, 0, &mut ok);
    create_device_node();

    println!("=== PROD DEFAULT LOAD LOGS ===");
    if !print_default_logs(&read_dmesg()) {
        println!("FAIL prod default load logs not single ready");
        ok = false;
    }
    print_debug_param("N", &mut ok);

    let test_param_present = TEST_PARAMS
        .iter()
        .any(|name| Path::new(&param_path(name)).exists());
    println!("test_param_present={}", u8::from(test_param_present));
    if test_param_present {
        ok = false;
    }

    let rc = run_scenario(None);
    report_rc("prod_test_rc", rc, 0, &mut ok);
    let rc = run_scenario(Some("--procpaths"));
    report_rc("prod_procpaths_rc", rc, 0, &mut ok);
    let rc = run_scenario(Some("--procpaths2"));
    report_rc("prod_procpaths2_rc", rc, 0, &mut ok);

    let rc = unload_module();
    report_rc("prod_rmmod_rc", rc, 0, &mut ok);

    if !check_dmesg_clean(&read_dmesg()) {
        ok = false;
    }
    println!("=== DONE ===");
    if ok { 0 } else { 1 }
}

/// `debug=0` versus `debug=1` log behavior check.
pub fn run_debug() -> i32 {
    let mut ok = true;
    clear_dmesg();

    let rc = load_module(MODULE_PATH);
    report_rc("lkmloader_rc", rc, 0, &mut ok);
    create_device_node();

    println!("=== DEFAULT LOAD LOGS ===");
    if !print_default_logs(&read_dmesg()) {
        println!("FAIL default load logs not single ready");
        ok = false;
    }
    println!("=== DEFAULT DEBUG PARAM ===");
    print_debug_param("N", &mut ok);

    println!("=== ENABLE DEBUG ===");
    if write_param("debug", "1").is_err() {
        ok = false;
    }
    print_debug_param("Y", &mut ok);

    clear_dmesg();
    let rc = run_scenario(None);
    report_rc("test_rc", rc, 0, &mut ok);

    let rc = unload_module();
    report_rc("rmmod_rc", rc, 0, &mut ok);

    println!("=== DEBUG=1 LOGS ===");
    let dmesg = read_dmesg();
    let logs = filter_module_logs(&dmesg);
    for line in &logs {
        println!("{line}");
    }
    if !debug_logs_present(&logs) {
        println!("FAIL debug=1 module logs missing");
        ok = false;
    }
    if !check_dmesg_clean(&dmesg) {
        ok = false;
    }
    println!("=== DONE ===");
    if ok { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inject_ioctl_matches_c_layout() {
        assert_eq!(PROTO_IOC_INJECT, 0xc0205401);
        assert_eq!(std::mem::size_of::<Tr1InjReq>(), 32);
        assert_eq!(std::mem::offset_of!(Tr1InjReq, marker_addr), 8);
        assert_eq!(std::mem::offset_of!(Tr1InjReq, addr), 24);
    }

    #[test]
    fn module_log_filter_matches_shell_pipeline() {
        let dmesg = "\
[    1.0] tr1inj_proto: ready
[    1.1] tr1inj_proto: loading out-of-tree module taints kernel.
[    1.2] other: tr1inj_proto: injected pid=7
[    1.3] unrelated line
";
        assert_eq!(
            filter_module_logs(dmesg),
            vec![
                "[    1.0] tr1inj_proto: ready",
                "[    1.2] other: tr1inj_proto: injected pid=7"
            ]
        );
    }

    #[test]
    fn bug_lines_are_detected() {
        assert!(has_bug_line(&["[ 1.0] BUG: kernel NULL pointer"]));
        assert!(has_bug_line(&["[ 1.0] kernel panic - not syncing"]));
        assert!(has_bug_line(&["[ 1.0] Oops: 0000"]));
        assert!(has_bug_line(&["[ 1.0] Call trace:"]));
        assert!(!has_bug_line(&["[ 1.0] tr1inj_proto: ready"]));
    }

    #[test]
    fn hide_lost_placeholder_is_replaced_with_same_format() {
        assert_eq!(
            replace_hide_lost_line("ROOT hide_lost=@RUNNER@\r\n", 0).as_deref(),
            Some("ROOT hide_lost=0 lost_ok=1")
        );
        assert_eq!(
            replace_hide_lost_line("ROOT hide_lost=@RUNNER@\n", 2).as_deref(),
            Some("ROOT hide_lost=2 lost_ok=0")
        );
        assert_eq!(
            replace_hide_lost_line("ROOT maps injected=0x1 wx=0 rx=1\n", 0),
            None
        );
    }

    #[test]
    fn default_load_logs_are_single_ready_line() {
        let ready = ["[    1.0] tr1inj_proto: ready"];
        assert!(default_logs_ok(&ready));
        assert!(!default_logs_ok(&[
            "[    1.0] tr1inj_proto: ready",
            "[    1.1] tr1inj_proto: show_numa_map unavailable: -2"
        ]));
    }

    #[test]
    fn debug_load_requires_old_log_lines() {
        let lines = [
            "[ 1.0] tr1inj_proto: injected pid=7 addr=0x1000000000 marker=0x1 magic=0x2",
            "[ 1.1] tr1inj_proto: released pid=7 addr=0x1000000000",
            "[ 1.2] tr1inj_proto: kretprobe missed=0",
            "[ 1.3] tr1inj_proto: unloaded",
        ];
        assert!(debug_logs_present(&lines));
        assert!(!debug_logs_present(&lines[..3]));
    }
}
