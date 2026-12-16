// SPDX-License-Identifier: GPL-2.0-only

//! Test-runner implementation for the tr1inj prototype.
//!
//! `tr1inj_runner` owns module lifecycle, sysfs parameter I/O, dmesg
//! parsing, `/dev/tr1inj` open plus the low-UID ioctl probe, scenario
//! orchestration, and result reporting. The C side keeps only the target
//! child body and scenario ioctl wrappers.

use crate::ioctl;
use crate::scenario::{self, ScenarioKind};
use crate::{TEST_PARAMS, check_module};
use std::ffi::{CStr, c_char, c_int};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::Duration;

const MODULE_NAME: &str = "tr1inj_proto";
const MODULE_PATH: &str = "/tr1inj_proto.ko";
const DEVICE_PATH: &str = "/dev/tr1inj";
pub(crate) const INJECT_MAGIC: u64 = 0x5452314a4e4a4543;
const EPERM: i32 = 1;

static PROBE_MARKER: u64 = 0;

unsafe extern "C" {
    fn strerror(errnum: c_int) -> *const c_char;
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

fn load_module(path: &str) -> i32 {
    match Command::new("/lkmloader").arg(path).status() {
        Ok(status) => shell_status(status),
        Err(err) => {
            eprintln!("FAIL lkmloader: {err}");
            127
        }
    }
}

fn run_tool(args: &[&str]) -> std::io::Result<ExitStatus> {
    if Path::new("/bin/busybox").exists()
        && let Ok(status) = Command::new("/bin/busybox").args(args).status()
    {
        return Ok(status);
    }
    if let Ok(status) = Command::new("busybox").args(args).status() {
        return Ok(status);
    }
    let Some((program, rest)) = args.split_first() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty command",
        ));
    };
    Command::new(program).args(rest).status()
}

fn unload_module() -> i32 {
    match run_tool(&["rmmod", MODULE_NAME]) {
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
    let _ = run_tool(&["mknod", DEVICE_PATH, "c", major, minor]);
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

pub(crate) fn read_lost() -> i32 {
    match fs::read_to_string(param_path("hide_lost")) {
        Ok(value) => value.trim().parse::<i32>().unwrap_or(-1),
        Err(_) => -1,
    }
}

pub(crate) fn reset_race_params() {
    let _ = write_param("pre_lock_delay_ms", "0");
    let _ = write_param("lock_hold_ms", "0");
    let _ = write_param("post_unlock_delay_ms", "0");
}

fn clear_dmesg() {
    if Path::new("/bin/busybox").exists() {
        let _ = Command::new("/bin/busybox")
            .args(["dmesg", "-c"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        return;
    }
    if let Ok(status) = Command::new("busybox")
        .args(["dmesg", "-c"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        && status.success()
    {
        return;
    }
    let _ = Command::new("dmesg")
        .arg("-c")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn read_dmesg() -> String {
    for program in ["busybox", "dmesg"] {
        let mut command = if program == "busybox" {
            let mut c = Command::new("/bin/busybox");
            c.arg("dmesg");
            c
        } else {
            Command::new(program)
        };
        if let Ok(output) = command.output()
            && (output.status.success() || !output.stdout.is_empty())
        {
            return String::from_utf8_lossy(&output.stdout).into_owned();
        }
    }
    for program in ["busybox", "dmesg"] {
        let output = if program == "busybox" {
            Command::new("busybox").arg("dmesg").output()
        } else {
            Command::new("dmesg").output()
        };
        if let Ok(output) = output
            && (output.status.success() || !output.stdout.is_empty())
        {
            return String::from_utf8_lossy(&output.stdout).into_owned();
        }
    }
    String::new()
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
    let marker = &PROBE_MARKER as *const u64 as u64;
    let (r, err, _) =
        ioctl::ioctl_inject(file.as_raw_fd(), std::process::id(), marker, INJECT_MAGIC);
    let rejected = r != 0 && err == EPERM;
    println!(
        "ROOT low_uid_target r={} errno={} rejected={}",
        r,
        err,
        u8::from(rejected)
    );
    if rejected { 0 } else { 1 }
}

fn run_scenario(flag: Option<&str>) -> i32 {
    let file = match open_device() {
        Ok(file) => file,
        Err(_) => return 1,
    };
    if low_uid_probe(&file) != 0 {
        return 1;
    }
    let kind = ScenarioKind::from_flag(flag);
    if kind == ScenarioKind::ExecRaceStale {
        for (name, value) in [
            ("pre_lock_delay_ms", "900"),
            ("lock_hold_ms", "0"),
            ("post_unlock_delay_ms", "0"),
        ] {
            if write_param(name, value).is_err() {
                return 1;
            }
        }
    } else if kind == ScenarioKind::ExecRaceCb {
        for (name, value) in [
            ("pre_lock_delay_ms", "0"),
            ("lock_hold_ms", "900"),
            ("post_unlock_delay_ms", "900"),
        ] {
            if write_param(name, value).is_err() {
                return 1;
            }
        }
    } else if kind == ScenarioKind::FailTw && write_force_tw_fail().is_err() {
        return 1;
    }
    let rc = scenario::orchestrate(file.as_raw_fd(), kind);
    if matches!(kind, ScenarioKind::ExecRaceStale | ScenarioKind::ExecRaceCb) {
        reset_race_params();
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

fn module_loaded() -> bool {
    fs::read_to_string("/proc/modules")
        .map(|text| {
            text.lines()
                .any(|line| line.split_whitespace().next() == Some(MODULE_NAME))
        })
        .unwrap_or(false)
}

fn new_dmesg_lines<'a>(before: &str, after: &'a str) -> Vec<&'a str> {
    let prior: std::collections::HashSet<&str> = before.lines().collect();
    after
        .lines()
        .filter(|line| !prior.contains(*line))
        .collect()
}

/// Device smoke test for an already-loaded module.
///
/// This path does not clear dmesg, does not load or unload the module, and
/// runs only the scenarios that the production build supports. It is safe to
/// run from the KernelSU WebUI and leaves no persistent state behind.
pub fn run_device_smoke() -> i32 {
    let mut ok = true;
    if !module_loaded() {
        println!("FAIL module {MODULE_NAME} is not loaded (/proc/modules)");
        return 1;
    }
    println!("MODULE_LOADED=1");

    let ko_path = std::env::var("TR1INJ_MODULE_PATH").unwrap_or_else(|_| {
        "/data/adb/modules/tr1inj_proto/ko/android16-6.12/tr1inj_proto.ko".to_string()
    });
    let test_param_present = TEST_PARAMS
        .iter()
        .any(|name| Path::new(&param_path(name)).exists());
    println!("test_param_present={}", u8::from(test_param_present));
    match check_module(&ko_path) {
        Ok(passed) => {
            println!(
                "module_file_check={}",
                if passed { "ok" } else { "mismatch" }
            );
            if !passed && !test_param_present {
                println!("FAIL production module params/debug check failed");
                ok = false;
            }
        }
        Err(err) => {
            println!("FAIL module file check: {err}");
            ok = false;
        }
    }
    print_debug_param("N", &mut ok);

    create_device_node();
    if !Path::new(DEVICE_PATH).exists() {
        println!("FAIL {DEVICE_PATH} missing after mknod attempt");
        return 1;
    }
    if let Err(_code) = open_device() {
        ok = false;
    }

    let dmesg_before = read_dmesg();
    let bug_before = dmesg_before
        .lines()
        .filter(|line| is_bug_line(line))
        .count();

    let scenarios: [(&str, Option<&str>); 3] = [
        ("device_test_rc", None),
        ("device_procpaths_rc", Some("--procpaths")),
        ("device_procpaths2_rc", Some("--procpaths2")),
    ];
    for (label, flag) in scenarios {
        let rc = run_scenario(flag);
        report_rc(label, rc, 0, &mut ok);
    }

    let lost = read_lost();
    println!("ROOT hide_lost={lost} lost_ok={}", u8::from(lost == 0));
    if lost != 0 {
        ok = false;
    }

    let dmesg_after = read_dmesg();
    let new_lines = new_dmesg_lines(&dmesg_before, &dmesg_after);
    let bug_after = dmesg_after.lines().filter(|line| is_bug_line(line)).count();
    if bug_after > bug_before {
        println!("FAIL new kernel error lines in dmesg:");
        for line in new_lines.iter().filter(|line| is_bug_line(line)).take(20) {
            println!("{line}");
        }
        ok = false;
    }
    let module_logs: Vec<&str> = new_lines
        .iter()
        .copied()
        .filter(|line| line.contains("tr1inj_proto:"))
        .collect();
    if !module_logs.is_empty() {
        println!("=== NEW MODULE LOGS ===");
        for line in module_logs {
            println!("{line}");
        }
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
    fn inject_magic_matches_c() {
        assert_eq!(INJECT_MAGIC, 0x5452314a4e4a4543);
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
