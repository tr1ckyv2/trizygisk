// SPDX-License-Identifier: GPL-2.0-only

//! Userspace checks for the tr1inj prototype.
//!
//! Shared by `tr1inj_check` (W^X and module audits) and `tr1inj_runner`
//! (test orchestration and reporting).

use std::fs;

pub mod child;
pub mod crash;
pub mod ioctl;
pub mod module_check;
pub mod procfs;
pub mod protocol;
pub mod runner;
pub mod scenario;
pub mod sys;

pub const TEST_PARAMS: [&str; 4] = [
    "pre_lock_delay_ms",
    "lock_hold_ms",
    "post_unlock_delay_ms",
    "force_tw_fail",
];

pub fn check_maps(pid: &str, addr: u64) -> Result<bool, String> {
    let path = format!("/proc/{pid}/maps");
    let text = fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    for line in text.lines() {
        let Some((range, rest)) = line.split_once(' ') else {
            continue;
        };
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
        else {
            continue;
        };
        if addr < start || addr >= end {
            continue;
        }
        let perms = rest.split_whitespace().next().unwrap_or("");
        let w = perms.contains('w');
        let x = perms.contains('x');
        let r = perms.contains('r');
        let wx = w && x;
        let rx = r && x && !w;
        println!(
            "RUST_WX pid={pid} addr=0x{addr:x} found=1 perms={perms} wx={} rx={}",
            u8::from(wx),
            u8::from(rx)
        );
        return Ok(rx && !wx);
    }
    println!("RUST_WX pid={pid} addr=0x{addr:x} found=0 wx=0 rx=0");
    Ok(false)
}

pub fn describe_layout(path: &str) -> Result<bool, String> {
    let bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let parsed = module_check::parse_module(&bytes)?;
    let layout = parsed.versions.get("module_layout").copied();
    match layout {
        Some(crc) => println!(
            "RUST_LAYOUT path={path} vermagic={} module_layout=0x{crc:08x} versions={}",
            parsed.vermagic, parsed.versions_entries
        ),
        None => println!(
            "RUST_LAYOUT path={path} vermagic={} module_layout=missing versions={}",
            parsed.vermagic, parsed.versions_entries
        ),
    }
    Ok(layout.is_some())
}

pub fn check_module(path: &str) -> Result<bool, String> {
    let bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    let absent = TEST_PARAMS.iter().all(|name| !contains(name.as_bytes()));
    let debug_present = contains(b"parm=debug:");
    println!(
        "RUST_MODULE path={path} prod_params_absent={} debug_present={}",
        u8::from(absent),
        u8::from(debug_present)
    );
    Ok(absent && debug_present)
}
