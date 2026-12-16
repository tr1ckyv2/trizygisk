// SPDX-License-Identifier: GPL-2.0-only

//! Userspace checks for the tr1inj prototype.
//!
//! This is the first low-risk piece moved from the C test harness to Rust:
//! the W^X permission check for the injected VMA and the production module
//! audit for test-only parameters.

use std::env;
use std::fs;
use std::process::ExitCode;

const TEST_PARAMS: [&str; 4] = [
    "pre_lock_delay_ms",
    "lock_hold_ms",
    "post_unlock_delay_ms",
    "force_tw_fail",
];

fn check_maps(pid: &str, addr: u64) -> Result<bool, String> {
    let path = format!("/proc/{pid}/maps");
    let text = fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    for line in text.lines() {
        let Some((range, rest)) = line.split_once(' ') else {
            continue;
        };
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            u64::from_str_radix(start, 16),
            u64::from_str_radix(end, 16),
        ) else {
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

fn check_module(path: &str) -> Result<bool, String> {
    let bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    let absent = TEST_PARAMS
        .iter()
        .all(|name| !contains(name.as_bytes()));
    let debug_present = contains(b"parm=debug:");
    println!(
        "RUST_MODULE path={path} prod_params_absent={} debug_present={}",
        u8::from(absent),
        u8::from(debug_present)
    );
    Ok(absent && debug_present)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("maps") if args.len() == 4 => u64::from_str_radix(&args[3], 16)
            .map_err(|e| format!("bad address {}: {e}", args[3]))
            .and_then(|addr| check_maps(&args[2], addr)),
        Some("module") if args.len() == 3 => check_module(&args[2]),
        _ => Err("usage: tr1inj_check maps <pid> <hexaddr> | module <ko>".to_string()),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(err) => {
            eprintln!("tr1inj_check: {err}");
            ExitCode::from(2)
        }
    }
}
