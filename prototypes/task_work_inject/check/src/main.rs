// SPDX-License-Identifier: GPL-2.0-only

//! `tr1inj_check` CLI: W^X permission check and production module audit.

use std::env;
use std::process::ExitCode;

use tr1inj_check::{check_maps, check_module, describe_layout};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("maps") if args.len() == 4 => u64::from_str_radix(&args[3], 16)
            .map_err(|e| format!("bad address {}: {e}", args[3]))
            .and_then(|addr| check_maps(&args[2], addr)),
        Some("module") if args.len() == 3 => check_module(&args[2]),
        Some("layout") if args.len() == 3 => describe_layout(&args[2]),
        _ => {
            Err("usage: tr1inj_check maps <pid> <hexaddr> | module <ko> | layout <ko>".to_string())
        }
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
