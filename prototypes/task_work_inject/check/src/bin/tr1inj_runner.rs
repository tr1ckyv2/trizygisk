// SPDX-License-Identifier: GPL-2.0-only

//! `tr1inj_runner`: Rust test orchestrator for the tr1inj prototype.

use std::env;
use std::process::ExitCode;

use tr1inj_check::child::exec_child;
use tr1inj_check::runner::{run_debug, run_device_smoke, run_prod_smoke, run_suite};

fn main() -> ExitCode {
    let mode = env::args().nth(1).unwrap_or_else(|| "suite".to_string());
    if mode == "--exec-child" {
        exec_child();
        return ExitCode::SUCCESS;
    }
    let rc = match mode.as_str() {
        "suite" => run_suite(),
        "prod-smoke" => run_prod_smoke(),
        "debug" => run_debug(),
        "device-smoke" => run_device_smoke(),
        _ => {
            eprintln!("usage: tr1inj_runner [suite|prod-smoke|debug|device-smoke]");
            2
        }
    };
    if rc == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(rc.clamp(1, 255) as u8)
    }
}
