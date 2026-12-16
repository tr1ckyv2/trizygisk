// SPDX-License-Identifier: GPL-2.0-only

//! `tr1inj_runner`: Rust test orchestrator for the tr1inj prototype.

use std::env;
use std::process::ExitCode;

use tr1inj_check::runner::{run_debug, run_prod_smoke, run_suite};
use tr1inj_check::scenario::exec_child;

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
        _ => {
            eprintln!("usage: tr1inj_runner [suite|prod-smoke|debug]");
            2
        }
    };
    if rc == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(rc.clamp(1, 255) as u8)
    }
}
