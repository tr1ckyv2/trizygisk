// SPDX-License-Identifier: GPL-2.0-only

//! `tr1inj_module_check` CLI: verify that a built `.ko` fits the stock GKI KMI.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use tr1inj_check::module_check::{
    DEFAULT_FORBIDDEN_SYMBOLS, VerifyOptions, read_whitelist, verify_module,
};

const USAGE: &str = "usage: tr1inj_module_check --module <ko> --symvers <Module.symvers> \
--whitelist <file-or-dir> --vermagic <expected-vermagic> [--forbid <symbol>]...";

struct Args {
    module: PathBuf,
    symvers: PathBuf,
    whitelist: PathBuf,
    vermagic: String,
    forbidden: BTreeSet<String>,
    help: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut module = None;
    let mut symvers = None;
    let mut whitelist = None;
    let mut vermagic = None;
    let mut forbidden: BTreeSet<String> = DEFAULT_FORBIDDEN_SYMBOLS
        .iter()
        .map(|symbol| (*symbol).to_string())
        .collect();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut next_value = |name: &str| -> Result<String, String> {
            args.next()
                .ok_or_else(|| format!("{name} requires a value\n{USAGE}"))
        };
        match arg.as_str() {
            "--help" | "-h" => {
                return Ok(Args {
                    module: PathBuf::new(),
                    symvers: PathBuf::new(),
                    whitelist: PathBuf::new(),
                    vermagic: String::new(),
                    forbidden,
                    help: true,
                });
            }
            "--module" => module = Some(PathBuf::from(next_value("--module")?)),
            "--symvers" => symvers = Some(PathBuf::from(next_value("--symvers")?)),
            "--whitelist" => whitelist = Some(PathBuf::from(next_value("--whitelist")?)),
            "--vermagic" => vermagic = Some(next_value("--vermagic")?),
            "--forbid" => {
                forbidden.insert(next_value("--forbid")?);
            }
            other => return Err(format!("unknown argument {other}\n{USAGE}")),
        }
    }
    Ok(Args {
        module: module.ok_or_else(|| format!("--module is required\n{USAGE}"))?,
        symvers: symvers.ok_or_else(|| format!("--symvers is required\n{USAGE}"))?,
        whitelist: whitelist.ok_or_else(|| format!("--whitelist is required\n{USAGE}"))?,
        vermagic: vermagic.ok_or_else(|| format!("--vermagic is required\n{USAGE}"))?,
        forbidden,
        help: false,
    })
}

fn print_report(module: &Path, report: &tr1inj_check::module_check::VerifyReport) {
    let status = if report.ok() { "PASS" } else { "FAIL" };
    println!("module: {}", module.display());
    println!("architecture: {}", report.architecture);
    println!("vermagic: {}", report.vermagic);
    println!("license: {}", report.license);
    match report.module_layout_crc {
        Some(crc) => println!("module_layout: 0x{crc:08x}"),
        None => println!("module_layout: missing"),
    }
    println!(
        "imports: {} undefined symbols; Module.symvers={}, KMI whitelist={}",
        report.imports.len(),
        if report
            .errors
            .iter()
            .any(|error| error.contains("Module.symvers"))
        {
            "FAIL"
        } else {
            "OK"
        },
        if report
            .errors
            .iter()
            .any(|error| error.contains("whitelist"))
        {
            "FAIL"
        } else {
            "OK"
        }
    );
    println!("versions: {} entries", report.versions_entries);
    println!(
        "signature: {}",
        if report.signed {
            "present"
        } else {
            "absent (unsigned)"
        }
    );
    for error in &report.errors {
        println!("ERROR: {error}");
    }
    println!("RESULT: {status}");
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("tr1inj_module_check: {error}");
            return ExitCode::from(2);
        }
    };
    if args.help {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let data = match fs::read(&args.module) {
        Ok(data) => data,
        Err(error) => {
            eprintln!(
                "tr1inj_module_check: cannot read {}: {error}",
                args.module.display()
            );
            return ExitCode::from(2);
        }
    };
    let symvers = match fs::read_to_string(&args.symvers) {
        Ok(text) => text,
        Err(error) => {
            eprintln!(
                "tr1inj_module_check: cannot read {}: {error}",
                args.symvers.display()
            );
            return ExitCode::from(2);
        }
    };
    let whitelist = match read_whitelist(&args.whitelist) {
        Ok(symbols) => symbols,
        Err(error) => {
            eprintln!("tr1inj_module_check: {error}");
            return ExitCode::from(2);
        }
    };
    let options = VerifyOptions {
        expected_vermagic: args.vermagic,
        symvers,
        whitelist,
        forbidden: args.forbidden,
    };
    match verify_module(&data, &options) {
        Ok(report) => {
            print_report(&args.module, &report);
            if report.ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => {
            println!("module: {}", args.module.display());
            println!("ERROR: {error}");
            println!("RESULT: FAIL");
            ExitCode::from(1)
        }
    }
}
