use std::env;
use std::path::PathBuf;
use std::process::Command;

fn run_tool(mut command: Command, what: &str) {
    let status = command
        .status()
        .unwrap_or_else(|err| panic!("failed to start {what}: {err}"));
    if !status.success() {
        panic!("{what} failed with {status}");
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let project_dir = manifest_dir.parent().unwrap();
    let source = project_dir.join("tr1inj_test.c");
    let proc_header = project_dir.join("tr1inj_proc.h");
    let scenario_header = project_dir.join("tr1inj_scenario.h");

    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed={}", proc_header.display());
    println!("cargo:rerun-if-changed={}", scenario_header.display());
    println!("cargo:rerun-if-env-changed=TR1INJ_SCENARIO_CC");
    println!("cargo:rerun-if-env-changed=TR1INJ_SCENARIO_AR");
    println!("cargo:rerun-if-env-changed=TR1INJ_SCENARIO_CFLAGS");

    let cc = env::var("TR1INJ_SCENARIO_CC").unwrap_or_else(|_| "cc".to_string());
    let ar = env::var("TR1INJ_SCENARIO_AR").unwrap_or_else(|_| "ar".to_string());
    let cflags = env::var("TR1INJ_SCENARIO_CFLAGS").unwrap_or_default();
    let object = out_dir.join("tr1inj_test.o");
    let archive = out_dir.join("libtr1inj_scenario.a");

    let mut compile = Command::new(cc);
    compile
        .args(cflags.split_whitespace())
        .args([
            "-c",
            "-O2",
            "-fPIC",
            "-std=gnu11",
            "-Wall",
            "-Wextra",
            "-Wno-unused-parameter",
            "-I",
        ])
        .arg(project_dir)
        .arg("-o")
        .arg(&object)
        .arg(&source);
    run_tool(compile, "C scenario compile");

    let mut archive_cmd = Command::new(ar);
    archive_cmd.arg("crs").arg(&archive).arg(&object);
    run_tool(archive_cmd, "C scenario archive");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=tr1inj_scenario");
}
