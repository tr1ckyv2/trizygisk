// SPDX-License-Identifier: GPL-2.0-only

//! End-to-end smoke test for Tr1Hook on a device.
//!
//! Run as root on a device where `kernel_lkm.ko` is loaded and an app
//! process is available as a test target. The target process must run with
//! an app UID (`>= 10000`) and its `/proc/<pid>/cmdline` argv[0] must be the
//! Android package name (or `package:process`).
//!
//! Example:
//!
//! ```text
//! device_smoke --pid 4242
//! device_smoke --pid 4242 --view-id 7 --generation 1
//! ```
//!
//! The test creates one view root, registers the target, binds it, verifies
//! the binding with lookup, unbinds it twice (checking idempotent cleanup),
//! detaches the target and removes the view. On failure it calls
//! `shutdown(true)` so kernel state created by this run is cleaned up.

use std::env;
use std::fs;
use std::process::ExitCode;

use tr1hook::{
    AppSelector, DeviceTransport, FixedViewStore, LinkerError, ProcfsProbe, Tr1Hook, errno,
};

const DEFAULT_VIEW_ID: u64 = 7;
const DEFAULT_GENERATION: u64 = 1;

struct Options {
    pid: u32,
    view_id: u64,
    generation: u64,
}

fn usage(program: &str) -> String {
    format!(
        "usage: {program} --pid <app-pid> [--view-id <id>] [--generation <n>]\n\
         \n\
         Runs as root against /dev/gki_linker using an existing app process\n\
         (UID >= 10000, argv[0] = package or package:process)."
    )
}

fn parse_options() -> Result<Options, String> {
    let mut args = env::args();
    let program = args.next().unwrap_or_else(|| "device_smoke".to_owned());
    let mut pid: Option<u32> = None;
    let mut view_id = DEFAULT_VIEW_ID;
    let mut generation = DEFAULT_GENERATION;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--pid" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--pid needs a value".to_owned())?;
                pid = Some(
                    value
                        .parse::<u32>()
                        .map_err(|_| format!("invalid pid {value:?}"))?,
                );
            }
            "--view-id" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--view-id needs a value".to_owned())?;
                view_id = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid view id {value:?}"))?;
            }
            "--generation" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--generation needs a value".to_owned())?;
                generation = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid generation {value:?}"))?;
            }
            "-h" | "--help" => return Err(usage(&program)),
            other => return Err(format!("unknown argument {other:?}\n\n{}", usage(&program))),
        }
    }

    let pid = pid.ok_or_else(|| format!("--pid is required\n\n{}", usage(&program)))?;
    if pid <= 1 {
        return Err("target pid must be greater than 1".to_owned());
    }
    if view_id == 0 {
        return Err("view id must be greater than zero".to_owned());
    }
    if generation == 0 {
        return Err("generation must be greater than zero".to_owned());
    }

    Ok(Options {
        pid,
        view_id,
        generation,
    })
}

/// Reads the effective UID from `/proc/<pid>/status`.
fn read_effective_uid(pid: u32) -> Result<u32, String> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|err| format!("read /proc/{pid}/status: {err}"))?;
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("Uid:") else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let _real = fields
            .next()
            .ok_or_else(|| "Uid line is empty".to_owned())?;
        let effective = fields
            .next()
            .ok_or_else(|| "Uid line has no effective UID".to_owned())?;
        return effective
            .parse::<u32>()
            .map_err(|_| format!("invalid effective UID {effective:?}"));
    }
    Err(format!("/proc/{pid}/status has no Uid line"))
}

/// Reads argv[0] from `/proc/<pid>/cmdline` and derives the package label.
fn read_app_label(pid: u32) -> Result<String, String> {
    let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
        .map_err(|err| format!("read /proc/{pid}/cmdline: {err}"))?;
    let first = cmdline.split(|&byte| byte == 0).next().unwrap_or(&[]);
    if first.is_empty() {
        return Err(format!("target {pid} has an empty cmdline argv[0]"));
    }
    let argv0 = core::str::from_utf8(first)
        .map_err(|_| format!("target {pid} argv[0] is not valid UTF-8"))?;

    // Private app processes use "package:process"; the kernel policy keeps
    // the package label without the suffix.
    let label = argv0.split_once(':').map_or(argv0, |(base, _)| base);
    if label.is_empty() {
        return Err(format!("cannot derive an app label from argv[0] {argv0:?}"));
    }
    Ok(label.to_owned())
}

fn run_lifecycle(
    linker: &mut Tr1Hook<DeviceTransport>,
    options: &Options,
    selector: &AppSelector,
) -> Result<(), LinkerError> {
    println!(
        "[1/7] register view {} generation {}",
        options.view_id, options.generation
    );
    let view = linker.register_view(options.view_id, options.generation)?;
    println!(
        "      root={} dev={} ino={}",
        view.root.display(),
        view.root_dev,
        view.root_ino
    );

    println!("[2/7] register target pid {}", options.pid);
    let target = linker.register_target(options.pid, selector, options.view_id)?;
    println!(
        "      uid={} start_time={} app={}",
        target.uid, target.start_time, target.app_id
    );

    println!("[3/7] bind target");
    let binding = linker.bind(&target)?;
    println!(
        "      binding_id={} linker_pid={} view_generation={}",
        binding.binding_id, binding.linker_pid, binding.view_generation
    );

    println!("[4/7] lookup bound target");
    let status = linker.lookup(options.pid)?;
    let active = status
        .binding
        .as_ref()
        .ok_or_else(|| LinkerError::Protocol("lookup after bind returned no binding".to_owned()))?;
    if active.binding_id != binding.binding_id {
        return Err(LinkerError::Protocol(format!(
            "lookup returned binding {} after bind returned {}",
            active.binding_id, binding.binding_id
        )));
    }
    if status.view_generation != options.generation {
        return Err(LinkerError::Protocol(format!(
            "lookup returned generation {}; expected {}",
            status.view_generation, options.generation
        )));
    }
    println!("      binding verified");

    println!("[5/7] unbind target twice (idempotent cleanup)");
    linker.unbind(&binding)?;
    linker.unbind(&binding)?;
    let status = linker.lookup(options.pid)?;
    if status.binding.is_some() {
        return Err(LinkerError::Protocol(
            "lookup after unbind still reports an active binding".to_owned(),
        ));
    }
    println!("      unbound");

    println!("[6/7] detach target");
    linker.detach_target(&target)?;
    match linker.lookup(options.pid) {
        Err(err) if err.errno() == Some(errno::ENOENT) => {}
        Err(err) => return Err(err),
        Ok(_) => {
            return Err(LinkerError::Protocol(
                "lookup after detach still returned target state".to_owned(),
            ));
        }
    }
    println!("      detached");

    println!(
        "[7/7] remove view {} generation {}",
        options.view_id, options.generation
    );
    linker.remove_view(options.view_id, Some(options.generation), false)?;
    println!("      view removed");
    Ok(())
}

fn main() -> ExitCode {
    let options = match parse_options() {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };

    let uid = match read_effective_uid(options.pid) {
        Ok(uid) => uid,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };
    let app_label = match read_app_label(options.pid) {
        Ok(label) => label,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };
    let selector = match AppSelector::new(app_label.clone(), uid) {
        Ok(selector) => selector,
        Err(err) => {
            eprintln!("error: target is not a valid app target: {err}");
            return ExitCode::from(1);
        }
    };

    println!(
        "target pid={} uid={} app={} (device smoke test)",
        options.pid, uid, app_label
    );

    // The default concrete types are pinned here so the lifecycle function
    // stays small and the binary uses the real ioctl, procfs and view store.
    let mut linker = match Tr1Hook::<_, ProcfsProbe, FixedViewStore>::open_device() {
        Ok(linker) => linker,
        Err(err) => {
            eprintln!("error: open /dev/gki_linker: {err}");
            return ExitCode::from(1);
        }
    };

    let abi = *linker.abi();
    println!(
        "ABI version={} magic={:#x} profile={} targets={} views={}",
        abi.abi_version,
        abi.ioctl_magic,
        String::from_utf8_lossy(&abi.policy_profile).trim_end_matches('\0'),
        abi.max_targets,
        abi.max_views
    );

    match run_lifecycle(&mut linker, &options, &selector) {
        Ok(()) => {
            println!("SMOKE OK");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("SMOKE FAILED: {err}");
            match linker.shutdown(true) {
                Ok(()) => eprintln!("cleanup: shutdown(true) ok"),
                Err(cleanup_err) => eprintln!("cleanup: shutdown(true) failed: {cleanup_err}"),
            }
            ExitCode::from(1)
        }
    }
}
