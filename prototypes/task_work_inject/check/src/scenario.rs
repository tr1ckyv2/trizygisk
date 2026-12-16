// SPDX-License-Identifier: GPL-2.0-only

//! Scenario orchestration and timing policy for the tr1inj test runner.

use crate::procfs::{
    self, RollupVals, StatVals, compare_rollup_root, map_files_check_dir, map_files_ok,
    num_maps_root_ok, pagemap_root_visible, procmap_query_root_ok, procpaths_root_ok,
    procpaths2_root_ok, read_pagemap_one, read_rollup_file, read_stat_file, read_statm_file,
    read_status_vm_file, stat_equal, statm_root_visible, status_root_visible,
};
use crate::protocol::{
    CHILD_INFO_LEN, ChildInfo, ProtocolError, read_ack, read_child_info, write_cmd_addr,
    write_cmd_release,
};
use crate::runner::{INJECT_MAGIC, read_lost};
use std::ffi::{c_int, c_long};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

const SIGKILL: c_int = 9;
const ESRCH: i32 = 3;
const EBUSY: i32 = 16;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ChildArgs {
    info_fd: c_int,
    cmd_fd: c_int,
    ack_fd: c_int,
    hold_mode: c_int,
    unmap_mode: c_int,
    exec_mode: c_int,
    procpaths_mode: c_int,
    procpaths2_mode: c_int,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ProcmapResult {
    r: c_long,
    err: c_int,
    open_err: c_int,
    start: u64,
    end: u64,
    flags: u64,
}

unsafe extern "C" {
    fn tr1inj_child_main(args: *const ChildArgs) -> c_int;
    fn tr1inj_exec_child();
    fn tr1inj_ioctl_inject(
        fd: c_int,
        pid: u32,
        marker_addr: u64,
        magic: u64,
        addr_out: *mut u64,
        err_out: *mut c_int,
    ) -> c_long;
    fn tr1inj_ioctl_procmap_query(pid: c_int, addr: u64, out: *mut ProcmapResult) -> c_int;
    fn pipe(fds: *mut c_int) -> c_int;
    fn fork() -> c_int;
    fn close(fd: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn __errno_location() -> *mut c_int;
}

macro_rules! rootln {
    ($($arg:tt)*) => {{
        let mut out = std::io::stdout().lock();
        let _ = std::io::Write::write_fmt(&mut out, format_args!($($arg)*));
        let _ = std::io::Write::write_all(&mut out, b"\n");
        let _ = std::io::Write::flush(&mut out);
    }};
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScenarioKind {
    Normal,
    Hold,
    Unmap,
    FailTw,
    Exec,
    ExecRaceStale,
    ExecRaceCb,
    ProcPaths,
    ProcPaths2,
}

impl ScenarioKind {
    pub const ALL: [Self; 9] = [
        Self::Normal,
        Self::Hold,
        Self::Unmap,
        Self::FailTw,
        Self::Exec,
        Self::ExecRaceStale,
        Self::ExecRaceCb,
        Self::ProcPaths,
        Self::ProcPaths2,
    ];

    pub fn from_flag(flag: Option<&str>) -> Self {
        match flag {
            Some("--hold") => Self::Hold,
            Some("--unmap") => Self::Unmap,
            Some("--failtw") => Self::FailTw,
            Some("--exec") => Self::Exec,
            Some("--execrace-stale") => Self::ExecRaceStale,
            Some("--execrace-cb") => Self::ExecRaceCb,
            Some("--procpaths") => Self::ProcPaths,
            Some("--procpaths2") => Self::ProcPaths2,
            _ => Self::Normal,
        }
    }

    pub fn child_modes(self) -> ChildModes {
        match self {
            Self::Normal | Self::FailTw => ChildModes::default(),
            Self::Hold => ChildModes {
                hold: true,
                ..Default::default()
            },
            Self::Unmap => ChildModes {
                unmap: true,
                ..Default::default()
            },
            Self::Exec => ChildModes {
                exec_mode: 1,
                ..Default::default()
            },
            Self::ExecRaceStale | Self::ExecRaceCb => ChildModes {
                exec_mode: 2,
                ..Default::default()
            },
            Self::ProcPaths => ChildModes {
                procpaths: true,
                ..Default::default()
            },
            Self::ProcPaths2 => ChildModes {
                procpaths2: true,
                ..Default::default()
            },
        }
    }

    pub fn wait_mode(self) -> WaitMode {
        match self {
            Self::Normal | Self::ProcPaths | Self::ProcPaths2 => WaitMode::Wait,
            Self::Hold
            | Self::Unmap
            | Self::FailTw
            | Self::Exec
            | Self::ExecRaceStale
            | Self::ExecRaceCb => WaitMode::ReturnEarly,
        }
    }

    pub fn stdout_mode(self) -> StdoutMode {
        StdoutMode::Inherit
    }

    pub fn uses_procpaths2_release(self) -> bool {
        self == Self::ProcPaths2
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChildModes {
    pub hold: bool,
    pub unmap: bool,
    pub exec_mode: i32,
    pub procpaths: bool,
    pub procpaths2: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitMode {
    Wait,
    ReturnEarly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdoutMode {
    Inherit,
}

pub fn format_hide_lost(lost: i32) -> String {
    format!("ROOT hide_lost={lost} lost_ok={}", u8::from(lost == 0))
}

pub fn decode_wait_status(status: i32) -> (bool, i32) {
    if status & 0x7f == 0 {
        (true, (status >> 8) & 0xff)
    } else {
        (false, -1)
    }
}

fn errno() -> i32 {
    unsafe { *__errno_location() }
}

fn close_fd(fd: c_int) {
    if fd >= 0 {
        unsafe {
            close(fd);
        }
    }
}

fn make_pipe() -> Result<[c_int; 2], i32> {
    let mut fds = [-1, -1];
    if unsafe { pipe(fds.as_mut_ptr()) } == 0 {
        Ok(fds)
    } else {
        Err(errno())
    }
}

fn close_pair(pair: [c_int; 2]) {
    close_fd(pair[0]);
    close_fd(pair[1]);
}

struct Child {
    pid: i32,
    info_read: Option<File>,
    cmd_write: Option<File>,
    ack_read: Option<File>,
}

impl Child {
    fn take_info(&mut self) -> Result<ChildInfo, ProtocolError> {
        let Some(mut file) = self.info_read.take() else {
            return Err(ProtocolError::WrongLength {
                expected: CHILD_INFO_LEN,
                actual: 0,
            });
        };
        read_child_info(&mut file)
    }

    fn write_addr(&mut self, addr: u64) -> io::Result<()> {
        let Some(file) = self.cmd_write.as_mut() else {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
        };
        write_cmd_addr(file, addr)
    }

    fn write_release(&mut self) -> io::Result<()> {
        let Some(file) = self.cmd_write.as_mut() else {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
        };
        write_cmd_release(file)
    }

    fn read_ack(&mut self) -> Result<i32, ProtocolError> {
        let Some(file) = self.ack_read.as_mut() else {
            return Err(ProtocolError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "closed",
            )));
        };
        read_ack(file)
    }

    fn drop_cmd_ack(&mut self) {
        self.cmd_write.take();
        self.ack_read.take();
    }

    fn wait_status(&self) -> Result<i32, i32> {
        let mut status = 0;
        let rc = unsafe { waitpid(self.pid, &mut status, 0) };
        if rc < 0 { Err(errno()) } else { Ok(status) }
    }

    fn cleanup(&self) {
        unsafe {
            kill(self.pid, SIGKILL);
            let mut status = 0;
            waitpid(self.pid, &mut status, 0);
        }
    }
}

pub(crate) fn ioctl_inject(fd: RawFd, pid: u32, marker_addr: u64, magic: u64) -> (i64, i32, u64) {
    let mut addr = 0u64;
    let mut err = 0i32;
    let r = unsafe { tr1inj_ioctl_inject(fd, pid, marker_addr, magic, &mut addr, &mut err) };
    (r, err, addr)
}

pub fn exec_child() {
    unsafe {
        tr1inj_exec_child();
    }
}

fn spawn_child(device_fd: RawFd, modes: ChildModes) -> Result<Child, i32> {
    let info = match make_pipe() {
        Ok(pair) => pair,
        Err(code) => {
            rootln!("FAIL pipe errno={code}");
            return Err(1);
        }
    };
    let cmd = match make_pipe() {
        Ok(pair) => pair,
        Err(code) => {
            close_pair(info);
            rootln!("FAIL pipe errno={code}");
            return Err(1);
        }
    };
    let ack = match make_pipe() {
        Ok(pair) => pair,
        Err(code) => {
            close_pair(info);
            close_pair(cmd);
            rootln!("FAIL pipe errno={code}");
            return Err(1);
        }
    };
    let _ = io::stdout().flush();
    let pid = unsafe { fork() };
    if pid < 0 {
        let code = errno();
        close_pair(info);
        close_pair(cmd);
        close_pair(ack);
        rootln!("FAIL fork errno={code}");
        return Err(1);
    }
    if pid == 0 {
        unsafe {
            close(device_fd);
            close(info[0]);
            close(cmd[1]);
            close(ack[0]);
            let args = ChildArgs {
                info_fd: info[1],
                cmd_fd: cmd[0],
                ack_fd: ack[1],
                hold_mode: i32::from(modes.hold),
                unmap_mode: i32::from(modes.unmap),
                exec_mode: modes.exec_mode,
                procpaths_mode: i32::from(modes.procpaths),
                procpaths2_mode: i32::from(modes.procpaths2),
            };
            let rc = tr1inj_child_main(&args);
            _exit(rc);
        }
    }
    close_fd(info[1]);
    close_fd(cmd[0]);
    close_fd(ack[1]);
    Ok(Child {
        pid,
        info_read: Some(unsafe { File::from_raw_fd(info[0]) }),
        cmd_write: Some(unsafe { File::from_raw_fd(cmd[1]) }),
        ack_read: Some(unsafe { File::from_raw_fd(ack[0]) }),
    })
}

fn run_rust_wxcheck(pid: i32, addr: u64) -> i32 {
    match Command::new("/tr1inj_check")
        .arg("maps")
        .arg(pid.to_string())
        .arg(format!("{addr:x}"))
        .status()
    {
        Ok(status) => status.code().unwrap_or(-1),
        Err(_) => -1,
    }
}

fn root_file_report(pid: i32, injected: u64, kind: &str) -> i32 {
    let path = format!("/proc/{pid}/{kind}");
    let Some((present, wx, rx)) = procfs::root_file_check_file(Path::new(&path), injected) else {
        rootln!("ROOT {kind} read failed");
        return -1;
    };
    rootln!(
        "ROOT {kind} injected=0x{injected:x} raw_present={present} wx={wx} rx={rx} hidden={}",
        u8::from(present == 0)
    );
    i32::from(present != 0 && wx == 0 && rx != 0)
}

fn root_numa_report(pid: i32, injected: u64) -> i32 {
    let path = format!("/proc/{pid}/numa_maps");
    let Some(present) = procfs::numa_maps_check_file(Path::new(&path), injected) else {
        return -1;
    };
    rootln!(
        "ROOT numa_maps injected=0x{injected:x} raw_present={} hidden={}",
        i32::from(present),
        i32::from(!present)
    );
    i32::from(present)
}

fn normal_root_checks(pid: i32, injected: u64) -> bool {
    let mut raw_ok = true;
    let maps_ok = root_file_report(pid, injected, "maps") == 1;
    if !maps_ok || root_file_report(pid, injected, "smaps") != 1 {
        rootln!("ROOT raw maps visibility check failed");
        raw_ok = false;
    }
    if root_numa_report(pid, injected) < 0 {
        rootln!("ROOT numa_maps unavailable");
    }
    raw_ok
}

fn fail_cleanup(child: &mut Child) -> i32 {
    child.cleanup();
    1
}

pub fn orchestrate(device_fd: RawFd, kind: ScenarioKind) -> i32 {
    let modes = kind.child_modes();
    let mut child = match spawn_child(device_fd, modes) {
        Ok(child) => child,
        Err(rc) => return rc,
    };
    let info = match child.take_info() {
        Ok(info) => info,
        Err(_) => {
            rootln!("FAIL child info read");
            return fail_cleanup(&mut child);
        }
    };
    let pid = child.pid;
    rootln!(
        "ROOT child pid={} marker_addr=0x{:x}",
        info.pid,
        info.marker_addr
    );

    let mut rb_size = 0u64;
    let mut rb_data = 0u64;
    let mut rb_vmsize = 0u64;
    let mut rb_vmdata = 0u64;
    let mut root_base_rollup = RollupVals::default();
    let mut root_base_stat = StatVals::default();

    if modes.procpaths {
        let statm_path = format!("/proc/{pid}/statm");
        let Some((size, data)) = read_statm_file(Path::new(&statm_path)) else {
            rootln!("FAIL root baseline statm");
            return fail_cleanup(&mut child);
        };
        rb_size = size;
        rb_data = data;
        let status_path = format!("/proc/{pid}/status");
        let Some((vmsize, vmdata)) = read_status_vm_file(Path::new(&status_path)) else {
            rootln!("FAIL root baseline status");
            return fail_cleanup(&mut child);
        };
        rb_vmsize = vmsize;
        rb_vmdata = vmdata;
    }
    if modes.procpaths2 {
        let rollup_path = format!("/proc/{pid}/smaps_rollup");
        let Some(vals) = read_rollup_file(Path::new(&rollup_path)) else {
            rootln!("FAIL root baseline smaps_rollup");
            return fail_cleanup(&mut child);
        };
        root_base_rollup = vals;
        let stat_path = format!("/proc/{pid}/stat");
        let Some(vals) = read_stat_file(Path::new(&stat_path)) else {
            rootln!("FAIL root baseline stat");
            return fail_cleanup(&mut child);
        };
        root_base_stat = vals;
    }

    let (r, err, injected_addr) = ioctl_inject(device_fd, info.pid, info.marker_addr, INJECT_MAGIC);
    rootln!("ROOT ioctl r={r} errno={err} injected=0x{injected_addr:x}");

    if kind == ScenarioKind::ExecRaceStale {
        let maps_path = format!("/proc/{pid}/maps");
        let rwxp = procfs::maps_stats_file(Path::new(&maps_path))
            .map(|(_, rwxp)| rwxp)
            .unwrap_or(-1);
        let rejected = r != 0 && err == ESRCH;
        rootln!(
            "ROOT execrace-stale r={r} errno={err} rejected={} maps_rwxp={rwxp}",
            u8::from(rejected)
        );
        if r == 0 || err != ESRCH || rwxp != 0 {
            return fail_cleanup(&mut child);
        }
        rootln!("ROOT execrace-stale leaving pid={pid} alive for rmmod");
        return 0;
    }
    if kind == ScenarioKind::ExecRaceCb {
        let maps_path = format!("/proc/{pid}/maps");
        let rwxp = procfs::maps_stats_file(Path::new(&maps_path))
            .map(|(_, rwxp)| rwxp)
            .unwrap_or(-1);
        rootln!("ROOT execrace-cb r={r} errno={err} injected=0x{injected_addr:x} maps_rwxp={rwxp}");
        if r != 0 || rwxp != 0 {
            return fail_cleanup(&mut child);
        }
        rootln!("ROOT execrace-cb leaving pid={pid} alive for rmmod");
        return 0;
    }
    if kind == ScenarioKind::FailTw {
        let maps_path = format!("/proc/{pid}/maps");
        let rwxp = procfs::maps_stats_file(Path::new(&maps_path))
            .map(|(_, rwxp)| rwxp)
            .unwrap_or(-1);
        let rejected = r != 0 && err == ESRCH;
        rootln!(
            "ROOT failtw r={r} errno={err} rejected={} maps_rwxp={rwxp}",
            u8::from(rejected)
        );
        if r == 0 || err != ESRCH || rwxp != 0 {
            return fail_cleanup(&mut child);
        }
        rootln!("ROOT failtw leaving pid={pid} alive for rmmod");
        return 0;
    }
    if r != 0 {
        return fail_cleanup(&mut child);
    }

    let (r2, err2, _) = ioctl_inject(device_fd, info.pid, info.marker_addr, INJECT_MAGIC);
    let rejected2 = r2 != 0 && err2 == EBUSY;
    rootln!(
        "ROOT duplicate r={r2} errno={err2} rejected={}",
        u8::from(rejected2)
    );
    if r2 == 0 || err2 != EBUSY {
        return fail_cleanup(&mut child);
    }

    if modes.procpaths2 {
        let addr = injected_addr;
        let hs = addr;
        let he = hs + 4096;
        if let Err(err) = child.write_addr(addr) {
            let code = err.raw_os_error().unwrap_or(-1);
            rootln!("FAIL procpaths2 addr write errno={code}");
            return fail_cleanup(&mut child);
        }
        let child_rc = match child.read_ack() {
            Ok(ack) => ack,
            Err(_) => {
                rootln!("FAIL procpaths2 ack read");
                return fail_cleanup(&mut child);
            }
        };
        let wx_rc = run_rust_wxcheck(pid, hs);
        let rollup_path = format!("/proc/{pid}/smaps_rollup");
        let Some(root_after_rollup) = read_rollup_file(Path::new(&rollup_path)) else {
            rootln!("FAIL root smaps_rollup read");
            return fail_cleanup(&mut child);
        };
        let stat_path = format!("/proc/{pid}/stat");
        let Some(root_after_stat) = read_stat_file(Path::new(&stat_path)) else {
            rootln!("FAIL root stat read");
            return fail_cleanup(&mut child);
        };
        let map_files_path = format!("/proc/{pid}/map_files");
        let mf = map_files_check_dir(Path::new(&map_files_path), hs, he);
        let pagemap_path = format!("/proc/{pid}/pagemap");
        let mut pmval = 0u64;
        let pmn = read_pagemap_one(Path::new(&pagemap_path), hs, &mut pmval, 0);
        let numa_path = format!("/proc/{pid}/numa_maps");
        let numa_present = procfs::numa_maps_check_file(Path::new(&numa_path), hs);
        let numa_avail = i32::from(numa_present.is_some());
        let numa_present = numa_present.unwrap_or(false);
        if child.write_release().is_err() {
            rootln!("FAIL procpaths2 release write");
            return fail_cleanup(&mut child);
        }
        child.drop_cmd_ack();
        let rcmp = compare_rollup_root(&root_base_rollup, &root_after_rollup);
        let raw_r = rcmp.ok;
        let raw_stat = i32::from(stat_equal(&root_base_stat, &root_after_stat));
        let raw_pm = i32::from(pagemap_root_visible(pmn, pmval));
        rootln!(
            "ROOT procpaths2 rollup rss_delta={} pss_delta={} private_clean_delta={} referenced_delta={} shared_clean_delta={} private_dirty_delta={} raw_visible={raw_r}",
            rcmp.rss_delta,
            rcmp.pss_delta,
            rcmp.private_clean_delta,
            rcmp.referenced_delta,
            rcmp.shared_clean_delta,
            rcmp.private_dirty_delta
        );
        rootln!(
            "ROOT procpaths2 stat startstack=0x{:x} kstkesp=0x{:x} kstkeip=0x{:x} raw_visible={raw_stat}",
            root_after_stat.v[2],
            root_after_stat.v[3],
            root_after_stat.v[4]
        );
        rootln!(
            "ROOT procpaths2 map_files count={} hidden_entry={} lookup_rc={} lookup_errno={} raw_note=special_mapping_no_vm_file",
            mf.count,
            mf.has_hidden,
            mf.lookup_rc,
            mf.lookup_errno
        );
        rootln!("ROOT procpaths2 pagemap n={pmn} entry=0x{pmval:x} raw_visible={raw_pm}");
        rootln!(
            "ROOT procpaths2 numa_maps avail={numa_avail} raw_present={}",
            i32::from(numa_present)
        );
        rootln!(
            "ROOT procpaths2 rust_wx rc={wx_rc} ok={}",
            i32::from(wx_rc == 0)
        );
        let lost = read_lost();
        rootln!("{}", format_hide_lost(lost));
        let status = match child.wait_status() {
            Ok(status) => status,
            Err(code) => {
                rootln!("FAIL waitpid errno={code}");
                return 1;
            }
        };
        let (exited, code) = decode_wait_status(status);
        rootln!(
            "ROOT procpaths2 child_rc={child_rc} exited={} code={code}",
            i32::from(exited)
        );
        let mf_ok = map_files_ok(mf.has_hidden, mf.lookup_rc, mf.lookup_errno);
        let numa_ok = num_maps_root_ok(numa_avail, i32::from(numa_present));
        let ok_ret = procpaths2_root_ok(
            child_rc,
            exited,
            code,
            raw_r != 0,
            raw_stat != 0,
            raw_pm != 0,
            mf_ok,
            numa_ok,
            wx_rc,
        );
        let mut rc = if ok_ret { 0 } else { 1 };
        if lost != 0 && rc == 0 {
            rc = 1;
        }
        return rc;
    }

    if modes.procpaths {
        let addr = injected_addr;
        if let Err(err) = child.write_addr(addr) {
            let code = err.raw_os_error().unwrap_or(-1);
            rootln!("FAIL procpaths addr write errno={code}");
            return fail_cleanup(&mut child);
        }
        let statm_path = format!("/proc/{pid}/statm");
        let mut asize = 0u64;
        let mut adata = 0u64;
        if let Some((size, data)) = read_statm_file(Path::new(&statm_path)) {
            asize = size;
            adata = data;
        }
        let status_path = format!("/proc/{pid}/status");
        let mut avmsize = 0u64;
        let mut avmdata = 0u64;
        if let Some((vmsize, vmdata)) = read_status_vm_file(Path::new(&status_path)) {
            avmsize = vmsize;
            avmdata = vmdata;
        }
        let mut q = ProcmapResult::default();
        if unsafe { tr1inj_ioctl_procmap_query(pid, addr, &mut q) } != 0 {
            rootln!("FAIL root procmap_query open errno={}", q.open_err);
            return fail_cleanup(&mut child);
        }
        let qok = procmap_query_root_ok(q.r, q.start, q.end, q.flags, addr);
        let child_rc = match child.read_ack() {
            Ok(ack) => ack,
            Err(_) => {
                rootln!("FAIL procpaths ack read");
                return fail_cleanup(&mut child);
            }
        };
        child.drop_cmd_ack();
        let raw_statm = statm_root_visible(rb_size, rb_data, asize, adata);
        let raw_status = status_root_visible(rb_vmsize, rb_vmdata, avmsize, avmdata);
        rootln!(
            "ROOT statm size_delta={} data_delta={} raw_visible={}",
            asize.wrapping_sub(rb_size) as i64,
            adata.wrapping_sub(rb_data) as i64,
            i32::from(raw_statm)
        );
        rootln!(
            "ROOT status VmSize_delta={} VmData_delta={} raw_visible={}",
            avmsize.wrapping_sub(rb_vmsize) as i64,
            avmdata.wrapping_sub(rb_vmdata) as i64,
            i32::from(raw_status)
        );
        rootln!(
            "ROOT procmap_query r={} errno={} start=0x{:x} end=0x{:x} flags=0x{:x} raw_visible={}",
            q.r,
            q.err,
            q.start,
            q.end,
            q.flags,
            i32::from(qok)
        );
        let lost = read_lost();
        rootln!("{}", format_hide_lost(lost));
        let status = match child.wait_status() {
            Ok(status) => status,
            Err(code) => {
                rootln!("FAIL waitpid errno={code}");
                return 1;
            }
        };
        let (exited, code) = decode_wait_status(status);
        rootln!(
            "ROOT procpaths child_rc={child_rc} exited={} code={code}",
            i32::from(exited)
        );
        let ok_ret = procpaths_root_ok(
            rb_size, rb_data, asize, adata, rb_vmsize, rb_vmdata, avmsize, avmdata, qok,
        );
        let mut rc = if ok_ret { 0 } else { 1 };
        if lost != 0 && rc == 0 {
            rc = 1;
        }
        return rc;
    }

    thread::sleep(Duration::from_millis(100));
    let raw_ok = normal_root_checks(pid, injected_addr);

    match kind {
        ScenarioKind::Exec => {
            thread::sleep(Duration::from_millis(500));
            rootln!("ROOT exec leaving pid={pid} alive for rmmod");
            0
        }
        ScenarioKind::Unmap => {
            if let Err(err) = child.write_addr(injected_addr) {
                let code = err.raw_os_error().unwrap_or(-1);
                rootln!("FAIL unmap addr write errno={code}");
                return fail_cleanup(&mut child);
            }
            let rc = match child.read_ack() {
                Ok(rc) => rc,
                Err(_) => {
                    rootln!("FAIL unmap ack read");
                    return fail_cleanup(&mut child);
                }
            };
            child.drop_cmd_ack();
            rootln!(
                "ROOT unmap ack pid={pid} addr=0x{injected_addr:x} rc={rc} leaving alive for rmmod"
            );
            if rc == 0 { 0 } else { 1 }
        }
        ScenarioKind::Hold => {
            rootln!("ROOT hold leaving pid={pid} alive for rmmod");
            0
        }
        _ => {
            let status = match child.wait_status() {
                Ok(status) => status,
                Err(code) => {
                    rootln!("FAIL waitpid errno={code}");
                    return 1;
                }
            };
            let (exited, code) = decode_wait_status(status);
            rootln!(
                "ROOT child status={status} exited={} code={code}",
                i32::from(exited)
            );
            if raw_ok && exited && code == 0 { 0 } else { 1 }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_mapping_matches_old_worker_modes() {
        let normal = ScenarioKind::from_flag(None);
        assert_eq!(normal, ScenarioKind::Normal);
        assert_eq!(
            ScenarioKind::from_flag(Some("--unknown")),
            ScenarioKind::Normal
        );
        assert_eq!(normal.child_modes(), ChildModes::default());

        let hold = ScenarioKind::from_flag(Some("--hold"));
        assert_eq!(
            hold.child_modes(),
            ChildModes {
                hold: true,
                ..Default::default()
            }
        );
        let unmap = ScenarioKind::from_flag(Some("--unmap"));
        assert_eq!(
            unmap.child_modes(),
            ChildModes {
                unmap: true,
                ..Default::default()
            }
        );
        let exec = ScenarioKind::from_flag(Some("--exec"));
        assert_eq!(
            exec.child_modes(),
            ChildModes {
                exec_mode: 1,
                ..Default::default()
            }
        );
        for flag in ["--execrace-stale", "--execrace-cb"] {
            let race = ScenarioKind::from_flag(Some(flag));
            assert_eq!(
                race.child_modes(),
                ChildModes {
                    exec_mode: 2,
                    ..Default::default()
                }
            );
        }
        let failtw = ScenarioKind::from_flag(Some("--failtw"));
        assert_eq!(failtw.child_modes(), ChildModes::default());
        let procpaths = ScenarioKind::from_flag(Some("--procpaths"));
        assert_eq!(
            procpaths.child_modes(),
            ChildModes {
                procpaths: true,
                ..Default::default()
            }
        );
        let procpaths2 = ScenarioKind::from_flag(Some("--procpaths2"));
        assert_eq!(
            procpaths2.child_modes(),
            ChildModes {
                procpaths2: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn wait_policy_keeps_hold_and_other_async_scenarios_early() {
        for kind in ScenarioKind::ALL {
            let expected = matches!(
                kind,
                ScenarioKind::Normal | ScenarioKind::ProcPaths | ScenarioKind::ProcPaths2
            );
            assert_eq!(
                kind.wait_mode(),
                if expected {
                    WaitMode::Wait
                } else {
                    WaitMode::ReturnEarly
                },
                "{kind:?}"
            );
        }
        // --hold must return before the suite's rmmod_while_alive step.
        assert_eq!(ScenarioKind::Hold.wait_mode(), WaitMode::ReturnEarly);
    }

    #[test]
    fn stdout_is_inherited_for_hold_unmap_and_all_scenarios() {
        for kind in ScenarioKind::ALL {
            assert_eq!(kind.stdout_mode(), StdoutMode::Inherit, "{kind:?}");
        }
        assert_eq!(ScenarioKind::Hold.stdout_mode(), StdoutMode::Inherit);
        assert_eq!(ScenarioKind::Unmap.stdout_mode(), StdoutMode::Inherit);
        assert_eq!(ScenarioKind::ProcPaths.stdout_mode(), StdoutMode::Inherit);
        assert_eq!(ScenarioKind::ProcPaths2.stdout_mode(), StdoutMode::Inherit);
    }

    #[test]
    fn only_procpaths2_uses_the_release_byte() {
        for kind in ScenarioKind::ALL {
            assert_eq!(
                kind.uses_procpaths2_release(),
                kind == ScenarioKind::ProcPaths2,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn hide_lost_line_keeps_old_format() {
        assert_eq!(format_hide_lost(0), "ROOT hide_lost=0 lost_ok=1");
        assert_eq!(format_hide_lost(2), "ROOT hide_lost=2 lost_ok=0");
    }

    #[test]
    fn wait_status_decode_matches_c_macros() {
        assert_eq!(decode_wait_status(0), (true, 0));
        assert_eq!(decode_wait_status(0x0100), (true, 1));
        assert_eq!(decode_wait_status(9), (false, -1));
        assert_eq!(decode_wait_status(0x008b), (false, -1));
    }

    #[test]
    fn c_abi_layouts_match_c_headers() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<ChildArgs>(), 32);
        assert_eq!(offset_of!(ChildArgs, info_fd), 0);
        assert_eq!(offset_of!(ChildArgs, procpaths2_mode), 28);
        assert_eq!(size_of::<ProcmapResult>(), 40);
        assert_eq!(offset_of!(ProcmapResult, start), 16);
        assert_eq!(offset_of!(ProcmapResult, flags), 32);
    }
}
