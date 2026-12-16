// SPDX-License-Identifier: GPL-2.0-only

//! Target child scenario body moved from the C worker.

use crate::ioctl::ioctl_procmap_query;
use crate::procfs::{
    MapFilesResult, RollupVals, StatVals, compare_rollup_child, dump_maps_stdout,
    file_line_count_file, map_files_check_dir, map_files_ok, maps_after_ok, maps_stats_file,
    mprotect_denied_ok, num_maps_child_ok, numa_maps_check_file, pagemap_child_ok, parse_tracerpid,
    procmap_query_child_ok, procpaths_child_ok, procpaths2_child_ok, read_pagemap_one,
    read_rollup_file, read_stat_file, read_statm_file, read_status_vm_file, stat_child_ok,
};
use crate::protocol::{ChildInfo, read_cmd_addr, read_cmd_release, write_ack, write_child_info};
use crate::sys::{self, FdIo, Timespec};
use std::ffi::{CStr, c_int, c_void};
use std::fmt::Arguments;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAGIC: u64 = crate::runner::INJECT_MAGIC;
const MARKER_POLL_COUNT: usize = 150;
const MARKER_POLL_NANOS: i64 = 20_000_000;
const EXEC_RACE_DELAY_NANOS: i64 = 300_000_000;
const MPROTECT_PROT: c_int = sys::PROT_READ | sys::PROT_WRITE | sys::PROT_EXEC;
const EXEC_CHILD_PATH: &CStr = c"/tr1inj_runner";
const EXEC_CHILD_ARGV0: &CStr = c"tr1inj_runner";
const EXEC_CHILD_ARGV1: &CStr = c"--exec-child";
const PAGE_SIZE: usize = 4096;

#[repr(align(8))]
struct Marker(AtomicU64);

static MARKER: Marker = Marker(AtomicU64::new(0));

impl Marker {
    fn as_ptr(&self) -> *const u64 {
        self.0.as_ptr()
    }

    fn load(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ChildArgs {
    pub info_fd: c_int,
    pub cmd_fd: c_int,
    pub ack_fd: c_int,
    pub hold_mode: c_int,
    pub unmap_mode: c_int,
    pub exec_mode: c_int,
    pub procpaths_mode: c_int,
    pub procpaths2_mode: c_int,
}

unsafe extern "C" {
    fn tr1inj_install_crash_handler(marker: *const u64);
}

fn say_raw(args: Arguments) {
    let text = format!("{args}");
    let _ = sys::write_all(1, text.as_bytes());
}

macro_rules! say {
    ($($arg:tt)*) => {
        say_raw(format_args!($($arg)*))
    };
}

fn current_pid() -> c_int {
    unsafe { sys::getpid() }
}

fn current_uid() -> u32 {
    unsafe { sys::getuid() }
}

fn sleep_nanos(nanos: i64) {
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: nanos,
    };
    unsafe {
        sys::nanosleep(&ts, std::ptr::null_mut());
    }
}

fn exec_child_image() -> i32 {
    let argv = [
        EXEC_CHILD_ARGV0.as_ptr(),
        EXEC_CHILD_ARGV1.as_ptr(),
        std::ptr::null(),
    ];
    unsafe {
        sys::execv(EXEC_CHILD_PATH.as_ptr(), argv.as_ptr());
    }
    sys::errno()
}

pub fn exec_child() {
    say!(
        "CHILD exec-child uid={} alive pid={}\n",
        current_uid(),
        current_pid()
    );
    unsafe {
        sys::sleep(4);
    }
}

fn dump_maps(tag: &str) {
    say!("MAPS {tag} BEGIN\n");
    let rc = dump_maps_stdout();
    if rc != 0 {
        say!("MAPS open errno={rc}\n");
        return;
    }
    say!("MAPS {tag} END\n");
}

fn print_tracerpid() {
    let bytes = match std::fs::read("/proc/self/status") {
        Ok(bytes) => bytes,
        Err(err) => {
            say!(
                "CHILD status open errno={}\n",
                err.raw_os_error().unwrap_or(-1)
            );
            return;
        }
    };
    if bytes.is_empty() {
        say!("CHILD status read failed\n");
        return;
    }
    let text = String::from_utf8_lossy(&bytes);
    match parse_tracerpid(&text) {
        Some(line) => say!("CHILD {line}\n"),
        None => say!("CHILD TracerPid missing\n"),
    }
}

fn numa_line_count() -> i32 {
    let count = file_line_count_file(Path::new("/proc/self/numa_maps")).unwrap_or(-1);
    if count < 0 { 0 } else { count }
}

fn maps_stats(path: &str) -> Option<(i32, i32)> {
    maps_stats_file(Path::new(path))
}

pub(crate) fn run_child(args: ChildArgs) -> i32 {
    let info_fd = args.info_fd;
    let cmd_fd = args.cmd_fd;
    let ack_fd = args.ack_fd;

    let gid_rc = unsafe { sys::setgid(10000) };
    let uid_rc = if gid_rc == 0 {
        unsafe { sys::setuid(10000) }
    } else {
        -1
    };
    if gid_rc != 0 || uid_rc != 0 {
        let err = sys::errno();
        say!("CHILD setuid failed errno={err}\n");
        return 2;
    }
    if args.procpaths2_mode != 0 {
        unsafe {
            sys::prctl(sys::PR_SET_DUMPABLE, 1, 0, 0, 0);
        }
    }
    unsafe {
        tr1inj_install_crash_handler(MARKER.as_ptr());
    }
    if args.procpaths2_mode != 0 {
        // Touch the marker page, poll path, and deeper stack frames before
        // the root snapshots smaps_rollup, so only the injected VMA changes
        // Referenced after the baseline read.
        let _ = std::hint::black_box(MARKER.load());
        sleep_nanos(0);
        let mut stack_warm = [0u8; 16 * 1024];
        for index in (0..stack_warm.len()).step_by(4096) {
            stack_warm[index] = (index & 0xff) as u8;
        }
        let _ = std::hint::black_box(&stack_warm);
    }

    dump_maps("CHILD_BASELINE");
    let Some((base_lines, base_rwxp)) = maps_stats("/proc/self/maps") else {
        say!("CHILD baseline maps failed\n");
        return 2;
    };
    let Some((base_smaps, _base_smaps_rwxp)) = maps_stats("/proc/self/smaps") else {
        say!("CHILD baseline maps failed\n");
        return 2;
    };
    let base_numa = numa_line_count();
    say!(
        "CHILD baseline uid={} marker_addr=0x{:x} lines={} rwxp={} smaps_lines={} numa_lines={}\n",
        current_uid(),
        MARKER.as_ptr() as u64,
        base_lines,
        base_rwxp,
        base_smaps,
        base_numa
    );

    let mut base_statm_size = 0u64;
    let mut base_statm_data = 0u64;
    let mut base_vmsize = 0u64;
    let mut base_vmdata = 0u64;
    if args.procpaths_mode != 0 {
        let Some((size, data)) = read_statm_file(Path::new("/proc/self/statm")) else {
            say!("CHILD procpaths baseline failed\n");
            return 2;
        };
        base_statm_size = size;
        base_statm_data = data;
        let Some((vmsize, vmdata)) = read_status_vm_file(Path::new("/proc/self/status")) else {
            say!("CHILD procpaths baseline failed\n");
            return 2;
        };
        base_vmsize = vmsize;
        base_vmdata = vmdata;
    }
    let mut base_rollup = RollupVals::default();
    let mut base_stat = StatVals::default();
    if args.procpaths2_mode != 0 {
        let Some(rollup) = read_rollup_file(Path::new("/proc/self/smaps_rollup")) else {
            say!("CHILD procpaths2 baseline failed\n");
            return 2;
        };
        base_rollup = rollup;
        let Some(stat) = read_stat_file(Path::new("/proc/self/stat")) else {
            say!("CHILD procpaths2 baseline failed\n");
            return 2;
        };
        base_stat = stat;
    }

    let info = ChildInfo {
        pid: current_pid() as u32,
        reserved: 0,
        marker_addr: MARKER.as_ptr() as u64,
    };
    if write_child_info(&mut FdIo::new(info_fd), info).is_err() {
        say!("CHILD info pipe write failed\n");
        return 2;
    }
    sys::close_fd(info_fd);

    if args.exec_mode == 2 {
        sleep_nanos(EXEC_RACE_DELAY_NANOS);
        say!("CHILD race execing pid={}\n", current_pid());
        let err = exec_child_image();
        say!("CHILD race exec failed errno={err}\n");
        return 8;
    }

    let mut observed = false;
    for _ in 0..MARKER_POLL_COUNT {
        sleep_nanos(MARKER_POLL_NANOS);
        if MARKER.load() == MAGIC {
            observed = true;
            break;
        }
    }
    if !observed {
        say!("CHILD timeout marker=0x{:x}\n", MARKER.load());
        return 3;
    }

    if args.procpaths2_mode != 0 {
        let mut cmd = FdIo::new(cmd_fd);
        let addr = match read_cmd_addr(&mut cmd) {
            Ok(addr) => addr,
            Err(_) => {
                say!("CHILD procpaths2 addr read failed\n");
                return 6;
            }
        };
        let hs = addr;
        let he = hs.wrapping_add(PAGE_SIZE as u64);
        let Some(after_rollup) = read_rollup_file(Path::new("/proc/self/smaps_rollup")) else {
            say!("CHILD procpaths2 read failed\n");
            return 6;
        };
        let Some(after_stat) = read_stat_file(Path::new("/proc/self/stat")) else {
            say!("CHILD procpaths2 read failed\n");
            return 6;
        };
        let pminit = 0xAAAA_AAAA_AAAA_AAAAu64;
        let mut pmval = 0u64;
        sys::set_errno(0);
        let mrc = unsafe { sys::mprotect(hs as *mut c_void, PAGE_SIZE, MPROTECT_PROT) };
        let me = sys::errno();
        let mprotect_ok = mprotect_denied_ok(mrc, me);
        let cmp = compare_rollup_child(&base_rollup, &after_rollup);
        let r_ok = cmp.ok != 0;
        let (in_range, stat_ok) = stat_child_ok(&base_stat, &after_stat, hs, he);
        let in_hidden = i32::from(in_range);
        let mf: MapFilesResult = map_files_check_dir(Path::new("/proc/self/map_files"), hs, he);
        let mf_ok = map_files_ok(mf.has_hidden, mf.lookup_rc, mf.lookup_errno);
        let pmn = read_pagemap_one(Path::new("/proc/self/pagemap"), hs, &mut pmval, pminit);
        let pm_ok = pagemap_child_ok(pmn, pmval, pminit);
        let (numa_avail, numa_hidden) =
            match numa_maps_check_file(Path::new("/proc/self/numa_maps"), hs) {
                Some(present) => (1, i32::from(present)),
                None => (0, 0),
            };
        let numa_ok = num_maps_child_ok(numa_avail, numa_hidden);
        say!(
            "CHILD procpaths2 rollup size_delta={} rss_delta={} pss_delta={} private_clean_delta={} referenced_delta={} shared_clean_delta={} private_dirty_delta={} ok={}\n",
            cmp.size_delta,
            cmp.rss_delta,
            cmp.pss_delta,
            cmp.private_clean_delta,
            cmp.referenced_delta,
            cmp.shared_clean_delta,
            cmp.private_dirty_delta,
            i32::from(r_ok)
        );
        say!(
            "CHILD procpaths2 stat startstack=0x{:x} kstkesp=0x{:x} kstkeip=0x{:x} in_hidden={} ok={}\n",
            base_stat.v[2],
            base_stat.v[3],
            base_stat.v[4],
            in_hidden,
            i32::from(stat_ok)
        );
        say!(
            "CHILD procpaths2 map_files count={} hidden_entry={} lookup_rc={} lookup_errno={} ok={}\n",
            mf.count,
            mf.has_hidden,
            mf.lookup_rc,
            mf.lookup_errno,
            i32::from(mf_ok)
        );
        say!(
            "CHILD procpaths2 pagemap n={} buf_untouched={} ok={}\n",
            pmn,
            i32::from(pmval == pminit),
            i32::from(pm_ok)
        );
        say!(
            "CHILD procpaths2 mprotect_write rc={} errno={} denied={}\n",
            mrc,
            me,
            i32::from(mprotect_ok)
        );
        say!(
            "CHILD procpaths2 numa_maps avail={} hidden_entry={}\n",
            numa_avail,
            numa_hidden
        );
        let res = i32::from(!procpaths2_child_ok(
            r_ok,
            stat_ok,
            mf_ok,
            pm_ok,
            numa_ok,
            mprotect_ok,
        ));
        if write_ack(&mut FdIo::new(ack_fd), res).is_err() {
            say!("CHILD procpaths2 ack write failed\n");
            return 6;
        }
        if read_cmd_release(&mut cmd).is_err() {
            return 6;
        }
        return if res != 0 { 9 } else { 0 };
    }

    if args.procpaths_mode != 0 {
        let mut cmd = FdIo::new(cmd_fd);
        let Some((ssize, sdata)) = read_statm_file(Path::new("/proc/self/statm")) else {
            say!("CHILD procpaths read failed\n");
            return 6;
        };
        let Some((vsize, vdata)) = read_status_vm_file(Path::new("/proc/self/status")) else {
            say!("CHILD procpaths read failed\n");
            return 6;
        };
        let addr = match read_cmd_addr(&mut cmd) {
            Ok(addr) => addr,
            Err(_) => {
                say!("CHILD procpaths addr read failed\n");
                return 6;
            }
        };
        let q = match ioctl_procmap_query(current_pid(), addr) {
            Ok(result) => result,
            Err(open_err) => {
                say!("CHILD procpaths maps open failed errno={open_err}\n");
                return 6;
            }
        };
        let qok = procmap_query_child_ok(q.r, q.err);
        say!(
            "CHILD procpaths statm_size_delta={} statm_data_delta={} status_vmsize_delta={} status_vmdata_delta={}\n",
            ssize.wrapping_sub(base_statm_size) as i64,
            sdata.wrapping_sub(base_statm_data) as i64,
            vsize.wrapping_sub(base_vmsize) as i64,
            vdata.wrapping_sub(base_vmdata) as i64
        );
        say!(
            "CHILD procmap_query r={} errno={} rejected={}\n",
            q.r,
            q.err,
            i32::from(qok)
        );
        let res = i32::from(!procpaths_child_ok(
            base_statm_size,
            base_statm_data,
            ssize,
            sdata,
            base_vmsize,
            base_vmdata,
            vsize,
            vdata,
            qok,
        ));
        if write_ack(&mut FdIo::new(ack_fd), res).is_err() {
            say!("CHILD procpaths ack write failed\n");
            return 6;
        }
        return if res != 0 { 9 } else { 0 };
    }

    say!("CHILD marker observed value=0x{:x}\n", MARKER.load());
    print_tracerpid();
    let after_numa = numa_line_count();
    let Some((after_lines, after_rwxp)) = maps_stats("/proc/self/maps") else {
        say!("CHILD after maps failed\n");
        return 4;
    };
    let Some((after_smaps, after_smaps_rwxp)) = maps_stats("/proc/self/smaps") else {
        say!("CHILD after maps failed\n");
        return 4;
    };
    say!(
        "CHILD after uid={} lines={} rwxp={} delta_lines={} smaps_delta={} numa_delta={}\n",
        current_uid(),
        after_lines,
        after_rwxp,
        after_lines - base_lines,
        after_smaps - base_smaps,
        after_numa - base_numa
    );
    dump_maps("CHILD_AFTER");

    if args.exec_mode != 0 {
        say!("CHILD execing pid={}\n", current_pid());
        let err = exec_child_image();
        say!("CHILD exec failed errno={err}\n");
        return 8;
    }
    if args.unmap_mode != 0 {
        let mut cmd = FdIo::new(cmd_fd);
        let addr = match read_cmd_addr(&mut cmd) {
            Ok(addr) => addr,
            Err(_) => {
                say!("CHILD unmap addr read failed\n");
                return 6;
            }
        };
        sys::set_errno(0);
        let rc = unsafe { sys::munmap(addr as *mut c_void, PAGE_SIZE) };
        let e = sys::errno();
        say!("CHILD munmap addr=0x{:x} rc={} errno={}\n", addr, rc, e);
        if write_ack(&mut FdIo::new(ack_fd), rc).is_err() {
            say!("CHILD unmap ack write failed\n");
            return 6;
        }
        say!("CHILD unmap hold alive pid={}\n", current_pid());
        for _ in 0..4 {
            unsafe {
                sys::sleep(1);
            }
        }
        return if rc == 0 { 0 } else { 7 };
    }
    if args.hold_mode != 0 {
        say!("CHILD hold alive pid={}\n", current_pid());
        for _ in 0..3 {
            unsafe {
                sys::sleep(1);
            }
        }
        return 0;
    }
    unsafe {
        sys::usleep(300_000);
    }
    if maps_after_ok(
        base_lines,
        base_smaps,
        after_lines,
        after_rwxp,
        after_smaps,
        after_smaps_rwxp,
    ) {
        0
    } else {
        5
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_is_aligned_zero_and_uses_c_magic() {
        assert_eq!(MARKER.load(), 0);
        assert_eq!(MARKER.as_ptr() as usize % 8, 0);
        assert_eq!(MAGIC, 0x5452_314a_4e4a_4543);
    }

    #[test]
    fn child_timing_constants_match_old_worker() {
        assert_eq!(MARKER_POLL_COUNT, 150);
        assert_eq!(MARKER_POLL_NANOS, 20_000_000);
        assert_eq!(EXEC_RACE_DELAY_NANOS, 300_000_000);
        assert_eq!(MPROTECT_PROT, 7);
    }

    #[test]
    fn exec_child_strings_match_old_argv_and_path() {
        assert_eq!(EXEC_CHILD_PATH, c"/tr1inj_runner");
        assert_eq!(EXEC_CHILD_ARGV0, c"tr1inj_runner");
        assert_eq!(EXEC_CHILD_ARGV1, c"--exec-child");
    }
}
