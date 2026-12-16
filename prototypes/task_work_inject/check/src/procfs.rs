// SPDX-License-Identifier: GPL-2.0-only

//! `/proc` parsers and validation helpers moved from the C worker.
//!
//! The C scenario worker calls the `extern "C"` wrappers at the bottom of
//! this module. Pure parser and comparison functions stay public for host
//! unit tests with sample `/proc` text.

// The `tr1inj_*` C ABI entry points are internal helper calls whose pointer
// and layout contracts are mirrored by `tr1inj_proc.h` and its static asserts.
#![allow(clippy::missing_safety_doc)]

use std::ffi::{CStr, c_char, c_int, c_long};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const STAT_FIELD_COUNT: usize = 12;
pub const STAT_FIELDS: [usize; STAT_FIELD_COUNT] = [26, 27, 28, 29, 30, 45, 46, 47, 48, 49, 50, 51];

const PAGE_KB: u64 = 4096 / 1024;
const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const PROCMAP_VMA_READABLE: u64 = 0x01;
const PROCMAP_VMA_WRITABLE: u64 = 0x02;
const PROCMAP_VMA_EXECUTABLE: u64 = 0x04;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RollupVals {
    pub size: u64,
    pub rss: u64,
    pub pss: u64,
    pub pss_dirty: u64,
    pub shared_clean: u64,
    pub shared_dirty: u64,
    pub private_clean: u64,
    pub private_dirty: u64,
    pub referenced: u64,
    pub has_size: i32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StatVals {
    pub v: [u64; STAT_FIELD_COUNT],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RollupCompare {
    pub size_delta: i64,
    pub rss_delta: i64,
    pub pss_delta: i64,
    pub private_clean_delta: i64,
    pub referenced_delta: i64,
    pub shared_clean_delta: i64,
    pub private_dirty_delta: i64,
    pub ok: i32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MapFilesResult {
    pub count: i32,
    pub has_hidden: i32,
    pub lookup_rc: i32,
    pub lookup_errno: i32,
}

fn read_proc_text(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    if bytes.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn field_value(line: &str, prefix: &str) -> u64 {
    line.strip_prefix(prefix)
        .unwrap_or("")
        .split_whitespace()
        .next()
        .unwrap_or("0")
        .parse()
        .unwrap_or(0)
}

fn parse_map_line(line: &str) -> Option<(u64, u64, &str)> {
    let mut fields = line.split_whitespace();
    let range = fields.next()?;
    let perms = fields.next()?;
    let (start, end) = range.split_once('-')?;
    let start = u64::from_str_radix(start, 16).ok()?;
    let end = u64::from_str_radix(end, 16).ok()?;
    Some((start, end, perms))
}

pub fn read_statm_file(path: &Path) -> Option<(u64, u64)> {
    read_proc_text(path).and_then(|text| parse_statm(&text))
}

pub fn read_status_vm_file(path: &Path) -> Option<(u64, u64)> {
    read_proc_text(path).and_then(|text| parse_status_vm(&text))
}

pub fn read_rollup_file(path: &Path) -> Option<RollupVals> {
    read_proc_text(path).and_then(|text| parse_rollup(&text))
}

pub fn read_stat_file(path: &Path) -> Option<StatVals> {
    read_proc_text(path).and_then(|text| parse_stat_selected(&text))
}

pub fn maps_stats_file(path: &Path) -> Option<(i32, i32)> {
    read_proc_text(path).map(|text| maps_stats(&text))
}

pub fn file_line_count_file(path: &Path) -> Option<i32> {
    read_proc_text(path).map(|text| file_line_count(&text))
}

pub fn numa_maps_check_file(path: &Path, addr: u64) -> Option<bool> {
    read_proc_text(path).map(|text| num_maps_present(&text, addr))
}

pub fn root_file_check_file(path: &Path, injected: u64) -> Option<(i32, i32, i32)> {
    read_proc_text(path).map(|text| root_map_check_text(&text, injected))
}

pub fn parse_statm(text: &str) -> Option<(u64, u64)> {
    let mut tokens = text.split_whitespace();
    let mut vals = [0u64; 7];
    for value in &mut vals {
        *value = tokens.next()?.parse().ok()?;
    }
    Some((vals[0], vals[5]))
}

pub fn parse_status_vm(text: &str) -> Option<(u64, u64)> {
    let mut vmsize = None;
    let mut vmdata = None;
    for line in text.lines() {
        if line.starts_with("VmSize:") {
            vmsize = Some(field_value(line, "VmSize:"));
        } else if line.starts_with("VmData:") {
            vmdata = Some(field_value(line, "VmData:"));
        }
    }
    Some((vmsize?, vmdata?))
}

pub fn parse_tracerpid(text: &str) -> Option<&str> {
    text.lines()
        .find(|line| line.starts_with("TracerPid:"))
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
}

pub fn parse_rollup(text: &str) -> Option<RollupVals> {
    let mut vals = RollupVals::default();
    let mut seen = 0;
    for line in text.lines() {
        if line.starts_with("Size:") {
            vals.size = field_value(line, "Size:");
            vals.has_size = 1;
        } else if line.starts_with("Rss:") {
            vals.rss = field_value(line, "Rss:");
            seen |= 1;
        } else if line.starts_with("Pss_Dirty:") {
            vals.pss_dirty = field_value(line, "Pss_Dirty:");
        } else if line.starts_with("Pss:") {
            vals.pss = field_value(line, "Pss:");
            seen |= 2;
        } else if line.starts_with("Shared_Clean:") {
            vals.shared_clean = field_value(line, "Shared_Clean:");
        } else if line.starts_with("Shared_Dirty:") {
            vals.shared_dirty = field_value(line, "Shared_Dirty:");
        } else if line.starts_with("Private_Clean:") {
            vals.private_clean = field_value(line, "Private_Clean:");
        } else if line.starts_with("Private_Dirty:") {
            vals.private_dirty = field_value(line, "Private_Dirty:");
        } else if line.starts_with("Referenced:") {
            vals.referenced = field_value(line, "Referenced:");
            seen |= 4;
        }
    }
    (seen == 7).then_some(vals)
}

pub fn rollup_equal(a: &RollupVals, b: &RollupVals) -> bool {
    a.rss == b.rss && a.private_clean == b.private_clean && a.referenced == b.referenced
}

fn delta(after: u64, base: u64) -> i64 {
    after.wrapping_sub(base) as i64
}

fn rollup_compare(base: &RollupVals, after: &RollupVals, ok: bool) -> RollupCompare {
    RollupCompare {
        size_delta: delta(after.size, base.size),
        rss_delta: delta(after.rss, base.rss),
        pss_delta: delta(after.pss, base.pss),
        private_clean_delta: delta(after.private_clean, base.private_clean),
        referenced_delta: delta(after.referenced, base.referenced),
        shared_clean_delta: delta(after.shared_clean, base.shared_clean),
        private_dirty_delta: delta(after.private_dirty, base.private_dirty),
        ok: i32::from(ok),
    }
}

pub fn compare_rollup_child(base: &RollupVals, after: &RollupVals) -> RollupCompare {
    rollup_compare(base, after, rollup_equal(base, after))
}

pub fn compare_rollup_root(base: &RollupVals, after: &RollupVals) -> RollupCompare {
    // The leaked private clean executable VMA must change Rss, Private_Clean
    // and Referenced by one page. PSS and dirty/shared counters can drift from
    // unrelated child activity while it waits on the command pipe.
    let expected = |after: u64, base: u64, value: u64| after.wrapping_sub(base) == value;
    let ok = expected(after.rss, base.rss, 4)
        && expected(after.private_clean, base.private_clean, 4)
        && expected(after.referenced, base.referenced, 4);
    rollup_compare(base, after, ok)
}

pub fn parse_stat_selected(text: &str) -> Option<StatVals> {
    let rp = text.rfind(')')?;
    let mut vals = StatVals::default();
    let mut got = 0;
    for (offset, token) in text[rp + 1..]
        .split([' ', '\n'])
        .filter(|token| !token.is_empty())
        .enumerate()
    {
        let field = 3 + offset;
        if let Some(idx) = STAT_FIELDS.iter().position(|&wanted| wanted == field) {
            vals.v[idx] = token.parse().unwrap_or(0);
            got += 1;
        }
    }
    (got == STAT_FIELD_COUNT).then_some(vals)
}

pub fn stat_equal(a: &StatVals, b: &StatVals) -> bool {
    a.v == b.v
}

pub fn stat_any_in_range(s: &StatVals, hs: u64, he: u64) -> bool {
    s.v.iter().any(|&value| value >= hs && value < he)
}

pub fn stat_child_ok(base: &StatVals, after: &StatVals, hs: u64, he: u64) -> (bool, bool) {
    let in_range = stat_any_in_range(after, hs, he);
    (in_range, stat_equal(base, after) && !in_range)
}

pub fn maps_stats(text: &str) -> (i32, i32) {
    let mut lines = 0;
    let mut rwxp = 0;
    for line in text.split('\n') {
        if line.is_empty() || !line.contains('-') {
            continue;
        }
        lines += 1;
        if let Some((_, _, perms)) = parse_map_line(line)
            && perms.contains('w')
            && perms.contains('x')
        {
            rwxp += 1;
        }
    }
    (lines, rwxp)
}

pub fn file_line_count(text: &str) -> i32 {
    text.bytes().filter(|&byte| byte == b'\n').count() as i32
}

pub fn root_map_check_text(text: &str, injected: u64) -> (i32, i32, i32) {
    let mut present = 0;
    let mut wx = 0;
    let mut rx = 0;
    for line in text.lines() {
        let Some((start, _, perms)) = parse_map_line(line) else {
            continue;
        };
        if start != injected {
            continue;
        }
        present = 1;
        let w = perms.contains('w');
        let x = perms.contains('x');
        let r = perms.contains('r');
        if w && x {
            wx += 1;
        }
        if r && x && !w {
            rx += 1;
        }
    }
    (present, wx, rx)
}

pub fn num_maps_present(text: &str, addr: u64) -> bool {
    text.lines().any(|line| {
        line.split_whitespace()
            .next()
            .and_then(|token| u64::from_str_radix(token, 16).ok())
            == Some(addr)
    })
}

pub fn map_files_check_dir(dir: &Path, hs: u64, he: u64) -> MapFilesResult {
    let mut result = MapFilesResult::default();
    let name = format!("{hs:x}-{he:x}");
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name_text = file_name.to_string_lossy();
            if name_text == "." || name_text == ".." {
                continue;
            }
            result.count += 1;
            if name_text == name {
                result.has_hidden = 1;
            }
        }
    }
    match fs::symlink_metadata(dir.join(&name)) {
        Ok(_) => {
            result.lookup_rc = 0;
            result.lookup_errno = 0;
        }
        Err(err) => {
            result.lookup_rc = -1;
            result.lookup_errno = err.raw_os_error().unwrap_or(-1);
        }
    }
    result
}

pub fn read_pagemap_one(path: &Path, addr: u64, val: &mut u64, fill: u64) -> isize {
    let Ok(mut file) = File::open(path) else {
        return -1;
    };
    *val = fill;
    let offset = (addr >> 12).wrapping_mul(8);
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return -1;
    }
    let mut read_buf = [0u8; 8];
    let n = match file.read(&mut read_buf) {
        Ok(n) => n,
        Err(_) => return -1,
    };
    let mut bytes = fill.to_ne_bytes();
    bytes[..n].copy_from_slice(&read_buf[..n]);
    *val = u64::from_ne_bytes(bytes);
    n as isize
}

pub fn procmap_flags_ok(flags: u64) -> bool {
    flags & (PROCMAP_VMA_READABLE | PROCMAP_VMA_WRITABLE | PROCMAP_VMA_EXECUTABLE)
        == (PROCMAP_VMA_READABLE | PROCMAP_VMA_EXECUTABLE)
}

pub fn procmap_query_root_ok(qr: i64, start: u64, end: u64, flags: u64, addr: u64) -> bool {
    qr == 0 && start == addr && end == addr.wrapping_add(4096) && procmap_flags_ok(flags)
}

pub fn procmap_query_child_ok(qr: i64, errno: i32) -> bool {
    qr == -1 && errno == ENOENT
}

pub fn mprotect_denied_ok(rc: i32, errno: i32) -> bool {
    rc == -1 && errno == EACCES
}

pub fn map_files_ok(has_hidden: i32, lookup_rc: i32, lookup_errno: i32) -> bool {
    has_hidden == 0 && lookup_rc == -1 && lookup_errno == ENOENT
}

pub fn pagemap_child_ok(n: isize, val: u64, fill: u64) -> bool {
    n == 0 && val == fill
}

pub fn pagemap_root_visible(n: isize, val: u64) -> bool {
    n == 8 && val != 0
}

pub fn num_maps_child_ok(avail: i32, hidden: i32) -> bool {
    !(avail != 0 && hidden != 0)
}

pub fn num_maps_root_ok(avail: i32, present: i32) -> bool {
    avail == 0 || present != 0
}

pub fn maps_after_ok(
    base_lines: i32,
    base_smaps: i32,
    after_lines: i32,
    after_rwxp: i32,
    after_smaps: i32,
    after_smaps_rwxp: i32,
) -> bool {
    after_lines == base_lines
        && after_rwxp == 0
        && after_smaps == base_smaps
        && after_smaps_rwxp == 0
}

pub fn statm_root_visible(base_size: u64, base_data: u64, size: u64, data: u64) -> bool {
    size == base_size.wrapping_add(1) && data == base_data
}

pub fn status_root_visible(base_vmsize: u64, base_vmdata: u64, vmsize: u64, vmdata: u64) -> bool {
    vmsize == base_vmsize.wrapping_add(PAGE_KB) && vmdata == base_vmdata
}

#[allow(clippy::too_many_arguments)]
pub fn procpaths_child_ok(
    base_size: u64,
    base_data: u64,
    size: u64,
    data: u64,
    base_vmsize: u64,
    base_vmdata: u64,
    vmsize: u64,
    vmdata: u64,
    qok: bool,
) -> bool {
    size == base_size && data == base_data && vmsize == base_vmsize && vmdata == base_vmdata && qok
}

#[allow(clippy::too_many_arguments)]
pub fn procpaths_root_ok(
    base_size: u64,
    base_data: u64,
    size: u64,
    data: u64,
    base_vmsize: u64,
    base_vmdata: u64,
    vmsize: u64,
    vmdata: u64,
    qok: bool,
) -> bool {
    statm_root_visible(base_size, base_data, size, data)
        && status_root_visible(base_vmsize, base_vmdata, vmsize, vmdata)
        && qok
}

pub fn procpaths2_child_ok(
    r_ok: bool,
    stat_ok: bool,
    mf_ok: bool,
    pm_ok: bool,
    numa_ok: bool,
    mprotect_ok: bool,
) -> bool {
    r_ok && stat_ok && mf_ok && pm_ok && numa_ok && mprotect_ok
}

#[allow(clippy::too_many_arguments)]
pub fn procpaths2_root_ok(
    child_rc: i32,
    exited: bool,
    code: i32,
    raw_r: bool,
    raw_stat: bool,
    raw_pm: bool,
    mf_ok: bool,
    numa_ok: bool,
    wx_rc: i32,
) -> bool {
    child_rc == 0
        && exited
        && code == 0
        && raw_r
        && raw_stat
        && raw_pm
        && mf_ok
        && numa_ok
        && wx_rc == 0
}

fn c_path(ptr: *const c_char) -> Option<PathBuf> {
    if ptr.is_null() {
        return None;
    }
    let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
    if bytes.is_empty() {
        return None;
    }
    Some(Path::new(std::ffi::OsStr::from_bytes(bytes)).to_path_buf())
}

fn store<T>(ptr: *mut T, value: T) -> bool {
    if ptr.is_null() {
        return false;
    }
    unsafe {
        ptr.write(value);
    }
    true
}

fn read_c_string(ptr: *mut c_char, capacity: usize, text: &str) -> bool {
    if ptr.is_null() || capacity == 0 {
        return false;
    }
    let bytes = text.as_bytes();
    let len = bytes.len().min(capacity - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), len);
        *ptr.add(len) = 0;
    }
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_read_statm(
    path: *const c_char,
    size: *mut u64,
    data: *mut u64,
) -> c_int {
    let Some(path) = c_path(path) else {
        return -1;
    };
    let Some((size_value, data_value)) = read_proc_text(&path).and_then(|text| parse_statm(&text))
    else {
        return -1;
    };
    if !store(size, size_value) || !store(data, data_value) {
        return -1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_read_status_vm(
    path: *const c_char,
    vmsize: *mut u64,
    vmdata: *mut u64,
) -> c_int {
    let Some(path) = c_path(path) else {
        return -1;
    };
    let Some((size, data)) = read_proc_text(&path).and_then(|text| parse_status_vm(&text)) else {
        return -1;
    };
    if !store(vmsize, size) || !store(vmdata, data) {
        return -1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_read_tracerpid(
    path: *const c_char,
    out: *mut c_char,
    capacity: usize,
    present: *mut c_int,
    out_errno: *mut c_int,
) -> c_int {
    let Some(path) = c_path(path) else {
        return -2;
    };
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) => {
            store(out_errno, err.raw_os_error().unwrap_or(-1));
            return -2;
        }
    };
    if bytes.is_empty() {
        return -1;
    }
    let text = String::from_utf8_lossy(&bytes);
    match parse_tracerpid(&text) {
        Some(line) => {
            if !read_c_string(out, capacity, line) || !store(present, 1) {
                return -1;
            }
        }
        None => {
            if !store(present, 0) {
                return -1;
            }
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_dump_maps() -> c_int {
    let bytes = match fs::read("/proc/self/maps") {
        Ok(bytes) => bytes,
        Err(err) => return err.raw_os_error().unwrap_or(-1),
    };
    let mut out = std::io::stdout().lock();
    if out.write_all(&bytes).is_err() || out.flush().is_err() {
        return -1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_read_rollup(path: *const c_char, out: *mut RollupVals) -> c_int {
    let Some(path) = c_path(path) else {
        return -1;
    };
    let Some(vals) = read_proc_text(&path).and_then(|text| parse_rollup(&text)) else {
        return -1;
    };
    if !store(out, vals) {
        return -1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_compare_rollup_child(
    base: *const RollupVals,
    after: *const RollupVals,
    out: *mut RollupCompare,
) -> c_int {
    if base.is_null() || after.is_null() {
        return -1;
    }
    let result = compare_rollup_child(unsafe { &*base }, unsafe { &*after });
    if !store(out, result) {
        return -1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_compare_rollup_root(
    base: *const RollupVals,
    after: *const RollupVals,
    out: *mut RollupCompare,
) -> c_int {
    if base.is_null() || after.is_null() {
        return -1;
    }
    let result = compare_rollup_root(unsafe { &*base }, unsafe { &*after });
    if !store(out, result) {
        return -1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_read_stat(path: *const c_char, out: *mut StatVals) -> c_int {
    let Some(path) = c_path(path) else {
        return -1;
    };
    let Some(vals) = read_proc_text(&path).and_then(|text| parse_stat_selected(&text)) else {
        return -1;
    };
    if !store(out, vals) {
        return -1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_stat_equal(base: *const StatVals, after: *const StatVals) -> c_int {
    if base.is_null() || after.is_null() {
        return 0;
    }
    c_int::from(stat_equal(unsafe { &*base }, unsafe { &*after }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_stat_child_ok(
    base: *const StatVals,
    after: *const StatVals,
    hs: u64,
    he: u64,
    in_range: *mut c_int,
) -> c_int {
    if base.is_null() || after.is_null() {
        return 0;
    }
    let (range, ok) = stat_child_ok(unsafe { &*base }, unsafe { &*after }, hs, he);
    store(in_range, c_int::from(range));
    c_int::from(ok)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_map_files_check(
    dirpath: *const c_char,
    hs: u64,
    he: u64,
    out: *mut MapFilesResult,
) -> c_int {
    let Some(dir) = c_path(dirpath) else {
        return -1;
    };
    let result = map_files_check_dir(&dir, hs, he);
    if !store(out, result) {
        return -1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_read_pagemap_one(
    path: *const c_char,
    addr: u64,
    val: *mut u64,
    fill: u64,
) -> isize {
    let Some(path) = c_path(path) else {
        return -1;
    };
    if val.is_null() {
        return -1;
    }
    let mut current = unsafe { *val };
    let n = read_pagemap_one(&path, addr, &mut current, fill);
    unsafe {
        *val = current;
    }
    n
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_maps_stats(
    path: *const c_char,
    lines: *mut c_int,
    rwxp: *mut c_int,
) -> c_int {
    let Some(path) = c_path(path) else {
        return -1;
    };
    let Some(text) = read_proc_text(&path) else {
        return -1;
    };
    let (line_count, rwxp_count) = maps_stats(&text);
    if !store(lines, line_count) || !store(rwxp, rwxp_count) {
        return -1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_file_line_count(path: *const c_char) -> c_int {
    let Some(path) = c_path(path) else {
        return -1;
    };
    match read_proc_text(&path) {
        Some(text) => file_line_count(&text),
        None => -1,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_numa_maps_check(
    path: *const c_char,
    addr: u64,
    present: *mut c_int,
) -> c_int {
    let Some(path) = c_path(path) else {
        return -1;
    };
    let Some(text) = read_proc_text(&path) else {
        return -1;
    };
    if !store(present, c_int::from(num_maps_present(&text, addr))) {
        return -1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_root_file_check(
    path: *const c_char,
    injected: u64,
    present: *mut c_int,
    wx: *mut c_int,
    rx: *mut c_int,
) -> c_int {
    let Some(path) = c_path(path) else {
        return -1;
    };
    let Some(text) = read_proc_text(&path) else {
        return -1;
    };
    let (present_count, wx_count, rx_count) = root_map_check_text(&text, injected);
    if !store(present, present_count) || !store(wx, wx_count) || !store(rx, rx_count) {
        return -1;
    }
    c_int::from(present_count != 0 && wx_count == 0 && rx_count != 0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_statm_root_visible(
    base_size: u64,
    base_data: u64,
    size: u64,
    data: u64,
) -> c_int {
    c_int::from(statm_root_visible(base_size, base_data, size, data))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_status_root_visible(
    base_vmsize: u64,
    base_vmdata: u64,
    vmsize: u64,
    vmdata: u64,
) -> c_int {
    c_int::from(status_root_visible(
        base_vmsize,
        base_vmdata,
        vmsize,
        vmdata,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_map_files_ok(
    has_hidden: c_int,
    lookup_rc: c_int,
    lookup_errno: c_int,
) -> c_int {
    c_int::from(map_files_ok(has_hidden, lookup_rc, lookup_errno))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_pagemap_child_ok(n: isize, val: u64, fill: u64) -> c_int {
    c_int::from(pagemap_child_ok(n, val, fill))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_pagemap_root_visible(n: isize, val: u64) -> c_int {
    c_int::from(pagemap_root_visible(n, val))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_numa_maps_child_ok(avail: c_int, hidden: c_int) -> c_int {
    c_int::from(num_maps_child_ok(avail, hidden))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_numa_maps_root_ok(avail: c_int, present: c_int) -> c_int {
    c_int::from(num_maps_root_ok(avail, present))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_procmap_query_root_ok(
    qr: c_long,
    start: u64,
    end: u64,
    flags: u64,
    addr: u64,
) -> c_int {
    c_int::from(procmap_query_root_ok(qr, start, end, flags, addr))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_procmap_query_child_ok(qr: c_long, errno: c_int) -> c_int {
    c_int::from(procmap_query_child_ok(qr, errno))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_mprotect_denied_ok(rc: c_int, errno: c_int) -> c_int {
    c_int::from(mprotect_denied_ok(rc, errno))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_maps_after_ok(
    base_lines: c_int,
    base_smaps: c_int,
    after_lines: c_int,
    after_rwxp: c_int,
    after_smaps: c_int,
    after_smaps_rwxp: c_int,
) -> c_int {
    c_int::from(maps_after_ok(
        base_lines,
        base_smaps,
        after_lines,
        after_rwxp,
        after_smaps,
        after_smaps_rwxp,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_procpaths_child_ok(
    base_size: u64,
    base_data: u64,
    size: u64,
    data: u64,
    base_vmsize: u64,
    base_vmdata: u64,
    vmsize: u64,
    vmdata: u64,
    qok: c_int,
) -> c_int {
    c_int::from(procpaths_child_ok(
        base_size,
        base_data,
        size,
        data,
        base_vmsize,
        base_vmdata,
        vmsize,
        vmdata,
        qok != 0,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_procpaths_root_ok(
    base_size: u64,
    base_data: u64,
    size: u64,
    data: u64,
    base_vmsize: u64,
    base_vmdata: u64,
    vmsize: u64,
    vmdata: u64,
    qok: c_int,
) -> c_int {
    c_int::from(procpaths_root_ok(
        base_size,
        base_data,
        size,
        data,
        base_vmsize,
        base_vmdata,
        vmsize,
        vmdata,
        qok != 0,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_procpaths2_child_ok(
    r_ok: c_int,
    stat_ok: c_int,
    mf_ok: c_int,
    pm_ok: c_int,
    numa_ok: c_int,
    mprotect_ok: c_int,
) -> c_int {
    c_int::from(procpaths2_child_ok(
        r_ok != 0,
        stat_ok != 0,
        mf_ok != 0,
        pm_ok != 0,
        numa_ok != 0,
        mprotect_ok != 0,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tr1inj_procpaths2_root_ok(
    child_rc: c_int,
    exited: c_int,
    code: c_int,
    raw_r: c_int,
    raw_stat: c_int,
    raw_pm: c_int,
    mf_ok: c_int,
    numa_ok: c_int,
    wx_rc: c_int,
) -> c_int {
    c_int::from(procpaths2_root_ok(
        child_rc,
        exited != 0,
        code,
        raw_r != 0,
        raw_stat != 0,
        raw_pm != 0,
        mf_ok != 0,
        numa_ok != 0,
        wx_rc,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    const STATM: &str = "100 90 20 5 0 15 0\n";

    const STATUS: &str = "\
Name:\ttr1inj_test
State:\tS (sleeping)
Pid:\t123
VmSize:\t   2048 kB
VmData:\t    512 kB
TracerPid:\t0
";

    const ROLLUP: &str = "\
Size:                4096 kB
Rss:                  100 kB
Pss:                   50 kB
Pss_Dirty:             10 kB
Shared_Clean:          20 kB
Shared_Dirty:           5 kB
Private_Clean:         30 kB
Private_Dirty:         15 kB
Referenced:            80 kB
";

    fn sample_stat() -> (String, [u64; STAT_FIELD_COUNT]) {
        let mut text = String::from("1234 (tr1inj (test))");
        for field in 3..=52usize {
            if field <= 51 {
                if field == 3 {
                    text.push_str(" S");
                } else {
                    text.push(' ');
                    text.push_str(&(field * 10).to_string());
                }
            }
        }
        text.push('\n');
        let mut expected = [0u64; STAT_FIELD_COUNT];
        for (slot, field) in expected.iter_mut().zip(STAT_FIELDS) {
            *slot = (field as u64) * 10;
        }
        (text, expected)
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "tr1inj-procfs-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn statm_uses_size_and_data_fields() {
        assert_eq!(parse_statm(STATM), Some((100, 15)));
        assert_eq!(parse_statm("1 2 3 4 5 6"), None);
        assert_eq!(parse_statm(""), None);
    }

    #[test]
    fn status_vm_and_tracerpid_parse() {
        assert_eq!(parse_status_vm(STATUS), Some((2048, 512)));
        assert_eq!(parse_tracerpid(STATUS), Some("TracerPid:\t0"));
        assert_eq!(parse_status_vm("VmSize:\t1 kB\n"), None);
        assert_eq!(parse_tracerpid("Name:\tx\n"), None);
    }

    #[test]
    fn rollup_parses_all_fields_and_requires_three_basics() {
        let v = parse_rollup(ROLLUP).unwrap();
        assert_eq!(v.size, 4096);
        assert_eq!(v.has_size, 1);
        assert_eq!(v.rss, 100);
        assert_eq!(v.pss, 50);
        assert_eq!(v.pss_dirty, 10);
        assert_eq!(v.shared_clean, 20);
        assert_eq!(v.shared_dirty, 5);
        assert_eq!(v.private_clean, 30);
        assert_eq!(v.private_dirty, 15);
        assert_eq!(v.referenced, 80);
        assert_eq!(parse_rollup("Rss: 1 kB\nPss: 1 kB\n"), None);
        assert_eq!(parse_rollup(""), None);
    }

    #[test]
    fn rollup_child_ignores_unrelated_drift_but_not_hidden_vma_fields() {
        let base = parse_rollup(ROLLUP).unwrap();
        let mut after = base;
        after.pss += 9;
        after.pss_dirty += 2;
        after.shared_clean += 1;
        after.private_dirty += 3;
        assert!(rollup_equal(&base, &after));
        let cmp = compare_rollup_child(&base, &after);
        assert_eq!(cmp.ok, 1);
        assert_eq!(cmp.pss_delta, 9);
        assert_eq!(cmp.private_dirty_delta, 3);
        after.rss += 4;
        assert!(!rollup_equal(&base, &after));
        assert_eq!(compare_rollup_child(&base, &after).ok, 0);
    }

    #[test]
    fn rollup_root_checks_hidden_vma_fields_and_ignores_related_drift() {
        let base = parse_rollup(ROLLUP).unwrap();
        let mut after = base;
        after.rss += 4;
        after.pss += 6;
        after.private_clean += 4;
        after.referenced += 4;
        after.shared_clean += 1;
        after.private_dirty += 4;
        after.pss_dirty += 1;
        let cmp = compare_rollup_root(&base, &after);
        assert_eq!(cmp.ok, 1);
        assert_eq!(cmp.rss_delta, 4);
        assert_eq!(cmp.pss_delta, 6);
        assert_eq!(cmp.private_clean_delta, 4);
        assert_eq!(cmp.referenced_delta, 4);
        assert_eq!(cmp.shared_clean_delta, 1);
        assert_eq!(cmp.private_dirty_delta, 4);
        after.rss += 1;
        assert_eq!(compare_rollup_root(&base, &after).ok, 0);
        after.rss -= 1;
        after.private_clean += 1;
        assert_eq!(compare_rollup_root(&base, &after).ok, 0);
        after.private_clean -= 1;
        after.referenced += 1;
        assert_eq!(compare_rollup_root(&base, &after).ok, 0);
    }

    #[test]
    fn stat_selected_fields_and_range_checks() {
        let (text, expected) = sample_stat();
        let s = parse_stat_selected(&text).unwrap();
        assert_eq!(s.v, expected);
        assert_eq!(s.v[2], 280);
        assert_eq!(s.v[3], 290);
        assert_eq!(s.v[4], 300);
        let mut other = s;
        assert!(stat_equal(&s, &other));
        other.v[11] += 1;
        assert!(!stat_equal(&s, &other));
        assert!(stat_any_in_range(&s, 279, 281));
        assert!(!stat_any_in_range(&s, 281, 289));
        let (in_range, ok) = stat_child_ok(&s, &s, 279, 281);
        assert!(in_range);
        assert!(!ok);
        let (in_range, ok) = stat_child_ok(&s, &s, 281, 289);
        assert!(!in_range);
        assert!(ok);
        assert_eq!(parse_stat_selected("1 (x) S 1 2 3\n"), None);
        assert_eq!(parse_stat_selected("no paren"), None);
    }

    #[test]
    fn maps_stats_counts_lines_and_wx_permissions() {
        let maps = "\
1000000000-1000010000 r-xp 00000000 00:00 0 /hidden
1000010000-1000020000 rwxp 00000000 00:00 0 /wx
1000020000-1000030000 rw-p 00000000 00:00 0 [stack]
";
        assert_eq!(maps_stats(maps), (3, 1));
        let clean = "\
1000000000-1000010000 r-xp 00000000 00:00 0 /hidden
1000010000-1000020000 rw-p 00000000 00:00 0 [stack]
";
        assert_eq!(maps_stats(clean), (2, 0));
    }

    #[test]
    fn root_map_check_reports_present_wx_rx_and_hidden() {
        let text = "\
1000000000-1000010000 r-xp 00000000 00:00 0 /hidden
1000010000-1000020000 rwxp 00000000 00:00 0 /wx
";
        assert_eq!(root_map_check_text(text, 0x1000000000), (1, 0, 1));
        assert_eq!(root_map_check_text(text, 0x1000010000), (1, 1, 0));
        assert_eq!(root_map_check_text(text, 0x1000020000), (0, 0, 0));
        let invalid = "zzzz-1000010000 r-xp 0 0 0\n";
        assert_eq!(root_map_check_text(invalid, 0), (0, 0, 0));
    }

    #[test]
    fn numa_maps_sample_presence_and_line_count() {
        // CONFIG_NUMA is off in the QEMU image; the host parser test keeps
        // the /proc/<pid>/numa_maps boundary covered.
        let numa = "\
1000000000 default anon=1 dirty=1 mapmax=2 N0=1 kernelpagesize_kB=4
1000100000 default file=/x kernelpagesize_kB=4
";
        assert!(num_maps_present(numa, 0x1000000000));
        assert!(num_maps_present(numa, 0x1000100000));
        assert!(!num_maps_present(numa, 0x1000200000));
        assert_eq!(file_line_count(numa), 2);
        assert_eq!(file_line_count("a\nb"), 1);
        assert!(num_maps_child_ok(0, 0));
        assert!(num_maps_child_ok(1, 0));
        assert!(!num_maps_child_ok(1, 1));
        assert!(num_maps_root_ok(0, 0));
        assert!(num_maps_root_ok(1, 1));
        assert!(!num_maps_root_ok(1, 0));
    }

    #[test]
    fn map_files_check_reports_hidden_entry_and_lookup_errno() {
        let dir = temp_dir("mapfiles");
        let hs = 0x1000000000u64;
        let he = hs + 4096;
        fs::write(dir.join("other"), b"x").unwrap();
        let missing = map_files_check_dir(&dir, hs, he);
        assert_eq!(missing.count, 1);
        assert_eq!(missing.has_hidden, 0);
        assert_eq!(missing.lookup_rc, -1);
        assert_eq!(missing.lookup_errno, 2);
        assert!(map_files_ok(
            missing.has_hidden,
            missing.lookup_rc,
            missing.lookup_errno
        ));
        fs::write(dir.join(format!("{hs:x}-{he:x}")), b"x").unwrap();
        let present = map_files_check_dir(&dir, hs, he);
        assert_eq!(present.count, 2);
        assert_eq!(present.has_hidden, 1);
        assert_eq!(present.lookup_rc, 0);
        assert!(!map_files_ok(
            present.has_hidden,
            present.lookup_rc,
            present.lookup_errno
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pagemap_read_and_checks_follow_old_fill_semantics() {
        let dir = temp_dir("pagemap");
        let file = dir.join("pagemap");
        fs::write(&file, [0u8; 24]).unwrap();
        let value = 0x1122_3344_5566_7788u64;
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = fs::OpenOptions::new().write(true).open(&file).unwrap();
            f.seek(SeekFrom::Start(16)).unwrap();
            f.write_all(&value.to_le_bytes()).unwrap();
        }
        let mut val = 7u64;
        let n = read_pagemap_one(&file, 0x2000, &mut val, 0xAAAA);
        assert_eq!(n, 8);
        assert_eq!(val, value);
        assert!(pagemap_root_visible(n, val));
        let mut zero = 0xAAAAu64;
        let empty = dir.join("empty");
        fs::write(&empty, []).unwrap();
        assert_eq!(read_pagemap_one(&empty, 0x2000, &mut zero, 0xAAAA), 0);
        assert_eq!(zero, 0xAAAA);
        assert!(pagemap_child_ok(0, zero, 0xAAAA));
        let mut missing = 9u64;
        assert_eq!(read_pagemap_one(&dir.join("nope"), 0, &mut missing, 0), -1);
        assert_eq!(missing, 9);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn validation_helpers_match_old_boolean_rules() {
        assert!(procmap_flags_ok(0x5));
        assert!(!procmap_flags_ok(0x7));
        assert!(procmap_query_root_ok(
            0,
            0x1000000000,
            0x1000001000,
            0b101,
            0x1000000000
        ));
        assert!(!procmap_query_root_ok(
            0,
            0x1000000000,
            0x1000001000,
            0b111,
            0x1000000000
        ));
        assert!(!procmap_query_root_ok(
            -1,
            0x1000000000,
            0x1000001000,
            0b101,
            0x1000000000
        ));
        assert!(procmap_query_child_ok(-1, 2));
        assert!(!procmap_query_child_ok(-1, 13));
        assert!(mprotect_denied_ok(-1, 13));
        assert!(!mprotect_denied_ok(0, 0));
        assert!(maps_after_ok(10, 20, 10, 0, 20, 0));
        assert!(!maps_after_ok(10, 20, 11, 0, 20, 0));
        assert!(!maps_after_ok(10, 20, 10, 1, 20, 0));
        assert!(!maps_after_ok(10, 20, 10, 0, 21, 0));
        assert!(!maps_after_ok(10, 20, 10, 0, 20, 1));
    }

    #[test]
    fn procpaths_validation_helpers_match_root_and_child_rules() {
        assert!(procpaths_root_ok(
            100, 15, 101, 15, 2048, 512, 2052, 512, true
        ));
        assert!(!procpaths_root_ok(
            100, 15, 101, 16, 2048, 512, 2052, 512, true
        ));
        assert!(!procpaths_root_ok(
            100, 15, 101, 15, 2048, 512, 2053, 512, true
        ));
        assert!(!procpaths_root_ok(
            100, 15, 101, 15, 2048, 512, 2052, 512, false
        ));
        assert!(procpaths_child_ok(
            100, 15, 100, 15, 2048, 512, 2048, 512, true
        ));
        assert!(!procpaths_child_ok(
            100, 15, 101, 15, 2048, 512, 2048, 512, true
        ));
        assert!(!procpaths_child_ok(
            100, 15, 100, 15, 2048, 512, 2048, 512, false
        ));
        assert!(procpaths2_child_ok(true, true, true, true, true, true));
        assert!(!procpaths2_child_ok(true, true, true, true, true, false));
        assert!(procpaths2_root_ok(
            0, true, 0, true, true, true, true, true, 0
        ));
        assert!(!procpaths2_root_ok(
            0, true, 0, true, true, true, true, true, 1
        ));
        assert!(!procpaths2_root_ok(
            9, true, 9, true, true, true, true, true, 0
        ));
    }

    #[test]
    fn c_abi_struct_layouts_are_stable() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<RollupVals>(), 80);
        assert_eq!(offset_of!(RollupVals, has_size), 72);
        assert_eq!(size_of::<StatVals>(), 96);
        assert_eq!(size_of::<RollupCompare>(), 64);
        assert_eq!(size_of::<MapFilesResult>(), 16);
    }
}
