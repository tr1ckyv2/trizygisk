// SPDX-License-Identifier: GPL-2.0-only

//! Scenario ioctl layouts and wrappers moved from the C worker.

use crate::sys;
use std::ffi::{c_int, c_ulong};
use std::fs::File;
use std::mem::size_of;
use std::os::fd::AsRawFd;

const IOC_READ_WRITE: u64 = 3;

const fn iowr(kind: u8, nr: u8, size: usize) -> u64 {
    (IOC_READ_WRITE << 30) | (((size as u64) & 0x3fff) << 16) | ((kind as u64) << 8) | (nr as u64)
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct InjectReq {
    pub pid: u32,
    pub reserved: u32,
    pub marker_addr: u64,
    pub magic: u64,
    pub addr: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProcmapQuery {
    pub size: u64,
    pub query_flags: u64,
    pub query_addr: u64,
    pub vma_start: u64,
    pub vma_end: u64,
    pub vma_flags: u64,
    pub vma_page_size: u64,
    pub vma_offset: u64,
    pub inode: u64,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub vma_name_size: u32,
    pub build_id_size: u32,
    pub vma_name_addr: u64,
    pub build_id_addr: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProcmapResult {
    pub r: i64,
    pub err: i32,
    pub open_err: i32,
    pub start: u64,
    pub end: u64,
    pub flags: u64,
}

pub const PROTO_IOC_INJECT: u64 = iowr(b'T', 1, size_of::<InjectReq>());
pub const PROCMAP_QUERY_IOC: u64 = iowr(b'f', 17, size_of::<ProcmapQuery>());

pub fn ioctl_inject(fd: c_int, pid: u32, marker_addr: u64, magic: u64) -> (i64, i32, u64) {
    let mut req = InjectReq {
        pid,
        reserved: 0,
        marker_addr,
        magic,
        addr: 0,
    };
    sys::set_errno(0);
    let r = unsafe { sys::ioctl(fd, PROTO_IOC_INJECT as c_ulong, &mut req as *mut InjectReq) };
    let err = sys::errno();
    (i64::from(r), err, req.addr)
}

pub fn ioctl_procmap_query(pid: i32, addr: u64) -> Result<ProcmapResult, i32> {
    let path = format!("/proc/{pid}/maps");
    let maps = match File::open(&path) {
        Ok(file) => file,
        Err(err) => return Err(err.raw_os_error().unwrap_or(0)),
    };
    let mut query = ProcmapQuery {
        size: size_of::<ProcmapQuery>() as u64,
        query_addr: addr,
        ..Default::default()
    };
    sys::set_errno(0);
    let r = unsafe {
        sys::ioctl(
            maps.as_raw_fd(),
            PROCMAP_QUERY_IOC as c_ulong,
            &mut query as *mut ProcmapQuery,
        )
    };
    let err = sys::errno();
    drop(maps);
    Ok(ProcmapResult {
        r: i64::from(r),
        err,
        open_err: 0,
        start: query.vma_start,
        end: query.vma_end,
        flags: query.vma_flags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn inject_request_layout_and_ioctl_value() {
        assert_eq!(size_of::<InjectReq>(), 32);
        assert_eq!(offset_of!(InjectReq, pid), 0);
        assert_eq!(offset_of!(InjectReq, reserved), 4);
        assert_eq!(offset_of!(InjectReq, marker_addr), 8);
        assert_eq!(offset_of!(InjectReq, magic), 16);
        assert_eq!(offset_of!(InjectReq, addr), 24);
        assert_eq!(PROTO_IOC_INJECT, 0xc020_5401);
        assert_eq!(PROTO_IOC_INJECT, iowr(b'T', 1, size_of::<InjectReq>()));
    }

    #[test]
    fn procmap_query_layout_and_ioctl_value() {
        assert_eq!(size_of::<ProcmapQuery>(), 104);
        assert_eq!(offset_of!(ProcmapQuery, size), 0);
        assert_eq!(offset_of!(ProcmapQuery, query_flags), 8);
        assert_eq!(offset_of!(ProcmapQuery, query_addr), 16);
        assert_eq!(offset_of!(ProcmapQuery, vma_start), 24);
        assert_eq!(offset_of!(ProcmapQuery, vma_end), 32);
        assert_eq!(offset_of!(ProcmapQuery, vma_flags), 40);
        assert_eq!(offset_of!(ProcmapQuery, vma_page_size), 48);
        assert_eq!(offset_of!(ProcmapQuery, vma_offset), 56);
        assert_eq!(offset_of!(ProcmapQuery, inode), 64);
        assert_eq!(offset_of!(ProcmapQuery, dev_major), 72);
        assert_eq!(offset_of!(ProcmapQuery, dev_minor), 76);
        assert_eq!(offset_of!(ProcmapQuery, vma_name_size), 80);
        assert_eq!(offset_of!(ProcmapQuery, build_id_size), 84);
        assert_eq!(offset_of!(ProcmapQuery, vma_name_addr), 88);
        assert_eq!(offset_of!(ProcmapQuery, build_id_addr), 96);
        assert_eq!(PROCMAP_QUERY_IOC, 0xc068_6611);
        assert_eq!(PROCMAP_QUERY_IOC, iowr(b'f', 17, size_of::<ProcmapQuery>()));
    }

    #[test]
    fn procmap_result_layout_matches_old_c_abi() {
        assert_eq!(size_of::<ProcmapResult>(), 40);
        assert_eq!(offset_of!(ProcmapResult, r), 0);
        assert_eq!(offset_of!(ProcmapResult, err), 8);
        assert_eq!(offset_of!(ProcmapResult, open_err), 12);
        assert_eq!(offset_of!(ProcmapResult, start), 16);
        assert_eq!(offset_of!(ProcmapResult, end), 24);
        assert_eq!(offset_of!(ProcmapResult, flags), 32);
    }
}
