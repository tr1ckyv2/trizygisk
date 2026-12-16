// SPDX-License-Identifier: GPL-2.0-only

//! Raw Linux libc declarations shared by the scenario runner and child.

use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use std::io;

pub const EINTR: i32 = 4;
pub const SIGKILL: c_int = 9;
pub const PR_SET_DUMPABLE: c_int = 4;
pub const PROT_READ: c_int = 1;
pub const PROT_WRITE: c_int = 2;
pub const PROT_EXEC: c_int = 4;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

unsafe extern "C" {
    pub fn __errno_location() -> *mut c_int;
    pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    pub fn pipe(fds: *mut c_int) -> c_int;
    pub fn fork() -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn _exit(status: c_int) -> !;
    pub fn kill(pid: c_int, sig: c_int) -> c_int;
    pub fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    pub fn setgid(gid: c_uint) -> c_int;
    pub fn setuid(uid: c_uint) -> c_int;
    pub fn getuid() -> c_uint;
    pub fn getpid() -> c_int;
    pub fn prctl(
        option: c_int,
        arg2: c_ulong,
        arg3: c_ulong,
        arg4: c_ulong,
        arg5: c_ulong,
    ) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
    pub fn munmap(addr: *mut c_void, len: usize) -> c_int;
    pub fn nanosleep(req: *const Timespec, rem: *mut Timespec) -> c_int;
    pub fn usleep(usec: c_uint) -> c_int;
    pub fn sleep(seconds: c_uint) -> c_uint;
    pub fn execv(path: *const c_char, argv: *const *const c_char) -> c_int;
}

pub fn errno() -> i32 {
    unsafe { *__errno_location() }
}

pub fn set_errno(value: i32) {
    unsafe {
        *__errno_location() = value;
    }
}

pub fn close_fd(fd: c_int) {
    if fd >= 0 {
        unsafe {
            close(fd);
        }
    }
}

pub fn write_all(fd: c_int, bytes: &[u8]) -> io::Result<()> {
    let mut written = 0;
    while written < bytes.len() {
        let n = unsafe {
            write(
                fd,
                bytes[written..].as_ptr().cast::<c_void>(),
                bytes.len() - written,
            )
        };
        if n < 0 {
            let err = errno();
            if err == EINTR {
                continue;
            }
            return Err(io::Error::from_raw_os_error(err));
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write to fd",
            ));
        }
        written += n as usize;
    }
    Ok(())
}

pub struct FdIo {
    fd: c_int,
}

impl FdIo {
    pub fn new(fd: c_int) -> Self {
        Self { fd }
    }
}

impl io::Read for FdIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = unsafe { read(self.fd, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
        if n < 0 {
            Err(io::Error::from_raw_os_error(errno()))
        } else {
            Ok(n as usize)
        }
    }
}

impl io::Write for FdIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = unsafe { write(self.fd, buf.as_ptr().cast::<c_void>(), buf.len()) };
        if n < 0 {
            Err(io::Error::from_raw_os_error(errno()))
        } else {
            Ok(n as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
