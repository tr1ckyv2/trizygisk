// SPDX-License-Identifier: GPL-2.0-only

//! Root companion handler. It validates the requesting process identity and
//! marker mapping, then forwards one `PROTO_IOC_INJECT` ioctl to
//! `/dev/tr1inj`.

use crate::log;
use crate::procfs::{
    PROTO_HIDE_MIN_UID, parse_effective_uid, parse_start_time, writable_range_contains,
};
use crate::protocol::{
    CompanionRequest, CompanionResponse, REQUEST_LEN, STATUS_BAD_REQUEST,
    STATUS_DEVICE_OPEN_FAILED, STATUS_IOCTL_FAILED, STATUS_OK, STATUS_REJECTED,
};
use std::ffi::{c_int, c_ulong};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const DEVICE_PATH: &str = "/dev/tr1inj";
const INJECT_REQ_SIZE: usize = 32;
const PROTO_IOC_INJECT: u64 =
    (3u64 << 30) | (((INJECT_REQ_SIZE as u64) & 0x3fff) << 16) | ((b'T' as u64) << 8) | 1;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct InjectReq {
    pid: u32,
    reserved: u32,
    marker_addr: u64,
    magic: u64,
    addr: u64,
}

unsafe extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

const VALIDATE_WAIT_MS: u64 = 3000;
const VALIDATE_POLL_MS: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reject {
    Fields,
    ReadStat,
    StartTime,
    Uid,
    Marker,
}

fn validate_fields(req: &CompanionRequest) -> Result<(), Reject> {
    if req.pid <= 1 || req.uid < PROTO_HIDE_MIN_UID || req.start_time == 0 {
        return Err(Reject::Fields);
    }
    if req.marker_addr == 0 || req.inject_magic == 0 || req.flags != 0 {
        return Err(Reject::Fields);
    }
    if req.marker_addr.checked_add(8).is_none() {
        return Err(Reject::Fields);
    }
    Ok(())
}

fn validate_identity(
    req: &CompanionRequest,
    stat: &str,
    status: &str,
    maps: &str,
) -> Result<(), Reject> {
    validate_fields(req)?;
    if parse_start_time(stat) != Some(req.start_time) {
        return Err(Reject::StartTime);
    }
    match parse_effective_uid(status) {
        Some(uid) if uid == req.uid && uid >= PROTO_HIDE_MIN_UID => {}
        _ => return Err(Reject::Uid),
    }
    if !writable_range_contains(maps, req.marker_addr, 8) {
        return Err(Reject::Marker);
    }
    Ok(())
}

fn send_response(stream: &mut UnixStream, response: CompanionResponse) {
    let _ = stream.write_all(&response.encode());
}

fn validate_from_proc(req: &CompanionRequest) -> Result<(), Reject> {
    let pid = req.pid;
    let stat =
        fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| Reject::ReadStat)?;
    let status =
        fs::read_to_string(format!("/proc/{pid}/status")).map_err(|_| Reject::ReadStat)?;
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).map_err(|_| Reject::ReadStat)?;
    validate_identity(req, &stat, &status, &maps)
}

fn handle_client(mut stream: UnixStream) {
    let mut buf = [0u8; REQUEST_LEN];
    if stream.read_exact(&mut buf).is_err() {
        return;
    }
    let req = match CompanionRequest::decode(&buf) {
        Ok(req) => req,
        Err(err) => {
            log::warn(&format!("companion bad request: {err}"));
            send_response(
                &mut stream,
                CompanionResponse {
                    status: STATUS_BAD_REQUEST,
                    errno: 0,
                    injected_addr: 0,
                },
            );
            return;
        }
    };
    if let Err(reject) = validate_fields(&req) {
        log::warn(&format!(
            "companion rejected pid={} uid={} reason={reject:?}",
            req.pid, req.uid
        ));
        send_response(
            &mut stream,
            CompanionResponse {
                status: STATUS_BAD_REQUEST,
                errno: 0,
                injected_addr: 0,
            },
        );
        return;
    }
    let pid = req.pid;
    log::info(&format!(
        "companion request pid={pid} uid={} start_time={} marker=0x{:x}",
        req.uid, req.start_time, req.marker_addr
    ));
    // The request is sent in preAppSpecialize while the process still has
    // zygote privileges. Wait (bounded) until the target UID is active and
    // the marker mapping exists.
    let deadline = Instant::now() + Duration::from_millis(VALIDATE_WAIT_MS);
    let validated = loop {
        match validate_from_proc(&req) {
            Ok(()) => break Ok(()),
            Err(reject) => {
                if Instant::now() >= deadline {
                    break Err(reject);
                }
                std::thread::sleep(Duration::from_millis(VALIDATE_POLL_MS));
            }
        }
    };
    if let Err(reject) = validated {
        log::warn(&format!("companion rejected pid={pid} reason={reject:?}"));
        send_response(
            &mut stream,
            CompanionResponse {
                status: STATUS_REJECTED,
                errno: 0,
                injected_addr: 0,
            },
        );
        return;
    }

    let Ok(device) = File::open(DEVICE_PATH) else {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        log::warn(&format!(
            "companion device open failed pid={pid} errno={errno}"
        ));
        send_response(
            &mut stream,
            CompanionResponse {
                status: STATUS_DEVICE_OPEN_FAILED,
                errno,
                injected_addr: 0,
            },
        );
        return;
    };

    let mut inject = InjectReq {
        pid: req.pid,
        reserved: 0,
        marker_addr: req.marker_addr,
        magic: req.inject_magic,
        addr: 0,
    };
    let rc = unsafe {
        ioctl(
            device.as_raw_fd(),
            PROTO_IOC_INJECT as c_ulong,
            &mut inject as *mut InjectReq,
        )
    };
    if rc == 0 {
        log::info(&format!(
            "companion ioctl ok pid={pid} addr=0x{:x}",
            inject.addr
        ));
        send_response(
            &mut stream,
            CompanionResponse {
                status: STATUS_OK,
                errno: 0,
                injected_addr: inject.addr,
            },
        );
    } else {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        log::warn(&format!(
            "companion ioctl failed pid={pid} errno={errno}"
        ));
        send_response(
            &mut stream,
            CompanionResponse {
                status: STATUS_IOCTL_FAILED,
                errno,
                injected_addr: 0,
            },
        );
    }
}

/// `zygisk_companion_entry` target: owns and closes `client`.
///
/// # Safety
///
/// `client` must be a connected socket fd owned by Zygisk, or negative.
pub unsafe fn run_companion(client: c_int) {
    if client < 0 {
        return;
    }
    let stream = unsafe { UnixStream::from_raw_fd(client) };
    handle_client(stream);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{PROTOCOL_VERSION, REQUEST_MAGIC, RESPONSE_LEN};

    fn valid_request() -> CompanionRequest {
        CompanionRequest {
            pid: 1234,
            uid: 10_123,
            start_time: 220,
            marker_addr: 0x7f00_0000_1234,
            inject_magic: 0x5452_314a_4e4a_4543,
            flags: 0,
        }
    }

    fn stat_text(start_time: u64) -> String {
        let mut stat = String::from("1234 (com.example) S");
        for _ in 4..=21usize {
            stat.push_str(" 0");
        }
        stat.push(' ');
        stat.push_str(&start_time.to_string());
        stat
    }

    const STATUS: &str = "Name:\tcom.example\nUid:\t10123\t10123\t10123\t10123\n";
    const MAPS: &str = "7f0000000000-7f0000003000 rw-p 00000000 00:00 0 /x\n";

    #[test]
    fn ioctl_number_matches_kernel_header() {
        assert_eq!(PROTO_IOC_INJECT, 0xc020_5401);
    }

    #[test]
    fn valid_identity_passes_and_tampering_is_rejected() {
        let req = valid_request();
        let stat = stat_text(220);
        assert_eq!(validate_identity(&req, &stat, STATUS, MAPS), Ok(()));

        let mut wrong_start = req;
        wrong_start.start_time = 221;
        assert_eq!(
            validate_identity(&wrong_start, &stat, STATUS, MAPS),
            Err(Reject::StartTime)
        );

        let mut low_uid = req;
        low_uid.uid = 0;
        assert_eq!(
            validate_identity(&low_uid, &stat, STATUS, MAPS),
            Err(Reject::Fields)
        );

        let mut other_uid = req;
        other_uid.uid = 10_124;
        assert_eq!(
            validate_identity(&other_uid, &stat, STATUS, MAPS),
            Err(Reject::Uid)
        );

        let mut bad_marker = req;
        bad_marker.marker_addr = 0x7f00_0000_9999;
        assert_eq!(
            validate_identity(&bad_marker, &stat, STATUS, MAPS),
            Err(Reject::Marker)
        );
        assert_eq!(
            validate_identity(
                &req,
                &stat,
                STATUS,
                "7f0000000000-7f0000001000 r--p 0 0 0\n"
            ),
            Err(Reject::Marker)
        );
        assert_eq!(
            validate_identity(
                &CompanionRequest {
                    marker_addr: u64::MAX,
                    ..req
                },
                &stat,
                STATUS,
                MAPS
            ),
            Err(Reject::Fields)
        );
    }

    #[test]
    fn truncated_or_bad_request_gets_bad_request_response() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let handle = std::thread::spawn(move || handle_client(server));
        let mut req = valid_request();
        req.pid = 1;
        client.write_all(&req.encode()).unwrap();
        let mut resp = [0u8; RESPONSE_LEN];
        client.read_exact(&mut resp).unwrap();
        handle.join().unwrap();
        let decoded = CompanionResponse::decode(&resp).unwrap();
        assert_eq!(decoded.status, STATUS_BAD_REQUEST);
    }

    #[test]
    fn malformed_magic_gets_bad_request_without_device_access() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let handle = std::thread::spawn(move || handle_client(server));
        let mut raw = [0u8; REQUEST_LEN];
        raw[0..4].copy_from_slice(&REQUEST_MAGIC.to_le_bytes());
        raw[4..6].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        raw[6..8].copy_from_slice(&(REQUEST_LEN as u16).to_le_bytes());
        raw[0] = b'X';
        client.write_all(&raw).unwrap();
        let mut resp = [0u8; RESPONSE_LEN];
        client.read_exact(&mut resp).unwrap();
        handle.join().unwrap();
        assert_eq!(
            CompanionResponse::decode(&resp).unwrap().status,
            STATUS_BAD_REQUEST
        );
    }
}
