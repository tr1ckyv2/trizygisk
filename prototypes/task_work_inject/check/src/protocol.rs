// SPDX-License-Identifier: GPL-2.0-only

//! Root-child pipe wire format for the tr1inj scenarios.
//!
//! The C child writes and reads raw structs/ints. These helpers lock the
//! little-endian byte layout and exact message lengths used on the pipes.

use std::io::{Read, Write};

pub const CHILD_INFO_LEN: usize = 16;
pub const CMD_ADDR_LEN: usize = 8;
pub const CMD_RELEASE_LEN: usize = 1;
pub const ACK_LEN: usize = 4;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ChildInfo {
    pub pid: u32,
    pub reserved: u32,
    pub marker_addr: u64,
}

#[derive(Debug)]
pub enum ProtocolError {
    WrongLength { expected: usize, actual: usize },
    InvalidRelease(u8),
    Io(std::io::Error),
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongLength { expected, actual } => {
                write!(f, "wrong message length: expected {expected}, got {actual}")
            }
            Self::InvalidRelease(value) => write!(f, "invalid release byte {value}"),
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<std::io::Error> for ProtocolError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

fn exact_slice(bytes: &[u8], expected: usize) -> Result<&[u8], ProtocolError> {
    if bytes.len() == expected {
        Ok(bytes)
    } else {
        Err(ProtocolError::WrongLength {
            expected,
            actual: bytes.len(),
        })
    }
}

impl ChildInfo {
    pub fn encode(self) -> [u8; CHILD_INFO_LEN] {
        let mut bytes = [0u8; CHILD_INFO_LEN];
        bytes[0..4].copy_from_slice(&self.pid.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.reserved.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.marker_addr.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let bytes = exact_slice(bytes, CHILD_INFO_LEN)?;
        let mut pid = [0u8; 4];
        let mut reserved = [0u8; 4];
        let mut marker = [0u8; 8];
        pid.copy_from_slice(&bytes[0..4]);
        reserved.copy_from_slice(&bytes[4..8]);
        marker.copy_from_slice(&bytes[8..16]);
        Ok(Self {
            pid: u32::from_le_bytes(pid),
            reserved: u32::from_le_bytes(reserved),
            marker_addr: u64::from_le_bytes(marker),
        })
    }
}

pub fn encode_addr(addr: u64) -> [u8; CMD_ADDR_LEN] {
    addr.to_le_bytes()
}

pub fn decode_addr(bytes: &[u8]) -> Result<u64, ProtocolError> {
    let bytes = exact_slice(bytes, CMD_ADDR_LEN)?;
    let mut value = [0u8; CMD_ADDR_LEN];
    value.copy_from_slice(bytes);
    Ok(u64::from_le_bytes(value))
}

pub fn encode_release() -> [u8; CMD_RELEASE_LEN] {
    [1]
}

pub fn decode_release(bytes: &[u8]) -> Result<(), ProtocolError> {
    let bytes = exact_slice(bytes, CMD_RELEASE_LEN)?;
    if bytes[0] == 1 {
        Ok(())
    } else {
        Err(ProtocolError::InvalidRelease(bytes[0]))
    }
}

pub fn encode_ack(ack: i32) -> [u8; ACK_LEN] {
    ack.to_le_bytes()
}

pub fn decode_ack(bytes: &[u8]) -> Result<i32, ProtocolError> {
    let bytes = exact_slice(bytes, ACK_LEN)?;
    let mut value = [0u8; ACK_LEN];
    value.copy_from_slice(bytes);
    Ok(i32::from_le_bytes(value))
}

pub fn ack_success(ack: i32) -> bool {
    ack == 0
}

fn read_exact_message<R: Read>(reader: &mut R, expected: usize) -> Result<Vec<u8>, ProtocolError> {
    let mut bytes = vec![0u8; expected];
    let mut filled = 0;
    while filled < expected {
        match reader.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(ProtocolError::Io(err)),
        }
    }
    if filled != expected {
        return Err(ProtocolError::WrongLength {
            expected,
            actual: filled,
        });
    }
    Ok(bytes)
}

pub fn read_child_info<R: Read>(reader: &mut R) -> Result<ChildInfo, ProtocolError> {
    let bytes = read_exact_message(reader, CHILD_INFO_LEN)?;
    ChildInfo::decode(&bytes)
}

pub fn write_child_info<W: Write>(writer: &mut W, info: ChildInfo) -> std::io::Result<()> {
    writer.write_all(&info.encode())
}

pub fn write_cmd_addr<W: Write>(writer: &mut W, addr: u64) -> std::io::Result<()> {
    writer.write_all(&encode_addr(addr))
}

pub fn read_cmd_addr<R: Read>(reader: &mut R) -> Result<u64, ProtocolError> {
    let bytes = read_exact_message(reader, CMD_ADDR_LEN)?;
    decode_addr(&bytes)
}

pub fn write_cmd_release<W: Write>(writer: &mut W) -> std::io::Result<()> {
    writer.write_all(&encode_release())
}

pub fn read_cmd_release<R: Read>(reader: &mut R) -> Result<(), ProtocolError> {
    let bytes = read_exact_message(reader, CMD_RELEASE_LEN)?;
    decode_release(&bytes)
}

pub fn write_ack<W: Write>(writer: &mut W, ack: i32) -> std::io::Result<()> {
    writer.write_all(&encode_ack(ack))
}

pub fn read_ack<R: Read>(reader: &mut R) -> Result<i32, ProtocolError> {
    let bytes = read_exact_message(reader, ACK_LEN)?;
    decode_ack(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "closed",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn child_info_exact_wire_bytes_and_roundtrip() {
        let info = ChildInfo {
            pid: 0x1122_3344,
            reserved: 0,
            marker_addr: 0x0102_0304_0506_0708,
        };
        let bytes = info.encode();
        assert_eq!(
            bytes,
            [
                0x44, 0x33, 0x22, 0x11, 0, 0, 0, 0, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01
            ]
        );
        assert_eq!(ChildInfo::decode(&bytes).unwrap(), info);
        assert!(matches!(
            ChildInfo::decode(&bytes[..CHILD_INFO_LEN - 1]),
            Err(ProtocolError::WrongLength {
                expected: 16,
                actual: 15
            })
        ));
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(matches!(
            ChildInfo::decode(&extra),
            Err(ProtocolError::WrongLength {
                expected: 16,
                actual: 17
            })
        ));
    }

    #[test]
    fn child_info_stream_rejects_truncated_message() {
        let mut short = Cursor::new(vec![0u8; CHILD_INFO_LEN - 1]);
        assert!(matches!(
            read_child_info(&mut short),
            Err(ProtocolError::WrongLength {
                expected: 16,
                actual: 15
            })
        ));
        let info = ChildInfo {
            pid: 7,
            reserved: 0,
            marker_addr: 0x1000,
        };
        let mut full = Cursor::new(info.encode().to_vec());
        assert_eq!(read_child_info(&mut full).unwrap(), info);
    }

    #[test]
    fn cmd_addr_is_little_endian_u64_and_short_or_extra_is_rejected() {
        let addr = 0x1000_0000_0000_1234u64;
        assert_eq!(encode_addr(addr), [0x34, 0x12, 0, 0, 0, 0, 0, 0x10]);
        assert_eq!(decode_addr(&encode_addr(addr)).unwrap(), addr);
        assert!(matches!(
            decode_addr(&[0u8; CMD_ADDR_LEN - 1]),
            Err(ProtocolError::WrongLength {
                expected: 8,
                actual: 7
            })
        ));
        assert!(matches!(
            decode_addr(&[0u8; CMD_ADDR_LEN + 1]),
            Err(ProtocolError::WrongLength {
                expected: 8,
                actual: 9
            })
        ));
        let mut short = Cursor::new(vec![0u8; CMD_ADDR_LEN - 1]);
        assert!(matches!(
            read_cmd_addr(&mut short),
            Err(ProtocolError::WrongLength {
                expected: 8,
                actual: 7
            })
        ));
    }

    #[test]
    fn release_is_single_byte_one_and_bad_values_fail() {
        assert_eq!(encode_release(), [1]);
        assert!(decode_release(&[1]).is_ok());
        assert!(matches!(
            decode_release(&[0]),
            Err(ProtocolError::InvalidRelease(0))
        ));
        assert!(matches!(
            decode_release(&[1, 0]),
            Err(ProtocolError::WrongLength {
                expected: 1,
                actual: 2
            })
        ));
        let mut short = Cursor::new(Vec::new());
        assert!(matches!(
            read_cmd_release(&mut short),
            Err(ProtocolError::WrongLength {
                expected: 1,
                actual: 0
            })
        ));
    }

    #[test]
    fn ack_layout_and_success_mismatch() {
        assert_eq!(encode_ack(1), [1, 0, 0, 0]);
        assert_eq!(encode_ack(0), [0, 0, 0, 0]);
        assert_eq!(decode_ack(&[1, 0, 0, 0]).unwrap(), 1);
        assert!(ack_success(0));
        assert!(!ack_success(1));
        assert!(matches!(
            decode_ack(&[0u8; ACK_LEN - 1]),
            Err(ProtocolError::WrongLength {
                expected: 4,
                actual: 3
            })
        ));
        assert!(matches!(
            decode_ack(&[0u8; ACK_LEN + 1]),
            Err(ProtocolError::WrongLength {
                expected: 4,
                actual: 5
            })
        ));
        let mut short = Cursor::new(vec![0u8; ACK_LEN - 1]);
        assert!(matches!(
            read_ack(&mut short),
            Err(ProtocolError::WrongLength {
                expected: 4,
                actual: 3
            })
        ));
    }

    #[test]
    fn scripted_procpaths2_message_order_and_sizes() {
        let addr = 0x1000_0000_0000u64;
        let mut parent_to_child = Vec::new();
        write_cmd_addr(&mut parent_to_child, addr).unwrap();
        assert_eq!(parent_to_child.len(), CMD_ADDR_LEN);

        let mut child_cmd = Cursor::new(parent_to_child.clone());
        assert_eq!(read_cmd_addr(&mut child_cmd).unwrap(), addr);

        let mut child_to_parent = Vec::new();
        write_ack(&mut child_to_parent, 1).unwrap();
        assert_eq!(child_to_parent.len(), ACK_LEN);
        let mut parent_ack = Cursor::new(child_to_parent);
        let ack = read_ack(&mut parent_ack).unwrap();
        assert_eq!(ack, 1);
        assert!(!ack_success(ack));

        write_cmd_release(&mut parent_to_child).unwrap();
        assert_eq!(parent_to_child.len(), CMD_ADDR_LEN + CMD_RELEASE_LEN);
        let mut child_cmd = Cursor::new(parent_to_child[CMD_ADDR_LEN..].to_vec());
        read_cmd_release(&mut child_cmd).unwrap();
    }

    #[test]
    fn write_child_info_matches_encode_and_propagates_errors() {
        let info = ChildInfo {
            pid: 0x1122_3344,
            reserved: 0,
            marker_addr: 0x0102_0304_0506_0708,
        };
        let mut bytes = Vec::new();
        write_child_info(&mut bytes, info).unwrap();
        assert_eq!(bytes, info.encode());
        assert_eq!(bytes.len(), CHILD_INFO_LEN);
        assert!(write_child_info(&mut FailingWriter, info).is_err());
    }

    #[test]
    fn write_errors_propagate() {
        assert!(write_child_info(&mut FailingWriter, ChildInfo::default()).is_err());
        assert!(write_cmd_addr(&mut FailingWriter, 1).is_err());
        assert!(write_cmd_release(&mut FailingWriter).is_err());
        assert!(write_ack(&mut FailingWriter, 0).is_err());
    }
}
