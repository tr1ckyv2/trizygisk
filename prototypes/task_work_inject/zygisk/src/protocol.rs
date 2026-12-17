// SPDX-License-Identifier: GPL-2.0-only

//! Fixed-size wire protocol between a targeted app process and the root
//! companion. All integers are little-endian and every message has an exact
//! length so a peer cannot smuggle trailing bytes.

pub const REQUEST_MAGIC: u32 = u32::from_le_bytes(*b"TR1J");
pub const PROTOCOL_VERSION: u16 = 1;
pub const REQUEST_LEN: usize = 48;
pub const RESPONSE_LEN: usize = 24;

pub const STATUS_OK: u16 = 0;
pub const STATUS_REJECTED: u16 = 1;
pub const STATUS_BAD_REQUEST: u16 = 2;
pub const STATUS_IOCTL_FAILED: u16 = 3;
pub const STATUS_DEVICE_OPEN_FAILED: u16 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    WrongLength { expected: usize, actual: usize },
    BadMagic(u32),
    UnsupportedVersion(u16),
    BadStatus(u16),
}

impl core::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongLength { expected, actual } => {
                write!(f, "wrong message length: expected {expected}, got {actual}")
            }
            Self::BadMagic(magic) => write!(f, "bad protocol magic 0x{magic:08x}"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported protocol version {version}")
            }
            Self::BadStatus(status) => write!(f, "unknown response status {status}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompanionRequest {
    pub pid: u32,
    pub uid: u32,
    pub start_time: u64,
    pub marker_addr: u64,
    pub inject_magic: u64,
    pub flags: u32,
}

impl CompanionRequest {
    pub fn encode(self) -> [u8; REQUEST_LEN] {
        let mut out = [0u8; REQUEST_LEN];
        out[0..4].copy_from_slice(&REQUEST_MAGIC.to_le_bytes());
        out[4..6].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&(REQUEST_LEN as u16).to_le_bytes());
        out[8..12].copy_from_slice(&self.pid.to_le_bytes());
        out[12..16].copy_from_slice(&self.uid.to_le_bytes());
        out[16..24].copy_from_slice(&self.start_time.to_le_bytes());
        out[24..32].copy_from_slice(&self.marker_addr.to_le_bytes());
        out[32..40].copy_from_slice(&self.inject_magic.to_le_bytes());
        out[40..44].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != REQUEST_LEN {
            return Err(ProtocolError::WrongLength {
                expected: REQUEST_LEN,
                actual: bytes.len(),
            });
        }
        let magic = read_u32(bytes, 0);
        if magic != REQUEST_MAGIC {
            return Err(ProtocolError::BadMagic(magic));
        }
        let version = read_u16(bytes, 4);
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        if read_u16(bytes, 6) as usize != REQUEST_LEN {
            return Err(ProtocolError::WrongLength {
                expected: REQUEST_LEN,
                actual: read_u16(bytes, 6) as usize,
            });
        }
        Ok(Self {
            pid: read_u32(bytes, 8),
            uid: read_u32(bytes, 12),
            start_time: read_u64(bytes, 16),
            marker_addr: read_u64(bytes, 24),
            inject_magic: read_u64(bytes, 32),
            flags: read_u32(bytes, 40),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompanionResponse {
    pub status: u16,
    pub errno: i32,
    pub injected_addr: u64,
}

impl CompanionResponse {
    pub fn encode(self) -> [u8; RESPONSE_LEN] {
        let mut out = [0u8; RESPONSE_LEN];
        out[0..4].copy_from_slice(&REQUEST_MAGIC.to_le_bytes());
        out[4..6].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&self.status.to_le_bytes());
        out[8..12].copy_from_slice(&self.errno.to_le_bytes());
        out[16..24].copy_from_slice(&self.injected_addr.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != RESPONSE_LEN {
            return Err(ProtocolError::WrongLength {
                expected: RESPONSE_LEN,
                actual: bytes.len(),
            });
        }
        let magic = read_u32(bytes, 0);
        if magic != REQUEST_MAGIC {
            return Err(ProtocolError::BadMagic(magic));
        }
        let version = read_u16(bytes, 4);
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let status = read_u16(bytes, 6);
        if status > STATUS_DEVICE_OPEN_FAILED {
            return Err(ProtocolError::BadStatus(status));
        }
        Ok(Self {
            status,
            errno: read_i32(bytes, 8),
            injected_addr: read_u64(bytes, 16),
        })
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    let mut value = [0u8; 2];
    value.copy_from_slice(&bytes[offset..offset + 2]);
    u16::from_le_bytes(value)
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    let mut value = [0u8; 4];
    value.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(value)
}

fn read_i32(bytes: &[u8], offset: usize) -> i32 {
    let mut value = [0u8; 4];
    value.copy_from_slice(&bytes[offset..offset + 4]);
    i32::from_le_bytes(value)
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    let mut value = [0u8; 8];
    value.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> CompanionRequest {
        CompanionRequest {
            pid: 0x1122_3344,
            uid: 10_123,
            start_time: 0x0102_0304_0506_0708,
            marker_addr: 0x0000_007f_1234_5678,
            inject_magic: 0x5452_314a_4e4a_4543,
            flags: 0,
        }
    }

    #[test]
    fn request_exact_wire_layout_and_roundtrip() {
        let req = sample_request();
        let bytes = req.encode();
        assert_eq!(bytes.len(), REQUEST_LEN);
        assert_eq!(&bytes[0..4], b"TR1J");
        assert_eq!(&bytes[4..6], &[1, 0]);
        assert_eq!(&bytes[6..8], &[48, 0]);
        assert_eq!(&bytes[8..12], &[0x44, 0x33, 0x22, 0x11]);
        assert_eq!(&bytes[12..16], &10_123u32.to_le_bytes());
        assert_eq!(CompanionRequest::decode(&bytes).unwrap(), req);
    }

    #[test]
    fn request_rejects_wrong_length_magic_version_and_size_field() {
        let bytes = sample_request().encode();
        assert!(matches!(
            CompanionRequest::decode(&bytes[..REQUEST_LEN - 1]),
            Err(ProtocolError::WrongLength {
                expected: 48,
                actual: 47
            })
        ));
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(matches!(
            CompanionRequest::decode(&extra),
            Err(ProtocolError::WrongLength {
                expected: 48,
                actual: 49
            })
        ));
        let mut bad_magic = bytes;
        bad_magic[0] = b'X';
        assert!(matches!(
            CompanionRequest::decode(&bad_magic),
            Err(ProtocolError::BadMagic(_))
        ));
        let mut bad_version = bytes;
        bad_version[4] = 2;
        assert!(matches!(
            CompanionRequest::decode(&bad_version),
            Err(ProtocolError::UnsupportedVersion(2))
        ));
        let mut bad_size = bytes;
        bad_size[6] = 47;
        assert!(matches!(
            CompanionRequest::decode(&bad_size),
            Err(ProtocolError::WrongLength {
                expected: 48,
                actual: 47
            })
        ));
    }

    #[test]
    fn response_exact_wire_layout_and_roundtrip() {
        let resp = CompanionResponse {
            status: STATUS_OK,
            errno: 0,
            injected_addr: 0x1000_0000_0000,
        };
        let bytes = resp.encode();
        assert_eq!(bytes.len(), RESPONSE_LEN);
        assert_eq!(&bytes[0..4], b"TR1J");
        assert_eq!(CompanionResponse::decode(&bytes).unwrap(), resp);
        let failed = CompanionResponse {
            status: STATUS_IOCTL_FAILED,
            errno: 16,
            injected_addr: 0,
        };
        assert_eq!(CompanionResponse::decode(&failed.encode()).unwrap(), failed);
    }

    #[test]
    fn response_rejects_wrong_length_bad_magic_version_and_status() {
        let bytes = CompanionResponse {
            status: STATUS_OK,
            errno: 0,
            injected_addr: 0,
        }
        .encode();
        assert!(matches!(
            CompanionResponse::decode(&bytes[..RESPONSE_LEN - 1]),
            Err(ProtocolError::WrongLength { .. })
        ));
        let mut bad_magic = bytes;
        bad_magic[0] = b'X';
        assert!(matches!(
            CompanionResponse::decode(&bad_magic),
            Err(ProtocolError::BadMagic(_))
        ));
        let mut bad_version = bytes;
        bad_version[4] = 9;
        assert!(matches!(
            CompanionResponse::decode(&bad_version),
            Err(ProtocolError::UnsupportedVersion(9))
        ));
        let mut bad_status = bytes;
        bad_status[6] = 99;
        assert!(matches!(
            CompanionResponse::decode(&bad_status),
            Err(ProtocolError::BadStatus(99))
        ));
    }
}
