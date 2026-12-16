// SPDX-License-Identifier: GPL-2.0-only

//! Userspace `External Linker / Broker` for trizygisk.
//!
//! The broker talks to `/dev/gki_linker`, supplied by `kernel_lkm`. It owns
//! the userspace half of the contract:
//!
//! * verify `(pid, start_time, uid, app label)` against `/proc` before a
//!   target is registered or bound;
//! * prepare and inspect the canonical per-view root below
//!   `/data/adb/gki_linker/views/<view_id>`;
//! * bind a target to one view generation and safely detach stale state.
//!
//! The kernel owns policy state and binding tokens. The broker owns actual
//! mount setup outside this crate. See `README.md` for the trust boundary.

#![forbid(unsafe_op_in_unsafe_fn)]

use std::fmt;
use std::io;

pub mod connector;
pub mod protocol;

pub use connector::{
    AppSelector, Binding, Bridge, DEFAULT_DEVICE_PATH, DeviceTransport, ExternalLinker,
    FixedViewStore, IoctlTransport, ProcessIdentity, ProcessProbe, ProcfsProbe, TargetRegistration,
    TargetStatus, ViewRegistration, ViewRoot, ViewStore,
};

/// Linux errno values used by the private bridge ABI.
pub mod errno {
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const EIO: i32 = 5;
    pub const EAGAIN: i32 = 11;
    pub const EBUSY: i32 = 16;
    pub const EEXIST: i32 = 17;
    pub const EINVAL: i32 = 22;
    pub const ENOTTY: i32 = 25;
    pub const ENOSPC: i32 = 28;
}

/// Errors returned by the external linker.
#[derive(Debug)]
pub enum LinkerError {
    /// A local operating-system call failed.
    Io {
        operation: &'static str,
        source: io::Error,
    },
    /// The kernel rejected an ioctl with a Linux errno.
    Kernel { operation: &'static str, errno: i32 },
    /// A mount-view or app-selection rule failed.
    Policy(String),
    /// A process no longer matches the expected app identity.
    Identity { pid: u32, reason: String },
    /// The kernel returned an ABI-inconsistent response.
    Protocol(String),
}

impl LinkerError {
    pub(crate) fn io(operation: &'static str, source: io::Error) -> Self {
        Self::Io { operation, source }
    }

    /// Returns the kernel errno when the kernel rejected the operation.
    pub fn errno(&self) -> Option<i32> {
        match self {
            Self::Kernel { errno, .. } => Some(*errno),
            _ => None,
        }
    }
}

impl fmt::Display for LinkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { operation, source } => write!(f, "{operation}: {source}"),
            Self::Kernel { operation, errno } => {
                write!(
                    f,
                    "{operation}: kernel rejected the request (errno {errno})"
                )
            }
            Self::Policy(reason) => write!(f, "policy: {reason}"),
            Self::Identity { pid, reason } => write!(f, "process {pid}: {reason}"),
            Self::Protocol(reason) => write!(f, "protocol: {reason}"),
        }
    }
}

impl std::error::Error for LinkerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
