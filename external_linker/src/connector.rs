// SPDX-License-Identifier: GPL-2.0-only

//! Ioctl transport, process/view probes and the high-level external linker.
//!
//! `Bridge` is the byte-level client for the private ioctl ABI.
//! `ExternalLinker` adds `/proc` identity checks, canonical view-root
//! checks, generation handling and safe cleanup of stale state.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_int;
#[cfg(target_os = "android")]
use std::ffi::c_uint as IoctlRequest;
#[cfg(not(target_os = "android"))]
use std::ffi::c_ulong as IoctlRequest;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::LinkerError;
use crate::errno;
use crate::protocol::{
    self, ABI_FLAG_STRICT_VIEW_ROOT, ABI_VERSION, AbiInfo, BindRequest, CAP_BIND, CAP_CALLER_TGID,
    CAP_FORCE_CLEANUP, CAP_TARGETS, CAP_VIEWS, DEVICE_NAME, GKI_LINKER_BIND, GKI_LINKER_GET_ABI,
    GKI_LINKER_TARGET_LOOKUP, GKI_LINKER_TARGET_REGISTER, GKI_LINKER_TARGET_REMOVE,
    GKI_LINKER_UNBIND, GKI_LINKER_VIEW_REGISTER, GKI_LINKER_VIEW_REMOVE, IOCTL_MAGIC,
    MAX_APP_ID_LEN, MAX_TARGETS, MAX_VIEWS, MIN_APP_UID, NAME_LEN, PATH_LEN, POLICY_PROFILE,
    POLICY_PROFILE_LEN, Plain, REQUIRED_CAPABILITIES, TargetKey, TargetLookup, TargetSpec,
    UnbindRequest, VIEW_KEY_FLAG_FORCE, ViewKey, ViewSpec,
};

/// Device node created by `kernel_lkm`.
pub const DEFAULT_DEVICE_PATH: &str = DEVICE_NAME;

#[cfg(target_os = "android")]
unsafe extern "C" {
    fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
}

#[cfg(not(target_os = "android"))]
unsafe extern "C" {
    fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
}

/// Raw byte transport for one ioctl request.
pub trait IoctlTransport {
    /// Sends `request` with `data` as the ioctl argument buffer.
    fn ioctl(&mut self, request: u32, data: &mut [u8]) -> io::Result<()>;
}

/// Transport backed by the `/dev/gki_linker` character device.
#[derive(Debug)]
pub struct DeviceTransport {
    file: File,
}

impl DeviceTransport {
    /// Opens the bridge device read/write.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LinkerError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.as_ref())
            .map_err(|source| LinkerError::io("open bridge device", source))?;
        Ok(Self { file })
    }
}

impl IoctlTransport for DeviceTransport {
    fn ioctl(&mut self, request: u32, data: &mut [u8]) -> io::Result<()> {
        // SAFETY: `fd` is owned by `self.file`, `data` is a valid writable
        // buffer for the duration of the call, and the request number comes
        // from the protocol constants matched to the buffer size.
        let result = unsafe {
            ioctl(
                self.file.as_raw_fd(),
                request as IoctlRequest,
                data.as_mut_ptr(),
            )
        };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

/// Low-level, typed client for the private `/dev/gki_linker` ABI.
pub struct Bridge<T: IoctlTransport> {
    transport: T,
}

impl<T: IoctlTransport> Bridge<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    fn call<V: Plain>(
        &mut self,
        operation: &'static str,
        request: u32,
        value: &mut V,
    ) -> Result<(), LinkerError> {
        let buffer = protocol::as_bytes_mut(value);
        self.transport.ioctl(request, buffer).map_err(|source| {
            let errno = source.raw_os_error().unwrap_or(errno::EIO);
            LinkerError::Kernel { operation, errno }
        })
    }

    /// Queries the ABI record without validating it.
    pub fn get_abi(&mut self) -> Result<AbiInfo, LinkerError> {
        let mut info: AbiInfo = protocol::zeroed();
        self.call("GET_ABI", GKI_LINKER_GET_ABI, &mut info)?;
        Ok(info)
    }

    /// Queries and validates the exact ABI and policy profile expected by
    /// this crate.
    pub fn verify_abi(&mut self) -> Result<AbiInfo, LinkerError> {
        let info = self.get_abi()?;

        if info.abi_version != ABI_VERSION {
            return Err(LinkerError::Protocol(format!(
                "kernel ABI version {} does not match expected {ABI_VERSION}",
                info.abi_version
            )));
        }
        if info.ioctl_magic != IOCTL_MAGIC {
            return Err(LinkerError::Protocol(format!(
                "kernel ioctl magic {:#x} does not match expected {IOCTL_MAGIC:#x}",
                info.ioctl_magic
            )));
        }
        if info.max_targets != MAX_TARGETS
            || info.max_views != MAX_VIEWS
            || info.path_max != PATH_LEN as u32
        {
            return Err(LinkerError::Protocol(format!(
                "kernel limits targets={} views={} path_max={} do not match expected \
                 targets={MAX_TARGETS} views={MAX_VIEWS} path_max={PATH_LEN}",
                info.max_targets, info.max_views, info.path_max
            )));
        }
        if info.flags & ABI_FLAG_STRICT_VIEW_ROOT == 0 {
            return Err(LinkerError::Protocol(
                "kernel does not advertise the strict view-root policy".to_owned(),
            ));
        }

        let expected_caps =
            CAP_VIEWS | CAP_TARGETS | CAP_BIND | CAP_FORCE_CLEANUP | CAP_CALLER_TGID;
        if info.capabilities & REQUIRED_CAPABILITIES != expected_caps {
            return Err(LinkerError::Protocol(format!(
                "kernel capabilities {:#x} do not include required {REQUIRED_CAPABILITIES:#x}",
                info.capabilities
            )));
        }

        if protocol::decode_field(&info.device_name)? != DEVICE_NAME {
            return Err(LinkerError::Protocol(
                "kernel device name does not match /dev/gki_linker".to_owned(),
            ));
        }
        if protocol::decode_field(&info.policy_profile)? != POLICY_PROFILE {
            return Err(LinkerError::Protocol(format!(
                "kernel policy profile does not match {POLICY_PROFILE:?}"
            )));
        }

        Ok(info)
    }

    pub fn register_view(&mut self, spec: &ViewSpec) -> Result<(), LinkerError> {
        let mut value = *spec;
        self.call("VIEW_REGISTER", GKI_LINKER_VIEW_REGISTER, &mut value)
    }

    pub fn remove_view(&mut self, key: &ViewKey) -> Result<(), LinkerError> {
        let mut value = *key;
        self.call("VIEW_REMOVE", GKI_LINKER_VIEW_REMOVE, &mut value)
    }

    pub fn register_target(&mut self, spec: &TargetSpec) -> Result<(), LinkerError> {
        let mut value = *spec;
        self.call("TARGET_REGISTER", GKI_LINKER_TARGET_REGISTER, &mut value)
    }

    pub fn lookup_target(&mut self, request: TargetLookup) -> Result<TargetLookup, LinkerError> {
        let mut value = request;
        self.call("TARGET_LOOKUP", GKI_LINKER_TARGET_LOOKUP, &mut value)?;
        Ok(value)
    }

    pub fn remove_target(&mut self, key: &TargetKey) -> Result<(), LinkerError> {
        let mut value = *key;
        self.call("TARGET_REMOVE", GKI_LINKER_TARGET_REMOVE, &mut value)
    }

    pub fn bind(&mut self, request: BindRequest) -> Result<BindRequest, LinkerError> {
        let mut value = request;
        self.call("BIND", GKI_LINKER_BIND, &mut value)?;
        Ok(value)
    }

    pub fn unbind(&mut self, request: &UnbindRequest) -> Result<(), LinkerError> {
        let mut value = *request;
        self.call("UNBIND", GKI_LINKER_UNBIND, &mut value)
    }
}

/// One observed process identity from `/proc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub uid: u32,
    /// Field 22 of `/proc/<pid>/stat`: start time in clock ticks since boot.
    pub start_time: u64,
    /// First NUL-separated argument of `/proc/<pid>/cmdline`.
    pub argv0: String,
}

/// Source of live process identity data.
pub trait ProcessProbe {
    fn inspect(&self, pid: u32) -> Result<ProcessIdentity, LinkerError>;
}

/// Real `/proc` process probe.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcfsProbe;

impl ProcfsProbe {
    fn read_proc(pid: u32, name: &str) -> Result<Vec<u8>, LinkerError> {
        let path = format!("/proc/{pid}/{name}");
        match fs::read(&path) {
            Ok(data) => Ok(data),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Err(LinkerError::Identity {
                pid,
                reason: format!("process disappeared while reading {name}"),
            }),
            Err(source) => Err(LinkerError::io("read /proc entry", source)),
        }
    }
}

impl ProcessProbe for ProcfsProbe {
    fn inspect(&self, pid: u32) -> Result<ProcessIdentity, LinkerError> {
        if pid <= 1 {
            return Err(LinkerError::Identity {
                pid,
                reason: "pid must be greater than 1".to_owned(),
            });
        }

        let stat = Self::read_proc(pid, "stat")?;
        let (state, start_time) = parse_proc_stat(pid, &stat)?;
        if matches!(state, b'Z' | b'X' | b'x') {
            return Err(LinkerError::Identity {
                pid,
                reason: "process is a zombie or dead".to_owned(),
            });
        }

        let status = Self::read_proc(pid, "status")?;
        let uid = parse_status_uid(&status).ok_or_else(|| LinkerError::Identity {
            pid,
            reason: "effective UID is missing from /proc status".to_owned(),
        })?;
        if uid < MIN_APP_UID {
            return Err(LinkerError::Identity {
                pid,
                reason: format!("uid {uid} is below the app range (minimum {MIN_APP_UID})"),
            });
        }

        let cmdline = Self::read_proc(pid, "cmdline")?;
        let first = cmdline.split(|&byte| byte == 0).next().unwrap_or(&[]);
        if first.is_empty() {
            return Err(LinkerError::Identity {
                pid,
                reason: "empty cmdline (kernel thread or zombie)".to_owned(),
            });
        }
        let argv0 = String::from_utf8(first.to_vec()).map_err(|_| LinkerError::Identity {
            pid,
            reason: "cmdline argv[0] is not UTF-8".to_owned(),
        })?;

        Ok(ProcessIdentity {
            pid,
            uid,
            start_time,
            argv0,
        })
    }
}

fn parse_proc_stat(pid: u32, data: &[u8]) -> Result<(u8, u64), LinkerError> {
    // The comm field may contain spaces and parentheses; the last ')' ends it.
    let close =
        data.iter()
            .rposition(|&byte| byte == b')')
            .ok_or_else(|| LinkerError::Identity {
                pid,
                reason: "malformed /proc stat: missing comm terminator".to_owned(),
            })?;
    let rest = data.get(close + 1..).ok_or_else(|| LinkerError::Identity {
        pid,
        reason: "malformed /proc stat: truncated after comm".to_owned(),
    })?;

    let fields: Vec<&[u8]> = rest
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .collect();

    // fields[0] is field 3 (state); fields[19] is field 22 (starttime).
    let state = fields
        .first()
        .and_then(|field| field.first())
        .copied()
        .ok_or_else(|| LinkerError::Identity {
            pid,
            reason: "malformed /proc stat: missing state".to_owned(),
        })?;
    let start_raw = fields.get(19).ok_or_else(|| LinkerError::Identity {
        pid,
        reason: "malformed /proc stat: missing starttime".to_owned(),
    })?;
    let start_time = parse_ascii_u64(start_raw).ok_or_else(|| LinkerError::Identity {
        pid,
        reason: "malformed /proc stat: invalid starttime".to_owned(),
    })?;
    if start_time == 0 {
        return Err(LinkerError::Identity {
            pid,
            reason: "starttime is zero".to_owned(),
        });
    }

    Ok((state, start_time))
}

fn parse_status_uid(data: &[u8]) -> Option<u32> {
    for line in data.split(|&byte| byte == b'\n') {
        let Some(rest) = line.strip_prefix(b"Uid:") else {
            continue;
        };
        let mut values = rest
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|field| !field.is_empty());
        let _real_uid = values.next()?;
        let effective_uid = values.next()?;
        return parse_ascii_u32(effective_uid);
    }
    None
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    core::str::from_utf8(bytes).ok()?.parse::<u32>().ok()
}

fn parse_ascii_u64(bytes: &[u8]) -> Option<u64> {
    core::str::from_utf8(bytes).ok()?.parse::<u64>().ok()
}

fn process_matches_app(app_id: &str, argv0: &str) -> bool {
    argv0 == app_id
        || argv0
            .strip_prefix(app_id)
            .is_some_and(|rest| rest.starts_with(':'))
}

/// Selector for the Android app process that may be linked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSelector {
    app_id: String,
    uid: u32,
}

impl AppSelector {
    /// Validates the package label and requires an app UID (`>= 10000`).
    pub fn new(app_id: impl Into<String>, uid: u32) -> Result<Self, LinkerError> {
        let app_id = app_id.into();
        protocol::validate_app_id_str(&app_id)?;
        if uid < MIN_APP_UID {
            return Err(LinkerError::Policy(format!(
                "selector uid {uid} is below the app range (minimum {MIN_APP_UID})"
            )));
        }
        Ok(Self { app_id, uid })
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    pub fn uid(&self) -> u32 {
        self.uid
    }
}

/// Inode identity and canonical path of one prepared view root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewRoot {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
}

/// Source of prepared view-root directories.
pub trait ViewStore {
    /// Creates the canonical root when missing and returns its identity.
    fn ensure(&self, view_id: u64) -> Result<ViewRoot, LinkerError>;
    /// Re-inspects an existing root without creating it.
    fn inspect(&self, view_id: u64) -> Result<ViewRoot, LinkerError>;
}

/// Real view store rooted at `/data/adb/gki_linker/views/<view_id>`.
///
/// The base directory is assumed to be controlled by the root broker. This
/// type never accepts a caller-supplied base path.
#[derive(Debug, Clone, Copy, Default)]
pub struct FixedViewStore;

impl FixedViewStore {
    pub const fn new() -> Self {
        Self
    }

    fn expected_path(view_id: u64) -> Result<PathBuf, LinkerError> {
        Ok(PathBuf::from(protocol::expected_view_root(view_id)?))
    }
}

impl ViewStore for FixedViewStore {
    fn ensure(&self, view_id: u64) -> Result<ViewRoot, LinkerError> {
        let expected = Self::expected_path(view_id)?;

        match fs::symlink_metadata(&expected) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(LinkerError::Policy(format!(
                        "view root {} must be a real directory, not a symlink or file",
                        expected.display()
                    )));
                }
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(&expected)
                    .map_err(|source| LinkerError::io("create view root", source))?;
            }
            Err(source) => return Err(LinkerError::io("inspect view root", source)),
        }

        fs::set_permissions(&expected, fs::Permissions::from_mode(0o700))
            .map_err(|source| LinkerError::io("set view root permissions", source))?;

        self.inspect(view_id)
    }

    fn inspect(&self, view_id: u64) -> Result<ViewRoot, LinkerError> {
        let expected = Self::expected_path(view_id)?;
        let link_meta = fs::symlink_metadata(&expected)
            .map_err(|source| LinkerError::io("inspect view root", source))?;

        if link_meta.file_type().is_symlink() || !link_meta.file_type().is_dir() {
            return Err(LinkerError::Policy(format!(
                "view root {} must be a real directory, not a symlink or file",
                expected.display()
            )));
        }

        let canonical = fs::canonicalize(&expected)
            .map_err(|source| LinkerError::io("canonicalize view root", source))?;
        if canonical != expected {
            return Err(LinkerError::Policy(format!(
                "view root {} resolves to {}, outside its canonical location",
                expected.display(),
                canonical.display()
            )));
        }

        let meta =
            fs::metadata(&canonical).map_err(|source| LinkerError::io("stat view root", source))?;
        if !meta.is_dir() {
            return Err(LinkerError::Policy(format!(
                "view root {} is not a directory",
                expected.display()
            )));
        }

        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(LinkerError::Policy(format!(
                "view root {} has permissions {mode:04o}; expected 0700",
                expected.display()
            )));
        }

        Ok(ViewRoot {
            path: expected,
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
}

/// Result of registering a view with the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewRegistration {
    pub view_id: u64,
    pub generation: u64,
    pub root: PathBuf,
    pub root_dev: u64,
    pub root_ino: u64,
}

/// Verified target identity stored in the broker and kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetRegistration {
    pub pid: u32,
    pub uid: u32,
    pub start_time: u64,
    pub app_id: String,
    pub view_id: u64,
}

/// Active binding token and its view generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub target: TargetRegistration,
    pub view_generation: u64,
    pub binding_id: u64,
    pub linker_pid: u32,
}

/// Kernel view of one target, including optional active binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetStatus {
    pub registration: TargetRegistration,
    pub view_generation: u64,
    pub binding: Option<Binding>,
}

/// High-level external linker / broker.
pub struct ExternalLinker<T, P = ProcfsProbe, V = FixedViewStore>
where
    T: IoctlTransport,
    P: ProcessProbe,
    V: ViewStore,
{
    bridge: Bridge<T>,
    probe: P,
    views: V,
    abi: AbiInfo,
    cached_views: BTreeMap<u64, ViewSpec>,
    targets: BTreeMap<(u32, u64), TargetRegistration>,
}

impl ExternalLinker<DeviceTransport, ProcfsProbe, FixedViewStore> {
    /// Opens `/dev/gki_linker` and verifies the kernel ABI.
    pub fn open_device() -> Result<Self, LinkerError> {
        let transport = DeviceTransport::open(DEFAULT_DEVICE_PATH)?;
        Self::new(transport, ProcfsProbe, FixedViewStore::new())
    }
}

impl<T, P, V> ExternalLinker<T, P, V>
where
    T: IoctlTransport,
    P: ProcessProbe,
    V: ViewStore,
{
    /// Creates a broker over custom transport/probe/view components and
    /// checks the kernel ABI immediately.
    pub fn new(transport: T, probe: P, views: V) -> Result<Self, LinkerError> {
        let mut bridge = Bridge::new(transport);
        let abi = bridge.verify_abi()?;
        Ok(Self {
            bridge,
            probe,
            views,
            abi,
            cached_views: BTreeMap::new(),
            targets: BTreeMap::new(),
        })
    }

    pub fn abi(&self) -> &AbiInfo {
        &self.abi
    }

    fn verify_app_identity(
        &self,
        pid: u32,
        selector: &AppSelector,
    ) -> Result<ProcessIdentity, LinkerError> {
        let identity = self.probe.inspect(pid)?;
        if identity.uid != selector.uid() {
            return Err(LinkerError::Identity {
                pid,
                reason: format!(
                    "uid mismatch: expected {}, found {}",
                    selector.uid(),
                    identity.uid
                ),
            });
        }
        if !process_matches_app(selector.app_id(), &identity.argv0) {
            return Err(LinkerError::Identity {
                pid,
                reason: format!(
                    "app mismatch: expected {:?}, found argv[0] {:?}",
                    selector.app_id(),
                    identity.argv0
                ),
            });
        }
        Ok(identity)
    }

    /// Registers or refreshes a view. A higher generation invalidates all
    /// existing bindings of that view in the kernel.
    pub fn register_view(
        &mut self,
        view_id: u64,
        generation: u64,
    ) -> Result<ViewRegistration, LinkerError> {
        if generation == 0 {
            return Err(LinkerError::Policy(
                "view generation must be greater than zero".to_owned(),
            ));
        }

        let expected = protocol::expected_view_root(view_id)?;
        let root = self.views.ensure(view_id)?;
        if root.path != Path::new(&expected) {
            return Err(LinkerError::Policy(format!(
                "view store returned {} for view {view_id}; expected {expected}",
                root.path.display()
            )));
        }
        if root.ino == 0 {
            return Err(LinkerError::Policy(format!(
                "view root {} has inode 0",
                root.path.display()
            )));
        }

        let spec = ViewSpec {
            abi_version: ABI_VERSION,
            flags: 0,
            view_id,
            generation,
            root_dev: root.dev,
            root_ino: root.ino,
            root_path: protocol::view_root_bytes(view_id)?,
        };
        protocol::validate_view_root(view_id, &spec.root_path)?;

        self.bridge.register_view(&spec)?;
        self.cached_views.insert(view_id, spec);

        Ok(ViewRegistration {
            view_id,
            generation,
            root: root.path,
            root_dev: root.dev,
            root_ino: root.ino,
        })
    }

    /// Verifies a live app process against `selector` and registers its
    /// `(pid, start_time, uid)` identity under `view_id`.
    pub fn register_target(
        &mut self,
        pid: u32,
        selector: &AppSelector,
        view_id: u64,
    ) -> Result<TargetRegistration, LinkerError> {
        if view_id == 0 {
            return Err(LinkerError::Policy(
                "view_id must be greater than zero".to_owned(),
            ));
        }

        let identity = self.verify_app_identity(pid, selector)?;
        protocol::validate_target_identity(pid, identity.uid, identity.start_time)?;

        let spec = TargetSpec {
            abi_version: ABI_VERSION,
            flags: 0,
            pid,
            uid: identity.uid,
            start_time: identity.start_time,
            view_id,
            app_id: protocol::encode_app_id(selector.app_id())?,
            reserved: 0,
        };
        self.bridge.register_target(&spec)?;

        let registration = TargetRegistration {
            pid,
            uid: identity.uid,
            start_time: identity.start_time,
            app_id: selector.app_id().to_owned(),
            view_id,
        };
        self.targets
            .insert((pid, identity.start_time), registration.clone());
        Ok(registration)
    }

    fn cleanup_stale_target(&mut self, target: &TargetRegistration) -> Result<(), LinkerError> {
        self.detach_target(target)
    }

    fn verify_registered_target(
        &mut self,
        target: &TargetRegistration,
    ) -> Result<ProcessIdentity, LinkerError> {
        let inspected = self.probe.inspect(target.pid);

        let identity = match inspected {
            Ok(identity) => identity,
            Err(err @ LinkerError::Identity { .. }) => {
                self.cleanup_stale_target(target)?;
                return Err(err);
            }
            Err(err) => return Err(err),
        };

        if identity.start_time != target.start_time
            || identity.uid != target.uid
            || !process_matches_app(&target.app_id, &identity.argv0)
        {
            let reason = format!(
                "identity changed: expected uid={} start_time={}, found uid={} start_time={} argv[0]={:?}",
                target.uid, target.start_time, identity.uid, identity.start_time, identity.argv0
            );
            self.cleanup_stale_target(target)?;
            return Err(LinkerError::Identity {
                pid: target.pid,
                reason,
            });
        }

        Ok(identity)
    }

    /// Binds a verified target to the current generation of its view.
    ///
    /// The process is re-probed and the view root is re-inspected first.
    /// Stale process identity or changed root is rejected; stale kernel
    /// target state is removed before returning the identity error.
    pub fn bind(&mut self, target: &TargetRegistration) -> Result<Binding, LinkerError> {
        self.verify_registered_target(target)?;

        let Some(cached) = self.cached_views.get(&target.view_id).copied() else {
            return Err(LinkerError::Protocol(format!(
                "view {} is not registered by this linker; call register_view first",
                target.view_id
            )));
        };

        let expected = protocol::expected_view_root(target.view_id)?;
        let root = self.views.inspect(target.view_id)?;
        if root.path != Path::new(&expected)
            || root.dev != cached.root_dev
            || root.ino != cached.root_ino
        {
            return Err(LinkerError::Policy(format!(
                "view {} root changed or moved; register a new view generation before binding",
                target.view_id
            )));
        }

        let caller = std::process::id();
        let request = BindRequest {
            abi_version: ABI_VERSION,
            flags: 0,
            pid: target.pid,
            reserved0: 0,
            start_time: target.start_time,
            view_id: target.view_id,
            view_generation: cached.generation,
            linker_pid: caller,
            reserved1: 0,
            binding_id: 0,
        };

        let response = self.bridge.bind(request)?;
        if response.abi_version != ABI_VERSION
            || response.flags != 0
            || response.reserved0 != 0
            || response.reserved1 != 0
            || response.pid != target.pid
            || response.start_time != target.start_time
            || response.view_id != target.view_id
            || response.view_generation != cached.generation
            || response.linker_pid != caller
            || response.binding_id == 0
        {
            return Err(LinkerError::Protocol(
                "kernel returned an inconsistent BIND response".to_owned(),
            ));
        }

        Ok(Binding {
            target: target.clone(),
            view_generation: cached.generation,
            binding_id: response.binding_id,
            linker_pid: caller,
        })
    }

    /// Looks up the current live process instance by pid.
    pub fn lookup(&mut self, pid: u32) -> Result<TargetStatus, LinkerError> {
        let identity = self.probe.inspect(pid)?;

        let request = TargetLookup {
            abi_version: ABI_VERSION,
            flags: 0,
            pid,
            uid: 0,
            start_time: identity.start_time,
            view_id: 0,
            view_generation: 0,
            binding_id: 0,
            binding_linker_pid: 0,
            reserved0: 0,
            binding_view_generation: 0,
            app_id: [0u8; NAME_LEN],
        };

        let response = self.bridge.lookup_target(request)?;
        if response.abi_version != ABI_VERSION
            || response.pid != pid
            || response.start_time != identity.start_time
            || response.uid != identity.uid
            || response.view_id == 0
            || response.view_generation == 0
            || response.reserved0 != 0
        {
            return Err(LinkerError::Protocol(
                "kernel returned an inconsistent TARGET_LOOKUP response".to_owned(),
            ));
        }

        let app_id = protocol::decode_app_id(&response.app_id)?;
        let registration = TargetRegistration {
            pid,
            uid: response.uid,
            start_time: response.start_time,
            app_id,
            view_id: response.view_id,
        };

        let binding = if response.binding_id != 0 {
            if response.binding_linker_pid == 0
                || response.binding_view_generation != response.view_generation
            {
                return Err(LinkerError::Protocol(
                    "kernel returned an inconsistent binding state".to_owned(),
                ));
            }
            Some(Binding {
                target: registration.clone(),
                view_generation: response.binding_view_generation,
                binding_id: response.binding_id,
                linker_pid: response.binding_linker_pid,
            })
        } else {
            if response.binding_linker_pid != 0 || response.binding_view_generation != 0 {
                return Err(LinkerError::Protocol(
                    "kernel returned stale fields for an unbound target".to_owned(),
                ));
            }
            None
        };

        self.targets.insert(
            (registration.pid, registration.start_time),
            registration.clone(),
        );

        Ok(TargetStatus {
            registration,
            view_generation: response.view_generation,
            binding,
        })
    }

    /// Removes a binding. Missing or superseded bindings count as success so
    /// cleanup is idempotent.
    pub fn unbind(&mut self, binding: &Binding) -> Result<(), LinkerError> {
        let request = UnbindRequest {
            abi_version: ABI_VERSION,
            flags: 0,
            pid: binding.target.pid,
            reserved0: 0,
            start_time: binding.target.start_time,
            binding_id: binding.binding_id,
            linker_pid: std::process::id(),
            reserved1: 0,
        };

        match self.bridge.unbind(&request) {
            Ok(()) => Ok(()),
            Err(LinkerError::Kernel {
                errno: errno::ENOENT | errno::EAGAIN,
                ..
            }) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Removes a target and any binding attached to it. Missing targets
    /// count as success so stale cleanup is idempotent.
    pub fn detach_target(&mut self, target: &TargetRegistration) -> Result<(), LinkerError> {
        let request = TargetKey {
            abi_version: ABI_VERSION,
            flags: 0,
            pid: target.pid,
            reserved0: 0,
            start_time: target.start_time,
        };

        match self.bridge.remove_target(&request) {
            Ok(()) => {}
            Err(LinkerError::Kernel {
                errno: errno::ENOENT,
                ..
            }) => {}
            Err(err) => return Err(err),
        }

        self.targets.remove(&(target.pid, target.start_time));
        Ok(())
    }

    /// Removes a view. Without `force`, an in-use view is rejected with
    /// `EBUSY`; with `force`, the kernel cascades targets and bindings.
    /// A missing view counts as success.
    pub fn remove_view(
        &mut self,
        view_id: u64,
        expected_generation: Option<u64>,
        force: bool,
    ) -> Result<(), LinkerError> {
        let request = ViewKey {
            abi_version: ABI_VERSION,
            flags: if force { VIEW_KEY_FLAG_FORCE } else { 0 },
            view_id,
            generation: expected_generation.unwrap_or(0),
        };

        match self.bridge.remove_view(&request) {
            Ok(()) => {}
            Err(LinkerError::Kernel {
                errno: errno::ENOENT,
                ..
            }) => {}
            Err(err) => return Err(err),
        }

        self.cached_views.remove(&view_id);
        self.targets.retain(|_, target| target.view_id != view_id);
        Ok(())
    }

    /// Tears down all state known to this linker.
    ///
    /// Graceful mode detaches each known target, then removes each known
    /// view. Force mode asks the kernel to cascade each known view and
    /// retries with no generation guard if a newer generation replaced it.
    pub fn shutdown(&mut self, force: bool) -> Result<(), LinkerError> {
        if force {
            let mut view_ids = BTreeSet::new();
            view_ids.extend(self.cached_views.keys().copied());
            view_ids.extend(self.targets.values().map(|target| target.view_id));

            for view_id in view_ids {
                let generation = self.cached_views.get(&view_id).map(|spec| spec.generation);
                match self.remove_view(view_id, generation, true) {
                    Err(LinkerError::Kernel {
                        errno: errno::EAGAIN,
                        ..
                    }) if generation.is_some() => {
                        self.remove_view(view_id, None, true)?;
                    }
                    result => result?,
                }
            }

            self.cached_views.clear();
            self.targets.clear();
            return Ok(());
        }

        let targets: Vec<TargetRegistration> = self.targets.values().cloned().collect();
        for target in &targets {
            self.detach_target(target)?;
        }

        let views: Vec<(u64, u64)> = self
            .cached_views
            .iter()
            .map(|(&view_id, spec)| (view_id, spec.generation))
            .collect();
        for (view_id, generation) in views {
            self.remove_view(view_id, Some(generation), false)?;
        }

        Ok(())
    }
}

// Keep the ABI constants import used even when feature-gated compile paths
// change; these assertions also catch accidental protocol drift at compile time.
const _: () = {
    assert!(NAME_LEN == protocol::NAME_LEN);
    assert!(PATH_LEN == protocol::PATH_LEN);
    assert!(POLICY_PROFILE_LEN == protocol::POLICY_PROFILE_LEN);
    assert!(MAX_APP_ID_LEN + 1 == NAME_LEN);
    assert!(REQUIRED_CAPABILITIES == protocol::REQUIRED_CAPABILITIES);
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct SharedKernel(Arc<Mutex<MockKernel>>);

    impl IoctlTransport for SharedKernel {
        fn ioctl(&mut self, request: u32, data: &mut [u8]) -> io::Result<()> {
            self.0.lock().unwrap().ioctl(request, data)
        }
    }

    #[derive(Clone)]
    struct SharedProbe(Arc<Mutex<Option<ProcessIdentity>>>);

    impl ProcessProbe for SharedProbe {
        fn inspect(&self, pid: u32) -> Result<ProcessIdentity, LinkerError> {
            let guard = self.0.lock().unwrap();
            match guard.as_ref() {
                Some(identity) if identity.pid == pid => Ok(identity.clone()),
                Some(identity) => Err(LinkerError::Identity {
                    pid,
                    reason: format!("mock only knows pid {}", identity.pid),
                }),
                None => Err(LinkerError::Identity {
                    pid,
                    reason: "process is not running".to_owned(),
                }),
            }
        }
    }

    #[derive(Clone)]
    struct FakeViews(Arc<Mutex<BTreeMap<u64, ViewRoot>>>);

    impl ViewStore for FakeViews {
        fn ensure(&self, view_id: u64) -> Result<ViewRoot, LinkerError> {
            let path = PathBuf::from(protocol::expected_view_root(view_id)?);
            let mut views = self.0.lock().unwrap();
            Ok(views
                .entry(view_id)
                .or_insert_with(|| ViewRoot {
                    path,
                    dev: 7,
                    ino: 1000 + view_id,
                })
                .clone())
        }

        fn inspect(&self, view_id: u64) -> Result<ViewRoot, LinkerError> {
            self.0
                .lock()
                .unwrap()
                .get(&view_id)
                .cloned()
                .ok_or_else(|| LinkerError::Policy("view root is missing".to_owned()))
        }
    }

    #[derive(Clone)]
    struct MockTarget {
        spec: TargetSpec,
        binding_id: u64,
        binding_linker_pid: u32,
        binding_view_generation: u64,
    }

    struct MockKernel {
        views: BTreeMap<u64, ViewSpec>,
        targets: BTreeMap<(u32, u64), MockTarget>,
        next_binding_id: u64,
        abi_version: u32,
    }

    impl MockKernel {
        fn new() -> Self {
            Self {
                views: BTreeMap::new(),
                targets: BTreeMap::new(),
                next_binding_id: 1,
                abi_version: ABI_VERSION,
            }
        }

        fn abi_info(&self) -> AbiInfo {
            let mut device_name = [0u8; protocol::DEVICE_NAME_LEN];
            device_name[..DEVICE_NAME.len()].copy_from_slice(DEVICE_NAME.as_bytes());
            let mut policy_profile = [0u8; POLICY_PROFILE_LEN];
            policy_profile[..POLICY_PROFILE.len()].copy_from_slice(POLICY_PROFILE.as_bytes());
            AbiInfo {
                abi_version: self.abi_version,
                ioctl_magic: IOCTL_MAGIC,
                max_targets: MAX_TARGETS,
                max_views: MAX_VIEWS,
                path_max: PATH_LEN as u32,
                flags: ABI_FLAG_STRICT_VIEW_ROOT,
                device_name,
                policy_profile,
                capabilities: REQUIRED_CAPABILITIES,
            }
        }

        fn dispatch(&mut self, request: u32, data: &mut [u8]) -> Result<(), i32> {
            match request {
                GKI_LINKER_GET_ABI => {
                    write_payload(data, &self.abi_info());
                    Ok(())
                }
                GKI_LINKER_VIEW_REGISTER => {
                    let spec: ViewSpec = read_payload(data);
                    self.view_register(spec)
                }
                GKI_LINKER_VIEW_REMOVE => {
                    let key: ViewKey = read_payload(data);
                    self.view_remove(key)
                }
                GKI_LINKER_TARGET_REGISTER => {
                    let spec: TargetSpec = read_payload(data);
                    self.target_register(spec)
                }
                GKI_LINKER_TARGET_LOOKUP => {
                    let request: TargetLookup = read_payload(data);
                    let response = self.target_lookup(request)?;
                    write_payload(data, &response);
                    Ok(())
                }
                GKI_LINKER_TARGET_REMOVE => {
                    let key: TargetKey = read_payload(data);
                    self.target_remove(key)
                }
                GKI_LINKER_BIND => {
                    let request: BindRequest = read_payload(data);
                    let response = self.bind(request)?;
                    write_payload(data, &response);
                    Ok(())
                }
                GKI_LINKER_UNBIND => {
                    let request: UnbindRequest = read_payload(data);
                    self.unbind(request)
                }
                _ => Err(errno::ENOTTY),
            }
        }

        fn view_register(&mut self, spec: ViewSpec) -> Result<(), i32> {
            if spec.abi_version != ABI_VERSION
                || spec.flags != 0
                || spec.generation == 0
                || spec.root_ino == 0
            {
                return Err(errno::EINVAL);
            }
            if protocol::validate_view_root(spec.view_id, &spec.root_path).is_err() {
                return Err(errno::EINVAL);
            }

            if let Some(current) = self.views.get(&spec.view_id).copied() {
                if spec.generation < current.generation {
                    return Err(errno::EAGAIN);
                }
                if spec.generation == current.generation {
                    return if current.root_dev == spec.root_dev
                        && current.root_ino == spec.root_ino
                        && current.root_path == spec.root_path
                    {
                        Ok(())
                    } else {
                        Err(errno::EEXIST)
                    };
                }
                for target in self.targets.values_mut() {
                    if target.spec.view_id == spec.view_id {
                        target.binding_id = 0;
                        target.binding_linker_pid = 0;
                        target.binding_view_generation = 0;
                    }
                }
                self.views.insert(spec.view_id, spec);
                return Ok(());
            }

            if self.views.len() >= MAX_VIEWS as usize {
                return Err(errno::ENOSPC);
            }
            self.views.insert(spec.view_id, spec);
            Ok(())
        }

        fn view_remove(&mut self, key: ViewKey) -> Result<(), i32> {
            if key.abi_version != ABI_VERSION
                || key.view_id == 0
                || key.flags & !VIEW_KEY_FLAG_FORCE != 0
            {
                return Err(errno::EINVAL);
            }
            let Some(current) = self.views.get(&key.view_id).copied() else {
                return Err(errno::ENOENT);
            };
            if key.generation != 0 && key.generation != current.generation {
                return Err(errno::EAGAIN);
            }

            let users = self
                .targets
                .values()
                .filter(|target| target.spec.view_id == key.view_id)
                .count();
            if users > 0 && key.flags & VIEW_KEY_FLAG_FORCE == 0 {
                return Err(errno::EBUSY);
            }
            if key.flags & VIEW_KEY_FLAG_FORCE != 0 {
                self.targets
                    .retain(|_, target| target.spec.view_id != key.view_id);
            }
            self.views.remove(&key.view_id);
            Ok(())
        }

        fn target_register(&mut self, spec: TargetSpec) -> Result<(), i32> {
            if spec.abi_version != ABI_VERSION
                || spec.flags != 0
                || spec.reserved != 0
                || spec.view_id == 0
            {
                return Err(errno::EINVAL);
            }
            protocol::validate_target_identity(spec.pid, spec.uid, spec.start_time)
                .map_err(|_| errno::EINVAL)?;
            protocol::decode_app_id(&spec.app_id).map_err(|_| errno::EINVAL)?;
            if !self.views.contains_key(&spec.view_id) {
                return Err(errno::ENOENT);
            }

            self.targets.retain(|&(pid, start_time), _| {
                !(pid == spec.pid && start_time != spec.start_time)
            });

            let key = (spec.pid, spec.start_time);
            if let Some(current) = self.targets.get_mut(&key) {
                if current.binding_id != 0 {
                    return if current.spec.view_id == spec.view_id
                        && current.spec.uid == spec.uid
                        && current.spec.flags == spec.flags
                        && current.spec.app_id == spec.app_id
                    {
                        Ok(())
                    } else {
                        Err(errno::EBUSY)
                    };
                }
                current.spec = spec;
                return Ok(());
            }

            if self.targets.len() >= MAX_TARGETS as usize {
                return Err(errno::ENOSPC);
            }
            self.targets.insert(
                key,
                MockTarget {
                    spec,
                    binding_id: 0,
                    binding_linker_pid: 0,
                    binding_view_generation: 0,
                },
            );
            Ok(())
        }

        fn target_lookup(&self, request: TargetLookup) -> Result<TargetLookup, i32> {
            if request.abi_version != ABI_VERSION || request.flags != 0 {
                return Err(errno::EINVAL);
            }
            protocol::validate_target_key(request.pid, request.start_time)
                .map_err(|_| errno::EINVAL)?;

            let Some(target) = self.targets.get(&(request.pid, request.start_time)) else {
                return Err(errno::ENOENT);
            };
            let Some(view) = self.views.get(&target.spec.view_id) else {
                return Err(errno::ENOENT);
            };

            Ok(TargetLookup {
                abi_version: ABI_VERSION,
                flags: target.spec.flags,
                pid: target.spec.pid,
                uid: target.spec.uid,
                start_time: target.spec.start_time,
                view_id: target.spec.view_id,
                view_generation: view.generation,
                binding_id: target.binding_id,
                binding_linker_pid: target.binding_linker_pid,
                reserved0: 0,
                binding_view_generation: target.binding_view_generation,
                app_id: target.spec.app_id,
            })
        }

        fn target_remove(&mut self, key: TargetKey) -> Result<(), i32> {
            if key.abi_version != ABI_VERSION || key.flags != 0 || key.reserved0 != 0 {
                return Err(errno::EINVAL);
            }
            protocol::validate_target_key(key.pid, key.start_time).map_err(|_| errno::EINVAL)?;
            if self.targets.remove(&(key.pid, key.start_time)).is_some() {
                Ok(())
            } else {
                Err(errno::ENOENT)
            }
        }

        fn bind(&mut self, request: BindRequest) -> Result<BindRequest, i32> {
            if request.abi_version != ABI_VERSION
                || request.flags != 0
                || request.reserved0 != 0
                || request.reserved1 != 0
                || request.view_id == 0
                || request.view_generation == 0
                || request.linker_pid == 0
            {
                return Err(errno::EINVAL);
            }
            protocol::validate_target_key(request.pid, request.start_time)
                .map_err(|_| errno::EINVAL)?;

            let key = (request.pid, request.start_time);
            let current = self.targets.get(&key).cloned().ok_or(errno::ENOENT)?;
            if current.spec.view_id != request.view_id {
                return Err(errno::EINVAL);
            }
            if current.binding_id != 0 {
                return Err(errno::EBUSY);
            }
            let view = self
                .views
                .get(&current.spec.view_id)
                .copied()
                .ok_or(errno::ENOENT)?;
            if view.generation != request.view_generation {
                return Err(errno::EAGAIN);
            }

            let binding_id = self.next_binding_id;
            self.next_binding_id = self.next_binding_id.wrapping_add(1);
            if self.next_binding_id == 0 {
                self.next_binding_id = 1;
            }

            let target = self.targets.get_mut(&key).ok_or(errno::ENOENT)?;
            target.binding_id = binding_id;
            target.binding_linker_pid = request.linker_pid;
            target.binding_view_generation = view.generation;

            let mut response = request;
            response.binding_id = binding_id;
            Ok(response)
        }

        fn unbind(&mut self, request: UnbindRequest) -> Result<(), i32> {
            if request.abi_version != ABI_VERSION
                || request.flags != 0
                || request.reserved0 != 0
                || request.reserved1 != 0
                || request.binding_id == 0
                || request.linker_pid == 0
            {
                return Err(errno::EINVAL);
            }
            protocol::validate_target_key(request.pid, request.start_time)
                .map_err(|_| errno::EINVAL)?;

            let Some(target) = self.targets.get_mut(&(request.pid, request.start_time)) else {
                return Err(errno::ENOENT);
            };
            if target.binding_id == 0 {
                return Err(errno::ENOENT);
            }
            if target.binding_id != request.binding_id {
                return Err(errno::EAGAIN);
            }
            target.binding_id = 0;
            target.binding_linker_pid = 0;
            target.binding_view_generation = 0;
            Ok(())
        }

        fn ioctl(&mut self, request: u32, data: &mut [u8]) -> io::Result<()> {
            self.dispatch(request, data)
                .map_err(io::Error::from_raw_os_error)
        }
    }

    fn read_payload<T: Plain>(data: &[u8]) -> T {
        assert_eq!(data.len(), core::mem::size_of::<T>());
        // SAFETY: The mock only receives correctly sized, aligned Plain
        // payloads from Bridge.
        unsafe { core::ptr::read_unaligned(data.as_ptr().cast::<T>()) }
    }

    fn write_payload<T: Plain>(data: &mut [u8], value: &T) {
        assert_eq!(data.len(), core::mem::size_of::<T>());
        // SAFETY: Source is a valid Plain value of exactly data.len() bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(
                core::ptr::from_ref(value).cast::<u8>(),
                data.as_mut_ptr(),
                core::mem::size_of::<T>(),
            );
        }
    }

    type TestLinker = ExternalLinker<SharedKernel, SharedProbe, FakeViews>;

    struct Harness {
        linker: TestLinker,
        kernel: Arc<Mutex<MockKernel>>,
        process: Arc<Mutex<Option<ProcessIdentity>>>,
        views: Arc<Mutex<BTreeMap<u64, ViewRoot>>>,
    }

    impl Harness {
        fn new() -> Self {
            let kernel = Arc::new(Mutex::new(MockKernel::new()));
            let process = Arc::new(Mutex::new(Some(ProcessIdentity {
                pid: 4242,
                uid: 10_123,
                start_time: 77,
                argv0: "com.example.app".to_owned(),
            })));
            let views = Arc::new(Mutex::new(BTreeMap::new()));

            let linker = ExternalLinker::new(
                SharedKernel(kernel.clone()),
                SharedProbe(process.clone()),
                FakeViews(views.clone()),
            )
            .unwrap();

            Self {
                linker,
                kernel,
                process,
                views,
            }
        }

        fn setup_view_and_target(&mut self) -> (TargetRegistration, Binding) {
            self.linker.register_view(7, 1).unwrap();
            let selector = AppSelector::new("com.example.app", 10_123).unwrap();
            let target = self.linker.register_target(4242, &selector, 7).unwrap();
            let binding = self.linker.bind(&target).unwrap();
            (target, binding)
        }
    }

    #[test]
    fn full_binding_lifecycle_and_view_generation_refresh() {
        let mut h = Harness::new();
        assert_eq!(h.linker.abi().abi_version, ABI_VERSION);

        let view = h.linker.register_view(7, 1).unwrap();
        assert_eq!(view.view_id, 7);
        assert_eq!(view.generation, 1);
        assert_eq!(view.root, PathBuf::from("/data/adb/gki_linker/views/7"));

        let selector = AppSelector::new("com.example.app", 10_123).unwrap();
        let target = h.linker.register_target(4242, &selector, 7).unwrap();
        assert_eq!(target.start_time, 77);
        assert_eq!(target.uid, 10_123);

        let first = h.linker.bind(&target).unwrap();
        assert!(first.binding_id > 0);
        assert_eq!(first.linker_pid, std::process::id());

        let status = h.linker.lookup(4242).unwrap();
        assert_eq!(status.registration, target);
        assert_eq!(status.view_generation, 1);
        let bound = status.binding.unwrap();
        assert_eq!(bound.binding_id, first.binding_id);
        assert_eq!(bound.linker_pid, std::process::id());

        h.linker.unbind(&first).unwrap();
        assert!(h.linker.lookup(4242).unwrap().binding.is_none());

        let second = h.linker.bind(&target).unwrap();
        assert!(second.binding_id > first.binding_id);

        // A new view generation invalidates the active binding in-kernel.
        let view2 = h.linker.register_view(7, 2).unwrap();
        assert_eq!(view2.generation, 2);
        let status = h.linker.lookup(4242).unwrap();
        assert_eq!(status.view_generation, 2);
        assert!(status.binding.is_none());

        let third = h.linker.bind(&target).unwrap();
        assert_eq!(third.view_generation, 2);

        h.linker.shutdown(false).unwrap();
        assert!(h.kernel.lock().unwrap().targets.is_empty());
        assert!(h.kernel.lock().unwrap().views.is_empty());
    }

    #[test]
    fn stale_process_identity_is_reaped_before_binding() {
        let mut h = Harness::new();
        h.linker.register_view(7, 1).unwrap();
        let selector = AppSelector::new("com.example.app", 10_123).unwrap();
        let target = h.linker.register_target(4242, &selector, 7).unwrap();

        h.process.lock().unwrap().as_mut().unwrap().start_time = 78;

        let err = h.linker.bind(&target).unwrap_err();
        assert!(matches!(err, LinkerError::Identity { pid: 4242, .. }));
        assert!(h.kernel.lock().unwrap().targets.is_empty());

        let err = h.linker.lookup(4242).unwrap_err();
        assert_eq!(err.errno(), Some(errno::ENOENT));
    }

    #[test]
    fn changed_view_root_blocks_binding_until_new_generation() {
        let mut h = Harness::new();
        h.linker.register_view(7, 1).unwrap();
        let selector = AppSelector::new("com.example.app", 10_123).unwrap();
        let target = h.linker.register_target(4242, &selector, 7).unwrap();

        h.views.lock().unwrap().get_mut(&7).unwrap().ino += 1;

        let err = h.linker.bind(&target).unwrap_err();
        assert!(matches!(err, LinkerError::Policy(_)));
        assert_eq!(
            h.kernel
                .lock()
                .unwrap()
                .targets
                .values()
                .next()
                .unwrap()
                .binding_id,
            0
        );

        h.linker.register_view(7, 2).unwrap();
        let binding = h.linker.bind(&target).unwrap();
        assert_eq!(binding.view_generation, 2);
    }

    #[test]
    fn pid_reuse_replaces_old_target_and_binding() {
        let mut h = Harness::new();
        let (_, first) = h.setup_view_and_target();

        let selector = AppSelector::new("com.example.app", 10_123).unwrap();
        h.process.lock().unwrap().as_mut().unwrap().start_time = 88;
        let new_target = h.linker.register_target(4242, &selector, 7).unwrap();
        assert_eq!(new_target.start_time, 88);

        let status = h.linker.lookup(4242).unwrap();
        assert_eq!(status.registration, new_target);
        assert!(status.binding.is_none());

        // The old binding token cannot affect the new process instance.
        h.linker.unbind(&first).unwrap();
        let status = h.linker.lookup(4242).unwrap();
        assert!(status.binding.is_none());
    }

    #[test]
    fn force_shutdown_cascades_known_views_and_targets() {
        let mut h = Harness::new();
        h.setup_view_and_target();

        h.linker.shutdown(true).unwrap();
        assert!(h.kernel.lock().unwrap().targets.is_empty());
        assert!(h.kernel.lock().unwrap().views.is_empty());
    }

    #[test]
    fn mismatched_kernel_abi_is_rejected() {
        let kernel = Arc::new(Mutex::new(MockKernel::new()));
        kernel.lock().unwrap().abi_version = 2;
        let process = Arc::new(Mutex::new(Some(ProcessIdentity {
            pid: 4242,
            uid: 10_123,
            start_time: 77,
            argv0: "com.example.app".to_owned(),
        })));
        let views = Arc::new(Mutex::new(BTreeMap::new()));

        let result =
            ExternalLinker::new(SharedKernel(kernel), SharedProbe(process), FakeViews(views));
        assert!(matches!(result, Err(LinkerError::Protocol(_))));
    }

    #[test]
    fn proc_stat_parser_handles_parentheses_and_spaces() {
        let mut fields = vec!["S".to_owned()];
        fields.extend((0..18).map(|i| i.to_string()));
        fields.push("12345".to_owned());
        let stat = format!("4242 (app (with) spaces) {}\n", fields.join(" "));

        let (state, start_time) = parse_proc_stat(4242, stat.as_bytes()).unwrap();
        assert_eq!(state, b'S');
        assert_eq!(start_time, 12345);
    }

    #[test]
    fn status_uid_uses_effective_uid() {
        let status =
            b"Name:\tapp\nUid:\t10123\t10123\t10123\t10123\nGid:\t10123\t10123\t10123\t10123\n";
        assert_eq!(parse_status_uid(status), Some(10_123));
        assert_eq!(parse_status_uid(b"Name:\tapp\n"), None);
    }

    #[test]
    fn cmdline_matching_allows_private_process_suffix_only() {
        assert!(process_matches_app("com.example.app", "com.example.app"));
        assert!(process_matches_app(
            "com.example.app",
            "com.example.app:remote"
        ));
        assert!(!process_matches_app("com.example.app", "com.example.app2"));
        assert!(!process_matches_app("com.example.app", "other.app"));
    }
}
