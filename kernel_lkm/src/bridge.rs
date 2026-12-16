// SPDX-License-Identifier: GPL-2.0-only

//! Kernel policy state and private `ioctl` bridge.
//!
//! The ABI structs in this file are mirrored byte-for-byte in
//! `external_linker/src/protocol.rs`. All payloads are fixed-size C layouts
//! without implicit padding. The ioctl magic is private to `/dev/gki_linker`.

use core::mem::size_of;

use kernel::fs::File;
use kernel::ioctl::{_IOR, _IOW, _IOWR};
use kernel::miscdevice::{MiscDevice, MiscDeviceRegistration};
use kernel::prelude::*;
use kernel::types::{AsBytes, FromBytes};
use kernel::uaccess::UserSlice;

use super::mount_policy::{self, NAME_LEN, PATH_MAX};

const ABI_VERSION: u32 = 1;
const IOCTL_MAGIC: u32 = 0xEC;

const MAX_TARGETS: usize = 64;
const MAX_VIEWS: usize = 16;

const DEVICE_NAME_BYTES: &[u8] = b"/dev/gki_linker";
const DEVICE_NAME_FIELD_LEN: usize = 16;
const POLICY_PROFILE_FIELD_LEN: usize = 16;

const ABI_FLAG_STRICT_VIEW_ROOT: u32 = 1;

const CAP_VIEWS: u64 = 1 << 0;
const CAP_TARGETS: u64 = 1 << 1;
const CAP_BIND: u64 = 1 << 2;
const CAP_FORCE_CLEANUP: u64 = 1 << 3;
const CAP_CALLER_TGID: u64 = 1 << 4;
const CAPABILITIES: u64 = CAP_VIEWS | CAP_TARGETS | CAP_BIND | CAP_FORCE_CLEANUP | CAP_CALLER_TGID;

const VIEW_KEY_FLAG_FORCE: u32 = 1;

// -------------------------------------------------------------------------
// Mirror ABI: keep in sync with `external_linker/src/protocol.rs`.
// -------------------------------------------------------------------------

/// Reply to `GKI_LINKER_GET_ABI`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct AbiInfo {
    pub abi_version: u32,
    pub ioctl_magic: u32,
    pub max_targets: u32,
    pub max_views: u32,
    pub path_max: u32,
    pub flags: u32,
    pub device_name: [u8; DEVICE_NAME_FIELD_LEN],
    pub policy_profile: [u8; POLICY_PROFILE_FIELD_LEN],
    pub capabilities: u64,
}

/// Register or refresh one isolated mount view.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct ViewSpec {
    pub abi_version: u32,
    pub flags: u32,
    pub view_id: u64,
    pub generation: u64,
    pub root_dev: u64,
    pub root_ino: u64,
    pub root_path: [u8; PATH_MAX],
}

/// Remove a mount view, optionally with its targets and bindings.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct ViewKey {
    pub abi_version: u32,
    pub flags: u32,
    pub view_id: u64,
    pub generation: u64,
}

/// Register one target process under a view.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct TargetSpec {
    pub abi_version: u32,
    pub flags: u32,
    pub pid: u32,
    pub uid: u32,
    pub start_time: u64,
    pub view_id: u64,
    pub app_id: [u8; NAME_LEN],
    pub reserved: u64,
}

/// Address one target by the stable `(pid, start_time)` key.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct TargetKey {
    pub abi_version: u32,
    pub flags: u32,
    pub pid: u32,
    pub reserved0: u32,
    pub start_time: u64,
}

/// Read target state back. Input: `abi_version`, `flags`, `pid`,
/// `start_time`. Output: every field.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct TargetLookup {
    pub abi_version: u32,
    pub flags: u32,
    pub pid: u32,
    pub uid: u32,
    pub start_time: u64,
    pub view_id: u64,
    pub view_generation: u64,
    pub binding_id: u64,
    pub binding_linker_pid: u32,
    pub reserved0: u32,
    pub binding_view_generation: u64,
    pub app_id: [u8; NAME_LEN],
}

/// Create a binding between a target, a view generation and the calling
/// broker. Input: all fields except `binding_id` (zero). Output: the same
/// request with `binding_id` filled in.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct BindRequest {
    pub abi_version: u32,
    pub flags: u32,
    pub pid: u32,
    pub reserved0: u32,
    pub start_time: u64,
    pub view_id: u64,
    pub view_generation: u64,
    pub linker_pid: u32,
    pub reserved1: u32,
    pub binding_id: u64,
}

/// Remove one binding without removing its target.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct UnbindRequest {
    pub abi_version: u32,
    pub flags: u32,
    pub pid: u32,
    pub reserved0: u32,
    pub start_time: u64,
    pub binding_id: u64,
    pub linker_pid: u32,
    pub reserved1: u32,
}

// The structs contain only integers, arrays and explicit reserved fields.
// Every bit pattern is valid and there is no implicit padding.
macro_rules! impl_plain {
    ($($ty:ty),+ $(,)?) => {
        $(
            // SAFETY: Plain integer fields accept every bit pattern.
            unsafe impl FromBytes for $ty {}
            // SAFETY: All fields (including reserved fields) are initialized;
            // the layout has no implicit padding.
            unsafe impl AsBytes for $ty {}
        )+
    };
}

impl_plain!(
    AbiInfo,
    ViewSpec,
    ViewKey,
    TargetSpec,
    TargetLookup,
    TargetKey,
    BindRequest,
    UnbindRequest,
);

static_assert!(size_of::<AbiInfo>() == 64);
static_assert!(size_of::<ViewSpec>() == 168);
static_assert!(size_of::<ViewKey>() == 24);
static_assert!(size_of::<TargetSpec>() == 72);
static_assert!(size_of::<TargetLookup>() == 96);
static_assert!(size_of::<TargetKey>() == 24);
static_assert!(size_of::<BindRequest>() == 56);
static_assert!(size_of::<UnbindRequest>() == 40);
static_assert!(DEVICE_NAME_BYTES.len() < DEVICE_NAME_FIELD_LEN);
static_assert!(mount_policy::POLICY_PROFILE.len() < POLICY_PROFILE_FIELD_LEN);

const GKI_LINKER_GET_ABI: u32 = _IOR::<AbiInfo>(IOCTL_MAGIC, 0x00);
const GKI_LINKER_VIEW_REGISTER: u32 = _IOW::<ViewSpec>(IOCTL_MAGIC, 0x10);
const GKI_LINKER_VIEW_REMOVE: u32 = _IOW::<ViewKey>(IOCTL_MAGIC, 0x11);
const GKI_LINKER_TARGET_REGISTER: u32 = _IOW::<TargetSpec>(IOCTL_MAGIC, 0x20);
const GKI_LINKER_TARGET_LOOKUP: u32 = _IOWR::<TargetLookup>(IOCTL_MAGIC, 0x21);
const GKI_LINKER_TARGET_REMOVE: u32 = _IOW::<TargetKey>(IOCTL_MAGIC, 0x22);
const GKI_LINKER_BIND: u32 = _IOWR::<BindRequest>(IOCTL_MAGIC, 0x30);
const GKI_LINKER_UNBIND: u32 = _IOW::<UnbindRequest>(IOCTL_MAGIC, 0x31);

// -------------------------------------------------------------------------
// Kernel-owned policy state.
// -------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct ViewEntry {
    used: bool,
    view_id: u64,
    generation: u64,
    root_dev: u64,
    root_ino: u64,
    root_path: [u8; PATH_MAX],
}

impl ViewEntry {
    const EMPTY: Self = Self {
        used: false,
        view_id: 0,
        generation: 0,
        root_dev: 0,
        root_ino: 0,
        root_path: [0u8; PATH_MAX],
    };
}

#[derive(Clone, Copy)]
struct TargetEntry {
    used: bool,
    pid: u32,
    uid: u32,
    flags: u32,
    start_time: u64,
    view_id: u64,
    app_id: [u8; NAME_LEN],
    binding_id: u64,
    binding_linker_pid: u32,
    binding_view_generation: u64,
}

impl TargetEntry {
    const EMPTY: Self = Self {
        used: false,
        pid: 0,
        uid: 0,
        flags: 0,
        start_time: 0,
        view_id: 0,
        app_id: [0u8; NAME_LEN],
        binding_id: 0,
        binding_linker_pid: 0,
        binding_view_generation: 0,
    };
}

struct LinkerState {
    views: [ViewEntry; MAX_VIEWS],
    targets: [TargetEntry; MAX_TARGETS],
    next_binding_id: u64,
}

impl LinkerState {
    const fn new() -> Self {
        Self {
            views: [ViewEntry::EMPTY; MAX_VIEWS],
            targets: [TargetEntry::EMPTY; MAX_TARGETS],
            next_binding_id: 1,
        }
    }

    fn find_view(&self, view_id: u64) -> Option<usize> {
        self.views
            .iter()
            .position(|view| view.used && view.view_id == view_id)
    }

    fn find_target(&self, pid: u32, start_time: u64) -> Option<usize> {
        self.targets
            .iter()
            .position(|target| target.used && target.pid == pid && target.start_time == start_time)
    }

    fn free_view_slot(&self) -> Option<usize> {
        self.views.iter().position(|view| !view.used)
    }

    fn free_target_slot(&self) -> Option<usize> {
        self.targets.iter().position(|target| !target.used)
    }

    /// Clears every binding of a view when the view gets a new generation.
    fn invalidate_bindings_for_view(&mut self, view_id: u64) -> usize {
        let mut invalidated = 0usize;
        for target in self.targets.iter_mut() {
            if target.used && target.view_id == view_id && target.binding_id != 0 {
                target.binding_id = 0;
                target.binding_linker_pid = 0;
                target.binding_view_generation = 0;
                invalidated += 1;
            }
        }
        invalidated
    }

    /// Drops all targets (and their bindings) that belong to a view.
    fn remove_targets_for_view(&mut self, view_id: u64) -> usize {
        let mut removed = 0usize;
        for target in self.targets.iter_mut() {
            if target.used && target.view_id == view_id {
                *target = TargetEntry::EMPTY;
                removed += 1;
            }
        }
        removed
    }

    /// Allocates a non-zero binding token that is not used by an active
    /// binding. Tokens are monotonic until wraparound and are never reissued
    /// while they are still active.
    fn allocate_binding_id(&mut self) -> u64 {
        loop {
            let candidate = self.next_binding_id;
            self.next_binding_id = self.next_binding_id.wrapping_add(1);
            if self.next_binding_id == 0 {
                self.next_binding_id = 1;
            }

            if candidate == 0 {
                continue;
            }
            if !self
                .targets
                .iter()
                .any(|target| target.used && target.binding_id == candidate)
            {
                return candidate;
            }
        }
    }
}

kernel::sync::global_lock! {
    // SAFETY: Initialized once from LinkerModule::init before /dev/gki_linker
    // can be opened.
    unsafe(uninit) static LINKER_STATE: Mutex<LinkerState> = LinkerState::new();
}

/// Initializes the global state lock. Must run before misc device registration.
pub(crate) fn init_policy_state() {
    // SAFETY: LinkerModule::init calls this exactly once per module load.
    unsafe { LINKER_STATE.init() };
    pr_info!("gki_linker: policy bridge ready (ABI {})\n", ABI_VERSION);
}

fn make_abi_info() -> AbiInfo {
    let mut info = AbiInfo {
        abi_version: ABI_VERSION,
        ioctl_magic: IOCTL_MAGIC,
        max_targets: MAX_TARGETS as u32,
        max_views: MAX_VIEWS as u32,
        path_max: PATH_MAX as u32,
        flags: ABI_FLAG_STRICT_VIEW_ROOT,
        device_name: [0u8; DEVICE_NAME_FIELD_LEN],
        policy_profile: [0u8; POLICY_PROFILE_FIELD_LEN],
        capabilities: CAPABILITIES,
    };
    info.device_name[..DEVICE_NAME_BYTES.len()].copy_from_slice(DEVICE_NAME_BYTES);
    info.policy_profile[..mount_policy::POLICY_PROFILE.len()]
        .copy_from_slice(mount_policy::POLICY_PROFILE);
    info
}

fn validate_abi(abi_version: u32) -> Result<()> {
    if abi_version == ABI_VERSION {
        Ok(())
    } else {
        Err(EINVAL)
    }
}

fn caller_tgid() -> Result<u32> {
    let pid = kernel::current!().group_leader().pid();
    if pid <= 1 {
        return Err(EPERM);
    }
    Ok(pid as u32)
}

// -------------------------------------------------------------------------
// State transitions.
// -------------------------------------------------------------------------

fn register_view(spec: &ViewSpec) -> Result<()> {
    validate_abi(spec.abi_version)?;
    if spec.flags != 0 || spec.generation == 0 || spec.root_ino == 0 {
        return Err(EINVAL);
    }
    mount_policy::validate_view_root(spec.view_id, &spec.root_path)?;

    let mut state = LINKER_STATE.lock();

    if let Some(index) = state.find_view(spec.view_id) {
        let current = state.views[index];

        if spec.generation < current.generation {
            return Err(EAGAIN);
        }

        if spec.generation == current.generation {
            if current.root_dev == spec.root_dev
                && current.root_ino == spec.root_ino
                && current.root_path == spec.root_path
            {
                return Ok(());
            }
            return Err(EEXIST);
        }

        let invalidated = state.invalidate_bindings_for_view(spec.view_id);
        let view = &mut state.views[index];
        view.generation = spec.generation;
        view.root_dev = spec.root_dev;
        view.root_ino = spec.root_ino;
        view.root_path = spec.root_path;

        pr_info!(
            "gki_linker: view {:x} generation {:x} activated (invalidated bindings: {})\n",
            spec.view_id,
            spec.generation,
            invalidated
        );
        return Ok(());
    }

    let Some(index) = state.free_view_slot() else {
        return Err(ENOSPC);
    };

    state.views[index] = ViewEntry {
        used: true,
        view_id: spec.view_id,
        generation: spec.generation,
        root_dev: spec.root_dev,
        root_ino: spec.root_ino,
        root_path: spec.root_path,
    };

    pr_info!(
        "gki_linker: view {:x} generation {:x} registered\n",
        spec.view_id,
        spec.generation
    );
    Ok(())
}

fn remove_view(key: &ViewKey) -> Result<()> {
    validate_abi(key.abi_version)?;
    if key.view_id == 0 || key.flags & !VIEW_KEY_FLAG_FORCE != 0 {
        return Err(EINVAL);
    }

    let mut state = LINKER_STATE.lock();
    let Some(index) = state.find_view(key.view_id) else {
        return Err(ENOENT);
    };

    let current = state.views[index];
    if key.generation != 0 && key.generation != current.generation {
        return Err(EAGAIN);
    }

    let force = key.flags & VIEW_KEY_FLAG_FORCE != 0;
    let users = state
        .targets
        .iter()
        .filter(|target| target.used && target.view_id == key.view_id)
        .count();

    if users > 0 && !force {
        return Err(EBUSY);
    }

    let removed_targets = if force {
        state.remove_targets_for_view(key.view_id)
    } else {
        0
    };

    state.views[index] = ViewEntry::EMPTY;

    pr_info!(
        "gki_linker: view {:x} removed (targets removed: {}, force: {})\n",
        key.view_id,
        removed_targets,
        force
    );
    Ok(())
}

fn register_target(spec: &TargetSpec) -> Result<()> {
    validate_abi(spec.abi_version)?;
    if spec.flags != 0 || spec.reserved != 0 || spec.view_id == 0 {
        return Err(EINVAL);
    }
    mount_policy::validate_target_identity(spec.pid, spec.uid, spec.start_time)?;
    mount_policy::validate_app_id(&spec.app_id)?;

    let mut state = LINKER_STATE.lock();

    if state.find_view(spec.view_id).is_none() {
        return Err(ENOENT);
    }

    // PID reuse: a different start time proves that this is a new process.
    // Drop the old target and any binding before installing the new identity.
    let mut reused = false;
    for target in state.targets.iter_mut() {
        if target.used && target.pid == spec.pid && target.start_time != spec.start_time {
            *target = TargetEntry::EMPTY;
            reused = true;
        }
    }

    if let Some(index) = state.find_target(spec.pid, spec.start_time) {
        let current = state.targets[index];
        if current.binding_id != 0 {
            if current.view_id == spec.view_id
                && current.uid == spec.uid
                && current.flags == spec.flags
                && current.app_id == spec.app_id
            {
                return Ok(());
            }
            return Err(EBUSY);
        }

        let target = &mut state.targets[index];
        target.uid = spec.uid;
        target.flags = spec.flags;
        target.view_id = spec.view_id;
        target.app_id = spec.app_id;

        pr_info!(
            "gki_linker: target pid {} start_time {:x} updated (view {:x}, pid reuse: {})\n",
            spec.pid,
            spec.start_time,
            spec.view_id,
            reused
        );
        return Ok(());
    }

    let Some(index) = state.free_target_slot() else {
        return Err(ENOSPC);
    };

    state.targets[index] = TargetEntry {
        used: true,
        pid: spec.pid,
        uid: spec.uid,
        flags: spec.flags,
        start_time: spec.start_time,
        view_id: spec.view_id,
        app_id: spec.app_id,
        binding_id: 0,
        binding_linker_pid: 0,
        binding_view_generation: 0,
    };

    pr_info!(
        "gki_linker: target pid {} start_time {:x} registered (view {:x}, pid reuse: {})\n",
        spec.pid,
        spec.start_time,
        spec.view_id,
        reused
    );
    Ok(())
}

fn lookup_target(request: &TargetLookup) -> Result<TargetLookup> {
    validate_abi(request.abi_version)?;
    if request.flags != 0 {
        return Err(EINVAL);
    }
    mount_policy::validate_target_key(request.pid, request.start_time)?;

    let state = LINKER_STATE.lock();
    let Some(index) = state.find_target(request.pid, request.start_time) else {
        return Err(ENOENT);
    };
    let target = state.targets[index];

    let Some(view_index) = state.find_view(target.view_id) else {
        return Err(ENOENT);
    };
    let view = state.views[view_index];

    Ok(TargetLookup {
        abi_version: ABI_VERSION,
        flags: target.flags,
        pid: target.pid,
        uid: target.uid,
        start_time: target.start_time,
        view_id: target.view_id,
        view_generation: view.generation,
        binding_id: target.binding_id,
        binding_linker_pid: target.binding_linker_pid,
        reserved0: 0,
        binding_view_generation: target.binding_view_generation,
        app_id: target.app_id,
    })
}

fn remove_target(key: &TargetKey) -> Result<()> {
    validate_abi(key.abi_version)?;
    if key.flags != 0 || key.reserved0 != 0 {
        return Err(EINVAL);
    }
    mount_policy::validate_target_key(key.pid, key.start_time)?;

    let mut state = LINKER_STATE.lock();
    let Some(index) = state.find_target(key.pid, key.start_time) else {
        return Err(ENOENT);
    };
    let was_bound = state.targets[index].binding_id != 0;
    let view_id = state.targets[index].view_id;
    state.targets[index] = TargetEntry::EMPTY;

    pr_info!(
        "gki_linker: target pid {} start_time {:x} removed (view {:x}, binding removed: {})\n",
        key.pid,
        key.start_time,
        view_id,
        was_bound
    );
    Ok(())
}

fn bind_target(request: &BindRequest) -> Result<BindRequest> {
    validate_abi(request.abi_version)?;
    if request.flags != 0
        || request.reserved0 != 0
        || request.reserved1 != 0
        || request.view_id == 0
        || request.view_generation == 0
        || request.linker_pid == 0
    {
        return Err(EINVAL);
    }
    mount_policy::validate_target_key(request.pid, request.start_time)?;

    let caller = caller_tgid()?;
    if request.linker_pid != caller {
        return Err(EPERM);
    }

    let mut state = LINKER_STATE.lock();
    let Some(target_index) = state.find_target(request.pid, request.start_time) else {
        return Err(ENOENT);
    };

    let target = state.targets[target_index];
    if target.view_id != request.view_id {
        return Err(EINVAL);
    }
    if target.binding_id != 0 {
        return Err(EBUSY);
    }

    let Some(view_index) = state.find_view(target.view_id) else {
        return Err(ENOENT);
    };
    let view_generation = state.views[view_index].generation;
    if view_generation != request.view_generation {
        return Err(EAGAIN);
    }

    let binding_id = state.allocate_binding_id();
    let target = &mut state.targets[target_index];
    target.binding_id = binding_id;
    target.binding_linker_pid = caller;
    target.binding_view_generation = view_generation;

    let mut response = *request;
    response.binding_id = binding_id;
    response.linker_pid = caller;

    pr_info!(
        "gki_linker: target pid {} start_time {:x} bound to view {:x} generation {:x} (binding {:x})\n",
        target.pid,
        target.start_time,
        target.view_id,
        view_generation,
        binding_id
    );
    Ok(response)
}

fn unbind_target(request: &UnbindRequest) -> Result<()> {
    validate_abi(request.abi_version)?;
    if request.flags != 0
        || request.reserved0 != 0
        || request.reserved1 != 0
        || request.binding_id == 0
        || request.linker_pid == 0
    {
        return Err(EINVAL);
    }
    mount_policy::validate_target_key(request.pid, request.start_time)?;

    let caller = caller_tgid()?;
    if request.linker_pid != caller {
        return Err(EPERM);
    }

    let mut state = LINKER_STATE.lock();
    let Some(index) = state.find_target(request.pid, request.start_time) else {
        return Err(ENOENT);
    };
    let target = &mut state.targets[index];

    if target.binding_id == 0 {
        return Err(ENOENT);
    }
    if target.binding_id != request.binding_id {
        return Err(EAGAIN);
    }

    let binding_id = target.binding_id;
    target.binding_id = 0;
    target.binding_linker_pid = 0;
    target.binding_view_generation = 0;

    pr_info!(
        "gki_linker: target pid {} start_time {:x} unbound (binding {:x})\n",
        request.pid,
        request.start_time,
        binding_id
    );
    Ok(())
}

// -------------------------------------------------------------------------
// Device entry point.
// -------------------------------------------------------------------------

pub(crate) struct LinkerDevice;

#[vtable]
impl MiscDevice for LinkerDevice {
    type File = ();

    fn open(_file: &File, _misc: &MiscDeviceRegistration<Self>) -> Result<()> {
        Ok(())
    }

    fn ioctl(_device: (), _file: &File, cmd: u32, arg: usize) -> Result<isize> {
        handle_ioctl(cmd, arg)
    }
}

fn handle_ioctl(cmd: u32, arg: usize) -> Result<isize> {
    match cmd {
        GKI_LINKER_GET_ABI => {
            let info = make_abi_info();
            let mut writer = UserSlice::new(arg, size_of::<AbiInfo>()).writer();
            writer.write::<AbiInfo>(&info)?;
        }
        GKI_LINKER_VIEW_REGISTER => {
            let mut reader =
                UserSlice::new(arg, size_of::<ViewSpec>()).reader();
            let spec = reader.read::<ViewSpec>()?;
            register_view(&spec)?;
        }
        GKI_LINKER_VIEW_REMOVE => {
            let mut reader = UserSlice::new(arg, size_of::<ViewKey>()).reader();
            let key = reader.read::<ViewKey>()?;
            remove_view(&key)?;
        }
        GKI_LINKER_TARGET_REGISTER => {
            let mut reader =
                UserSlice::new(arg, size_of::<TargetSpec>()).reader();
            let spec = reader.read::<TargetSpec>()?;
            register_target(&spec)?;
        }
        GKI_LINKER_TARGET_LOOKUP => {
            let (mut reader, mut writer) =
                UserSlice::new(arg, size_of::<TargetLookup>()).reader_writer();
            let request = reader.read::<TargetLookup>()?;
            let response = lookup_target(&request)?;
            writer.write::<TargetLookup>(&response)?;
        }
        GKI_LINKER_TARGET_REMOVE => {
            let mut reader =
                UserSlice::new(arg, size_of::<TargetKey>()).reader();
            let key = reader.read::<TargetKey>()?;
            remove_target(&key)?;
        }
        GKI_LINKER_BIND => {
            let (mut reader, mut writer) =
                UserSlice::new(arg, size_of::<BindRequest>()).reader_writer();
            let request = reader.read::<BindRequest>()?;
            let response = bind_target(&request)?;
            writer.write::<BindRequest>(&response)?;
        }
        GKI_LINKER_UNBIND => {
            let mut reader =
                UserSlice::new(arg, size_of::<UnbindRequest>()).reader();
            let request = reader.read::<UnbindRequest>()?;
            unbind_target(&request)?;
        }
        _ => return Err(ENOTTY),
    }

    Ok(0)
}
