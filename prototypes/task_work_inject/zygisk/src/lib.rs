// SPDX-License-Identifier: GPL-2.0-only

//! Zygisk API v5 module for `tr1inj_proto`.
//!
//! The module is inert by default. It only connects to the root companion
//! when `zygisk/target.conf` in the module directory lists the process name.
//! In that case `preAppSpecialize` opens and exempts the companion socket and
//! sends the request while it still has zygote privileges. The companion waits
//! for the app UID, then sends `PROTO_IOC_INJECT` to `/dev/tr1inj`. In
//! `postAppSpecialize` the module waits (bounded) for the kernel marker write
//! so its mapping stays loaded until the injection runs. JNI/PLT probe hooks
//! run only for a target match and only when `zygisk/hook.conf` exists. The
//! preinit/lkmloader path is unchanged.

mod companion;
mod hooks;
mod log;
mod procfs;
mod protocol;
mod target;

use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_long, c_void};
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::ffi::CStr;
use std::io::Write;
use std::os::fd::{FromRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::time::Duration;

use protocol::CompanionRequest;

/// Zygisk module API version implemented by this module.
pub const ZYGISK_API_VERSION: c_long = 5;

/// Kernel injection magic used by the prototype test runner.
pub const INJECT_MAGIC: u64 = 0x5452_314a_4e4a_4543;

/// C function pointer type for `ApiTable::registerModule`.
pub type RegisterModuleFn =
    unsafe extern "C" fn(table: *mut ApiTable, module: *mut ModuleAbi) -> bool;
/// C function pointer type for `ApiTable::exemptFd`.
pub type ExemptFdFn = unsafe extern "C" fn(fd: c_int) -> bool;
/// C function pointer type for `ApiTable::connectCompanion`.
pub type ConnectCompanionFn = unsafe extern "C" fn(impl_: *mut c_void) -> c_int;
/// C function pointer type for `ApiTable::getModuleDir`.
pub type GetModuleDirFn = unsafe extern "C" fn(impl_: *mut c_void) -> c_int;
/// C function pointer type for `ApiTable::setOption`.
pub type SetOptionFn = unsafe extern "C" fn(impl_: *mut c_void, option: c_int);
/// Zygisk `JNINativeMethod` layout.
#[repr(C)]
pub struct JniNativeMethod {
    pub name: *const c_char,
    pub signature: *const c_char,
    pub fn_ptr: *mut c_void,
}
/// C function pointer type for `ApiTable::hookJniNativeMethods`.
pub type HookJniNativeMethodsFn = unsafe extern "C" fn(
    env: *mut c_void,
    class_name: *const c_char,
    methods: *mut JniNativeMethod,
    num_methods: c_int,
);
/// C function pointer type for `ApiTable::pltHookRegister` (API v4+).
pub type PltHookRegisterFn = unsafe extern "C" fn(
    dev: u64,
    inode: u64,
    symbol: *const c_char,
    new_func: *mut c_void,
    old_func: *mut *mut c_void,
);
/// C function pointer type for `ApiTable::pltHookCommit`.
pub type PltHookCommitFn = unsafe extern "C" fn() -> bool;
/// C callback type for pre-app specialization.
pub type PreAppSpecializeFn = unsafe extern "C" fn(module: *mut c_void, args: *mut c_void);
/// C callback type for post-app specialization.
pub type PostAppSpecializeFn = unsafe extern "C" fn(module: *mut c_void, args: *const c_void);
/// C callback type for pre-server specialization.
pub type PreServerSpecializeFn = unsafe extern "C" fn(module: *mut c_void, args: *mut c_void);
/// C callback type for post-server specialization.
pub type PostServerSpecializeFn = unsafe extern "C" fn(module: *mut c_void, args: *const c_void);

/// Zygisk API v5 `api_table` layout passed to `zygisk_module_entry`.
#[repr(C)]
pub struct ApiTable {
    pub impl_: *mut c_void,
    pub register_module: Option<RegisterModuleFn>,
    pub hook_jni_native_methods: Option<HookJniNativeMethodsFn>,
    pub plt_hook_register: Option<PltHookRegisterFn>,
    pub exempt_fd: Option<ExemptFdFn>,
    pub plt_hook_commit: Option<PltHookCommitFn>,
    pub connect_companion: Option<ConnectCompanionFn>,
    pub set_option: Option<SetOptionFn>,
    pub get_module_dir: Option<GetModuleDirFn>,
    pub get_flags: *mut c_void,
}

/// Zygisk `module_abi_v1` layout shared by API versions 1 through 5.
#[repr(C)]
pub struct ModuleAbi {
    pub api_version: c_long,
    pub impl_: *mut c_void,
    pub pre_app_specialize: Option<PreAppSpecializeFn>,
    pub post_app_specialize: Option<PostAppSpecializeFn>,
    pub pre_server_specialize: Option<PreServerSpecializeFn>,
    pub post_server_specialize: Option<PostServerSpecializeFn>,
}

/// Zygisk API v5 `AppSpecializeArgs` layout.
///
/// C++ reference fields are pointers on this ABI. Optional pointers are only
/// present for API v5 (`mount_sysprop_overrides`).
#[repr(C)]
pub struct AppSpecializeArgs {
    pub uid: *mut c_int,
    pub gid: *mut c_int,
    pub gids: *mut c_void,
    pub runtime_flags: *mut c_int,
    pub rlimits: *mut c_void,
    pub mount_external: *mut c_int,
    pub se_info: *mut c_void,
    pub nice_name: *mut *mut c_void,
    pub instruction_set: *mut c_void,
    pub app_data_dir: *mut c_void,
    pub fds_to_ignore: *mut c_void,
    pub is_child_zygote: *mut c_void,
    pub is_top_app: *mut c_void,
    pub pkg_data_info_list: *mut c_void,
    pub whitelisted_data_info_list: *mut c_void,
    pub mount_data_dirs: *mut c_void,
    pub mount_storage_dirs: *mut c_void,
    pub mount_sysprop_overrides: *mut c_void,
}

#[derive(Clone, Copy)]
struct ApiHandles {
    impl_: *mut c_void,
    env: *mut c_void,
    exempt_fd: Option<ExemptFdFn>,
    connect_companion: Option<ConnectCompanionFn>,
    get_module_dir: Option<GetModuleDirFn>,
    set_option: Option<SetOptionFn>,
    hook_jni_native_methods: Option<HookJniNativeMethodsFn>,
    plt_hook_register: Option<PltHookRegisterFn>,
    plt_hook_commit: Option<PltHookCommitFn>,
}

// SAFETY: The handles are only read from Zygisk callbacks in the owning
// process; raw pointers are immutable for the process lifetime.
unsafe impl Send for ApiHandles {}

static API_HANDLES: Mutex<Option<ApiHandles>> = Mutex::new(None);
static PENDING_FD: AtomicI32 = AtomicI32::new(-1);
static MARKER: AtomicU64 = AtomicU64::new(0);

struct AbiCell(UnsafeCell<ModuleAbi>);

// SAFETY: Zygisk loads one module library per process on a single thread and
// reads the same static ABI after `zygisk_module_entry` returns.
unsafe impl Sync for AbiCell {}

static MODULE_ABI: AbiCell = AbiCell(UnsafeCell::new(ModuleAbi {
    api_version: ZYGISK_API_VERSION,
    impl_: ptr::null_mut(),
    pre_app_specialize: Some(pre_app_specialize),
    post_app_specialize: Some(post_app_specialize),
    pre_server_specialize: Some(pre_server_specialize),
    post_server_specialize: Some(post_server_specialize),
}));

fn current_handles() -> Option<ApiHandles> {
    API_HANDLES.lock().ok().and_then(|guard| *guard)
}

unsafe fn register_with(table: *mut ApiTable, env: *mut c_void) -> bool {
    if table.is_null() {
        return false;
    }
    let api = unsafe { &mut *table };
    let Some(register_module) = api.register_module else {
        return false;
    };
    let abi = MODULE_ABI.0.get();
    let registered = unsafe {
        (*abi).impl_ = abi.cast::<c_void>();
        register_module(table, abi)
    };
    if registered {
        let handles = ApiHandles {
            impl_: api.impl_,
            env,
            exempt_fd: api.exempt_fd,
            connect_companion: api.connect_companion,
            get_module_dir: api.get_module_dir,
            set_option: api.set_option,
            hook_jni_native_methods: api.hook_jni_native_methods,
            plt_hook_register: api.plt_hook_register,
            plt_hook_commit: api.plt_hook_commit,
        };
        if let Ok(mut guard) = API_HANDLES.lock() {
            *guard = Some(handles);
        }
    } else {
        log::warn("module register failed");
    }
    registered
}

/// Zygisk module entry point exported for Magisk/KernelSU Zygisk.
///
/// # Safety
///
/// `api` must be null or point to a valid Zygisk API table for the lifetime
/// of this call. `env` is the JNI environment used to read process names.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zygisk_module_entry(api: *mut ApiTable, env: *mut c_void) {
    let _ = unsafe { register_with(api, env) };
}

/// Zygisk root companion entry point.
///
/// # Safety
///
/// `client` must be a socket fd owned by Zygisk, or a negative value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zygisk_companion_entry(client: c_int) {
    if client >= 0 {
        log::info("companion entry started");
    }
    unsafe { companion::run_companion(client) };
}

type GetStringUtfCharsFn =
    unsafe extern "C" fn(env: *mut c_void, string: *mut c_void, is_copy: *mut u8) -> *const c_char;
type ReleaseStringUtfCharsFn =
    unsafe extern "C" fn(env: *mut c_void, string: *mut c_void, chars: *const c_char);

const JNI_GET_STRING_UTF_CHARS_INDEX: usize = 169;
const JNI_RELEASE_STRING_UTF_CHARS_INDEX: usize = 170;

unsafe fn jni_string(env: *mut c_void, string_ref: *mut *mut c_void) -> Option<String> {
    if env.is_null() || string_ref.is_null() {
        return None;
    }
    let jstring = unsafe { *string_ref };
    if jstring.is_null() {
        return None;
    }
    let table = unsafe { *(env as *const *const *const c_void) };
    if table.is_null() {
        return None;
    }
    let get_ptr = unsafe { *table.add(JNI_GET_STRING_UTF_CHARS_INDEX) };
    let release_ptr = unsafe { *table.add(JNI_RELEASE_STRING_UTF_CHARS_INDEX) };
    if get_ptr.is_null() || release_ptr.is_null() {
        return None;
    }
    let get: GetStringUtfCharsFn = unsafe { core::mem::transmute(get_ptr) };
    let release: ReleaseStringUtfCharsFn = unsafe { core::mem::transmute(release_ptr) };
    let chars = unsafe { get(env, jstring, ptr::null_mut()) };
    if chars.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(chars) }
        .to_str()
        .ok()
        .map(str::to_owned);
    unsafe { release(env, jstring, chars) };
    name
}

unsafe extern "C" fn pre_app_specialize(_module: *mut c_void, args: *mut c_void) {
    let args = args.cast::<AppSpecializeArgs>();
    if args.is_null() {
        return;
    }
    let args = unsafe { &*args };
    let Some(handles) = current_handles() else {
        log::warn("pre_app_specialize: no api handles");
        return;
    };
    let Some(process_name) = (unsafe { jni_string(handles.env, args.nice_name) }) else {
        log::warn("pre_app_specialize: process name unavailable");
        return;
    };
    let Some(get_module_dir) = handles.get_module_dir else {
        log::warn("pre_app_specialize: get_module_dir api missing");
        return;
    };
    let dir_fd = unsafe { get_module_dir(handles.impl_) };
    if dir_fd < 0 {
        log::warn(&format!(
            "pre_app_specialize: get_module_dir failed fd={dir_fd} process={process_name}"
        ));
        return;
    }
    let config = target::read_target_config(dir_fd);
    let matched = config
        .as_deref()
        .map(|text| target::target_matches(text, &process_name))
        .unwrap_or(false);
    let hook_config = if matched {
        hooks::read_hook_config(dir_fd)
    } else {
        None
    };
    unsafe {
        close(dir_fd);
    }
    if !matched {
        return;
    }
    hooks::activate(
        hook_config.as_deref(),
        &hooks::HookApi {
            impl_: handles.impl_,
            env: handles.env,
            set_option: handles.set_option,
            hook_jni: handles.hook_jni_native_methods,
            plt_register: handles.plt_hook_register,
            plt_commit: handles.plt_hook_commit,
        },
    );
    let Some(connect_companion) = handles.connect_companion else {
        log::warn(&format!(
            "target match process={process_name} but connect_companion api missing"
        ));
        return;
    };
    let socket_fd = unsafe { connect_companion(handles.impl_) };
    if socket_fd < 0 {
        log::warn(&format!(
            "target match process={process_name}: connect_companion failed fd={socket_fd}"
        ));
        return;
    }
    let exempted = handles
        .exempt_fd
        .map(|exempt_fd| unsafe { exempt_fd(socket_fd) })
        .unwrap_or(false);
    if !exempted {
        log::warn(&format!(
            "target match process={process_name}: exempt_fd failed fd={socket_fd}"
        ));
        unsafe {
            close(socket_fd);
        }
        return;
    }
    // The companion socket is only writable with zygote privileges. Send the
    // request now; the companion waits until the app UID is active before it
    // sends the ioctl.
    let target_uid = if args.uid.is_null() {
        0
    } else {
        unsafe { *args.uid }
    };
    if target_uid < procfs::PROTO_HIDE_MIN_UID as c_int {
        log::warn(&format!(
            "target match process={process_name}: invalid target uid={target_uid}"
        ));
        unsafe {
            close(socket_fd);
        }
        return;
    }
    let pid = unsafe { getpid() };
    if pid <= 1 {
        log::warn(&format!(
            "target match process={process_name}: invalid pid={pid}"
        ));
        unsafe {
            close(socket_fd);
        }
        return;
    }
    let Some(start_time) = std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|text| procfs::parse_start_time(&text))
    else {
        log::warn(&format!(
            "target match process={process_name}: start_time unavailable pid={pid}"
        ));
        unsafe {
            close(socket_fd);
        }
        return;
    };
    let marker_addr = &MARKER as *const AtomicU64 as u64;
    let request = CompanionRequest {
        pid: pid as u32,
        uid: target_uid as u32,
        start_time,
        marker_addr,
        inject_magic: INJECT_MAGIC,
        flags: 0,
    };
    let mut stream = unsafe { UnixStream::from_raw_fd(socket_fd) };
    if let Err(err) = stream.write_all(&request.encode()) {
        log::warn(&format!(
            "target match process={process_name}: request write failed pid={pid} err={err}"
        ));
        return;
    }
    let socket_fd = stream.into_raw_fd();
    if PENDING_FD
        .compare_exchange(-1, socket_fd, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        log::warn("target match: pending companion fd already set");
        unsafe {
            close(socket_fd);
        }
        return;
    }
    log::info(&format!(
        "target match process={process_name}: request sent pid={pid} uid={target_uid} fd={socket_fd}"
    ));
}

const MARKER_WAIT_MS: u64 = 2000;
const MARKER_POLL_MS: u64 = 10;

unsafe extern "C" fn post_app_specialize(_module: *mut c_void, _args: *const c_void) {
    let socket_fd = PENDING_FD.swap(-1, Ordering::SeqCst);
    if socket_fd < 0 {
        return;
    }
    let pid = unsafe { getpid() };
    let uid = unsafe { geteuid() };
    let mut waited = 0u64;
    while waited < MARKER_WAIT_MS && MARKER.load(Ordering::SeqCst) != INJECT_MAGIC {
        std::thread::sleep(Duration::from_millis(MARKER_POLL_MS));
        waited += MARKER_POLL_MS;
    }
    let observed = MARKER.load(Ordering::SeqCst) == INJECT_MAGIC;
    unsafe {
        close(socket_fd);
    }
    if observed {
        log::info(&format!(
            "companion ok pid={pid} uid={uid} marker=0x{INJECT_MAGIC:x} waited_ms={waited}"
        ));
    } else {
        log::warn(&format!(
            "companion marker not observed pid={pid} uid={uid} waited_ms={waited}"
        ));
    }
}

unsafe extern "C" fn pre_server_specialize(_module: *mut c_void, _args: *mut c_void) {}

unsafe extern "C" fn post_server_specialize(_module: *mut c_void, _args: *const c_void) {}

unsafe extern "C" {
    fn close(fd: c_int) -> c_int;
    fn getpid() -> c_int;
    fn geteuid() -> u32;
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};
    use core::sync::atomic::{AtomicBool, AtomicI64};

    static SEEN_VERSION: AtomicI64 = AtomicI64::new(-1);
    static SEEN_IMPL: AtomicBool = AtomicBool::new(false);
    static SEEN_CALLBACKS: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" fn capture_register(table: *mut ApiTable, module: *mut ModuleAbi) -> bool {
        let _ = unsafe { &*table };
        let abi = unsafe { &*module };
        SEEN_VERSION.store(abi.api_version, Ordering::SeqCst);
        SEEN_IMPL.store(!abi.impl_.is_null(), Ordering::SeqCst);
        SEEN_CALLBACKS.store(
            abi.pre_app_specialize.is_some()
                && abi.post_app_specialize.is_some()
                && abi.pre_server_specialize.is_some()
                && abi.post_server_specialize.is_some(),
            Ordering::SeqCst,
        );
        if let (Some(pre_app), Some(post_app), Some(pre_server), Some(post_server)) = (
            abi.pre_app_specialize,
            abi.post_app_specialize,
            abi.pre_server_specialize,
            abi.post_server_specialize,
        ) {
            unsafe {
                pre_app(abi.impl_, ptr::null_mut());
                post_app(abi.impl_, ptr::null());
                pre_server(abi.impl_, ptr::null_mut());
                post_server(abi.impl_, ptr::null());
            }
        }
        true
    }

    fn fake_table(register_module: Option<RegisterModuleFn>) -> ApiTable {
        ApiTable {
            impl_: ptr::null_mut(),
            register_module,
            hook_jni_native_methods: None,
            plt_hook_register: None,
            exempt_fd: None,
            plt_hook_commit: None,
            connect_companion: None,
            set_option: None,
            get_module_dir: None,
            get_flags: ptr::null_mut(),
        }
    }

    #[test]
    fn module_registers_zygisk_api_v5_with_callbacks() {
        SEEN_VERSION.store(-1, Ordering::SeqCst);
        SEEN_IMPL.store(false, Ordering::SeqCst);
        SEEN_CALLBACKS.store(false, Ordering::SeqCst);
        let mut table = fake_table(Some(capture_register));
        unsafe { zygisk_module_entry(&mut table, ptr::null_mut()) };
        assert_eq!(SEEN_VERSION.load(Ordering::SeqCst), 5);
        assert!(SEEN_IMPL.load(Ordering::SeqCst));
        assert!(SEEN_CALLBACKS.load(Ordering::SeqCst));
    }

    #[test]
    fn entry_ignores_null_table_and_missing_register() {
        unsafe { zygisk_module_entry(ptr::null_mut(), ptr::null_mut()) };
        let mut table = fake_table(None);
        unsafe { zygisk_module_entry(&mut table, ptr::null_mut()) };
    }

    #[test]
    fn companion_entry_ignores_negative_fd() {
        unsafe { zygisk_companion_entry(-1) };
    }

    #[test]
    fn callbacks_are_inert_with_missing_args() {
        unsafe {
            pre_app_specialize(ptr::null_mut(), ptr::null_mut());
            post_app_specialize(ptr::null_mut(), ptr::null());
            pre_server_specialize(ptr::null_mut(), ptr::null_mut());
            post_server_specialize(ptr::null_mut(), ptr::null());
        }
    }

    #[test]
    fn jni_string_rejects_null_arguments() {
        unsafe {
            assert!(jni_string(ptr::null_mut(), ptr::null_mut()).is_none());
            let mut null_string = ptr::null_mut();
            assert!(jni_string(ptr::null_mut(), &mut null_string).is_none());
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn api_table_layout_matches_zygisk_v5_abi() {
        assert_eq!(size_of::<ApiTable>(), 80);
        assert_eq!(offset_of!(ApiTable, impl_), 0);
        assert_eq!(offset_of!(ApiTable, register_module), 8);
        assert_eq!(offset_of!(ApiTable, hook_jni_native_methods), 16);
        assert_eq!(offset_of!(ApiTable, plt_hook_register), 24);
        assert_eq!(offset_of!(ApiTable, exempt_fd), 32);
        assert_eq!(offset_of!(ApiTable, plt_hook_commit), 40);
        assert_eq!(offset_of!(ApiTable, connect_companion), 48);
        assert_eq!(offset_of!(ApiTable, set_option), 56);
        assert_eq!(offset_of!(ApiTable, get_module_dir), 64);
        assert_eq!(offset_of!(ApiTable, get_flags), 72);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn module_abi_layout_matches_zygisk_v1_v5_abi() {
        assert_eq!(size_of::<ModuleAbi>(), 48);
        assert_eq!(offset_of!(ModuleAbi, api_version), 0);
        assert_eq!(offset_of!(ModuleAbi, impl_), 8);
        assert_eq!(offset_of!(ModuleAbi, pre_app_specialize), 16);
        assert_eq!(offset_of!(ModuleAbi, post_app_specialize), 24);
        assert_eq!(offset_of!(ModuleAbi, pre_server_specialize), 32);
        assert_eq!(offset_of!(ModuleAbi, post_server_specialize), 40);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn app_specialize_args_layout_matches_zygisk_v5_abi() {
        assert_eq!(size_of::<AppSpecializeArgs>(), 144);
        assert_eq!(offset_of!(AppSpecializeArgs, uid), 0);
        assert_eq!(offset_of!(AppSpecializeArgs, nice_name), 56);
        assert_eq!(offset_of!(AppSpecializeArgs, fds_to_ignore), 80);
        assert_eq!(offset_of!(AppSpecializeArgs, mount_sysprop_overrides), 136);
    }
}
