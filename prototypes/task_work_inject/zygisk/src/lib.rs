// SPDX-License-Identifier: GPL-2.0-only

//! Minimal Zygisk API v5 entry scaffold for `tr1inj_proto`.
//!
//! This first conversion step only registers a module and exposes inert
//! specialization callbacks. It does not hook JNI or PLT symbols, does not
//! touch `/dev/tr1inj`, and does not change the preinit/lkmloader path.

use core::cell::UnsafeCell;
use core::ffi::{c_int, c_long, c_void};
use core::ptr;

/// Zygisk module API version implemented by this scaffold.
pub const ZYGISK_API_VERSION: c_long = 5;

/// C function pointer type for `ApiTable::registerModule`.
pub type RegisterModuleFn =
    unsafe extern "C" fn(table: *mut ApiTable, module: *mut ModuleAbi) -> bool;
/// C callback type for pre-app specialization.
pub type PreAppSpecializeFn = unsafe extern "C" fn(module: *mut c_void, args: *mut c_void);
/// C callback type for post-app specialization.
pub type PostAppSpecializeFn = unsafe extern "C" fn(module: *mut c_void, args: *const c_void);
/// C callback type for pre-server specialization.
pub type PreServerSpecializeFn = unsafe extern "C" fn(module: *mut c_void, args: *mut c_void);
/// C callback type for post-server specialization.
pub type PostServerSpecializeFn = unsafe extern "C" fn(module: *mut c_void, args: *const c_void);

/// Zygisk API v5 `api_table` layout passed to `zygisk_module_entry`.
///
/// Fields after `register_module` are kept as raw pointers because this
/// scaffold does not call them yet; pointer layout matches the C ABI.
#[repr(C)]
pub struct ApiTable {
    pub impl_: *mut c_void,
    pub register_module: Option<RegisterModuleFn>,
    pub hook_jni_native_methods: *mut c_void,
    pub plt_hook_register: *mut c_void,
    pub exempt_fd: *mut c_void,
    pub plt_hook_commit: *mut c_void,
    pub connect_companion: *mut c_void,
    pub set_option: *mut c_void,
    pub get_module_dir: *mut c_void,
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

unsafe fn register_with(table: *mut ApiTable) -> bool {
    if table.is_null() {
        return false;
    }
    let api = unsafe { &mut *table };
    let Some(register_module) = api.register_module else {
        return false;
    };
    let abi = MODULE_ABI.0.get();
    unsafe {
        (*abi).impl_ = abi.cast::<c_void>();
        register_module(table, abi)
    }
}

/// Zygisk module entry point exported for Magisk/KernelSU Zygisk.
///
/// # Safety
///
/// `api` must be null or point to a valid Zygisk API table for the lifetime
/// of this call. `env` is accepted for ABI compatibility and is not used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zygisk_module_entry(api: *mut ApiTable, env: *mut c_void) {
    let _ = env;
    let _ = unsafe { register_with(api) };
}

/// Zygisk root companion entry point (inert until Task 3).
///
/// # Safety
///
/// `client` must be a socket fd owned by Zygisk, or a negative value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zygisk_companion_entry(client: c_int) {
    if client >= 0 {
        let _ = unsafe { close(client) };
    }
}

unsafe extern "C" fn pre_app_specialize(_module: *mut c_void, _args: *mut c_void) {}

unsafe extern "C" fn post_app_specialize(_module: *mut c_void, _args: *const c_void) {}

unsafe extern "C" fn pre_server_specialize(_module: *mut c_void, _args: *mut c_void) {}

unsafe extern "C" fn post_server_specialize(_module: *mut c_void, _args: *const c_void) {}

unsafe extern "C" {
    fn close(fd: c_int) -> c_int;
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};
    use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};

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
            hook_jni_native_methods: ptr::null_mut(),
            plt_hook_register: ptr::null_mut(),
            exempt_fd: ptr::null_mut(),
            plt_hook_commit: ptr::null_mut(),
            connect_companion: ptr::null_mut(),
            set_option: ptr::null_mut(),
            get_module_dir: ptr::null_mut(),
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
}
