// SPDX-License-Identifier: GPL-2.0-only

//! Opt-in JNI/PLT probe hooks.
//!
//! The module never calls a hook API unless `zygisk/hook.conf` exists and
//! lists an explicit entry. Each probe forwards to the original function and
//! logs only the first call. Supported entries:
//!
//! - `plt <library> <symbol> ()I`: a library path or basename suffix from
//!   `/proc/self/maps`, a PLT symbol and its explicit signature. Only `()I`
//!   (no arguments, `int` return) is supported; other signatures are rejected.
//! - `jni <class> <method> ()V`: a native method with its explicit signature.
//!   Only `()V` is supported; other signatures are rejected.
//!
//! Unsupported signatures and malformed lines are rejected, not installed.
//! At most one PLT and one JNI entry are used; extra valid entries are ignored.

use crate::log;
use crate::target::read_config_file;
use crate::{
    HookJniNativeMethodsFn, JniNativeMethod, PltHookCommitFn, PltHookRegisterFn, SetOptionFn,
};
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::ffi::{CStr, CString};
use std::os::fd::RawFd;

pub const HOOK_CONFIG_PATH: &str = "zygisk/hook.conf";
const DLCLOSE_MODULE_LIBRARY: c_int = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookEntry {
    Plt {
        library: String,
        symbol: String,
        signature: String,
    },
    Jni {
        class_name: String,
        method_name: String,
        signature: String,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HookReport {
    pub plt_registered: usize,
    pub jni_installed: usize,
    pub failed: usize,
}

/// Zygisk API handles used by hook activation.
pub struct HookApi {
    pub impl_: *mut c_void,
    pub env: *mut c_void,
    pub set_option: Option<SetOptionFn>,
    pub hook_jni: Option<HookJniNativeMethodsFn>,
    pub plt_register: Option<PltHookRegisterFn>,
    pub plt_commit: Option<PltHookCommitFn>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LibraryId {
    pub dev: u64,
    pub inode: u64,
}

static ORIGINAL_PLT: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static ORIGINAL_JNI: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static PLT_LABEL: AtomicPtr<c_char> = AtomicPtr::new(ptr::null_mut());
static JNI_LABEL: AtomicPtr<c_char> = AtomicPtr::new(ptr::null_mut());
static PLT_LOGGED: AtomicBool = AtomicBool::new(false);
static JNI_LOGGED: AtomicBool = AtomicBool::new(false);

/// Read `zygisk/hook.conf` relative to the module directory fd.
pub fn read_hook_config(module_dir_fd: RawFd) -> Option<String> {
    read_config_file(module_dir_fd, HOOK_CONFIG_PATH)
}

/// Parse explicit hook entries and count rejected lines.
///
/// Comments and blank lines are ignored. Lines with an unknown command,
/// missing fields, an unsupported signature or a second entry of the same
/// kind are rejected and counted. At most one PLT and one JNI entry are kept.
pub fn parse_hooks_detailed(text: &str) -> (Vec<HookEntry>, usize) {
    let mut out = Vec::new();
    let mut rejected = 0usize;
    let mut has_plt = false;
    let mut has_jni = false;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["plt", library, symbol, "()I"]
                if !has_plt && !library.is_empty() && !symbol.is_empty() =>
            {
                has_plt = true;
                out.push(HookEntry::Plt {
                    library: (*library).to_owned(),
                    symbol: (*symbol).to_owned(),
                    signature: "()I".to_owned(),
                });
            }
            ["jni", class_name, method_name, "()V"]
                if !has_jni && !class_name.is_empty() && !method_name.is_empty() =>
            {
                has_jni = true;
                out.push(HookEntry::Jni {
                    class_name: (*class_name).to_owned(),
                    method_name: (*method_name).to_owned(),
                    signature: "()V".to_owned(),
                });
            }
            _ => rejected += 1,
        }
    }
    (out, rejected)
}

/// Parse explicit hook entries; rejected lines are omitted.
pub fn parse_hooks(text: &str) -> Vec<HookEntry> {
    parse_hooks_detailed(text).0
}

/// Combine a `major:minor` pair like bionic `makedev`.
pub(crate) fn android_makedev(major: u64, minor: u64) -> u64 {
    ((major & 0xffff_f000) << 32)
        | ((major & 0xfff) << 8)
        | ((minor & 0xffff_ff00) << 12)
        | (minor & 0xff)
}

fn parse_dev(text: &str) -> Option<u64> {
    let (major, minor) = text.split_once(':')?;
    let major = u64::from_str_radix(major, 16).ok()?;
    let minor = u64::from_str_radix(minor, 16).ok()?;
    Some(android_makedev(major, minor))
}

fn library_matches(path: &str, library: &str) -> bool {
    if path == library {
        return true;
    }
    path.len() > library.len() + 1
        && path.ends_with(library)
        && path.as_bytes()[path.len() - library.len() - 1] == b'/'
}

/// Find the device/inode of a mapped library in `/proc/self/maps` text.
pub(crate) fn find_library_id(maps: &str, library: &str) -> Option<LibraryId> {
    if library.is_empty() {
        return None;
    }
    for line in maps.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let path = parts[5];
        if !library_matches(path, library) {
            continue;
        }
        let Some(dev) = parse_dev(parts[3]) else {
            continue;
        };
        let Ok(inode) = parts[4].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        return Some(LibraryId { dev, inode });
    }
    None
}

fn store_label(slot: &AtomicPtr<c_char>, label: String) {
    if let Ok(cstr) = CString::new(label) {
        slot.store(cstr.into_raw(), Ordering::SeqCst);
    }
}

fn label_text(slot: &AtomicPtr<c_char>, fallback: &str) -> String {
    let ptr = slot.load(Ordering::SeqCst);
    if ptr.is_null() {
        return fallback.to_owned();
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

unsafe extern "C" fn plt_probe() -> c_int {
    let old = ORIGINAL_PLT.load(Ordering::SeqCst);
    if old.is_null() {
        return 0;
    }
    if !PLT_LOGGED.swap(true, Ordering::SeqCst) {
        log::info(&format!(
            "plt probe hit {}",
            label_text(&PLT_LABEL, "(unknown)")
        ));
    }
    let original: unsafe extern "C" fn() -> c_int = unsafe { core::mem::transmute(old) };
    unsafe { original() }
}

unsafe extern "C" fn jni_probe(env: *mut c_void, this: *mut c_void) {
    let old = ORIGINAL_JNI.load(Ordering::SeqCst);
    if old.is_null() {
        return;
    }
    if !JNI_LOGGED.swap(true, Ordering::SeqCst) {
        log::info(&format!(
            "jni probe hit {}",
            label_text(&JNI_LABEL, "(unknown)")
        ));
    }
    let original: unsafe extern "C" fn(*mut c_void, *mut c_void) =
        unsafe { core::mem::transmute(old) };
    unsafe { original(env, this) };
}

/// Register one PLT probe and return the original function pointer.
fn install_plt(api: &HookApi, id: LibraryId, symbol: &str) -> Result<*mut c_void, &'static str> {
    let Some(register) = api.plt_register else {
        return Err("plt_hook_register api missing");
    };
    if api.plt_commit.is_none() {
        return Err("plt_hook_commit api missing");
    }
    let c_symbol = CString::new(symbol).map_err(|_| "symbol contains nul")?;
    let mut old_ptr: *mut c_void = ptr::null_mut();
    let probe_fn = plt_probe as *const () as *mut c_void;
    unsafe {
        register(
            id.dev,
            id.inode,
            c_symbol.as_ptr(),
            probe_fn,
            &mut old_ptr,
        );
    }
    log::info(&format!(
        "plt hook registered symbol={symbol} dev=0x{:x} inode={}",
        id.dev, id.inode
    ));
    Ok(old_ptr)
}

/// Install one JNI probe and return the original function pointer.
fn install_jni(api: &HookApi, entry_class: &str, method: &str) -> Result<*mut c_void, &'static str> {
    let Some(hook_jni) = api.hook_jni else {
        return Err("hook_jni_native_methods api missing");
    };
    if api.env.is_null() {
        return Err("jni env missing");
    }
    let class_jni = entry_class.replace('.', "/");
    let c_class = CString::new(class_jni).map_err(|_| "class contains nul")?;
    let c_method = CString::new(method).map_err(|_| "method contains nul")?;
    let c_signature = CString::new("()V").map_err(|_| "signature invalid")?;
    let probe_fn = jni_probe as *const () as *mut c_void;
    let mut methods = [JniNativeMethod {
        name: c_method.as_ptr(),
        signature: c_signature.as_ptr(),
        fn_ptr: probe_fn,
    }];
    unsafe {
        hook_jni(api.env, c_class.as_ptr(), methods.as_mut_ptr(), 1);
    }
    let old_ptr = methods[0].fn_ptr;
    if old_ptr.is_null() || old_ptr == probe_fn {
        return Err("jni method not found or not hooked");
    }
    log::info(&format!(
        "jni hook installed class={entry_class} method={method} signature=()V"
    ));
    Ok(old_ptr)
}

/// Activate configured probes. `None` (no `hook.conf`) never calls hook APIs.
pub fn activate(config: Option<&str>, api: &HookApi) -> HookReport {
    let mut report = HookReport::default();
    let Some(config) = config else {
        return report;
    };
    let (entries, rejected) = parse_hooks_detailed(config);
    if rejected > 0 {
        log::warn(&format!(
            "hook config rejected unsupported entries={rejected}"
        ));
    }
    if entries.is_empty() {
        log::info("hook config has no valid entries");
        return report;
    }
    let Some(set_option) = api.set_option else {
        log::warn("set_option api missing: hooks skipped");
        report.failed += 1;
        return report;
    };
    unsafe {
        set_option(api.impl_, DLCLOSE_MODULE_LIBRARY);
    }

    let mut plt_old: Option<*mut c_void> = None;
    for entry in entries {
        match entry {
            HookEntry::Plt {
                library,
                symbol,
                signature,
            } => {
                let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
                let Some(id) = find_library_id(&maps, &library) else {
                    log::warn(&format!(
                        "plt hook skipped: library not mapped library={library} symbol={symbol}"
                    ));
                    report.failed += 1;
                    continue;
                };
                match install_plt(api, id, &symbol) {
                    Ok(old_ptr) => {
                        store_label(
                            &PLT_LABEL,
                            format!("symbol={symbol} library={library} signature={signature}"),
                        );
                        plt_old = Some(old_ptr);
                        report.plt_registered += 1;
                    }
                    Err(reason) => {
                        log::warn(&format!(
                            "plt hook failed library={library} symbol={symbol} reason={reason}"
                        ));
                        report.failed += 1;
                    }
                }
            }
            HookEntry::Jni {
                class_name,
                method_name,
                signature,
            } => match install_jni(api, &class_name, &method_name) {
                Ok(old_ptr) => {
                    ORIGINAL_JNI.store(old_ptr, Ordering::SeqCst);
                    store_label(
                        &JNI_LABEL,
                        format!("class={class_name} method={method_name} signature={signature}"),
                    );
                    report.jni_installed += 1;
                }
                Err(reason) => {
                    log::warn(&format!(
                        "jni hook failed class={class_name} method={method_name} reason={reason}"
                    ));
                    report.failed += 1;
                }
            },
        }
    }

    if report.plt_registered > 0 {
        let Some(commit) = api.plt_commit else {
            log::warn("plt hook commit api missing");
            report.failed += 1;
            return report;
        };
        let committed = unsafe { commit() };
        if committed {
            log::info("plt hook commit ok");
        } else {
            log::warn("plt hook commit failed");
            report.failed += 1;
        }
        match plt_old {
            Some(old_ptr) if !old_ptr.is_null() => {
                ORIGINAL_PLT.store(old_ptr, Ordering::SeqCst);
            }
            _ => {
                log::warn("plt hook original pointer unavailable");
                report.failed += 1;
            }
        }
    }
    log::info(&format!(
        "hooks applied plt={} jni={} failed={}",
        report.plt_registered, report.jni_installed, report.failed
    ));
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    static PLT_CALLS: AtomicUsize = AtomicUsize::new(0);
    static JNI_CALLS: AtomicUsize = AtomicUsize::new(0);
    static SET_OPTIONS: AtomicUsize = AtomicUsize::new(0);
    static PLT_REGISTERS: AtomicUsize = AtomicUsize::new(0);
    static PLT_COMMITS: AtomicUsize = AtomicUsize::new(0);
    static JNI_HOOKS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn test_plt_original() -> c_int {
        PLT_CALLS.fetch_add(1, Ordering::SeqCst);
        4242
    }

    unsafe extern "C" fn test_jni_original(_env: *mut c_void, _this: *mut c_void) {
        JNI_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C" fn fake_set_option(_impl_: *mut c_void, option: c_int) {
        assert_eq!(option, DLCLOSE_MODULE_LIBRARY);
        SET_OPTIONS.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C" fn fake_plt_register(
        _dev: u64,
        _inode: u64,
        _symbol: *const c_char,
        _new_func: *mut c_void,
        old_func: *mut *mut c_void,
    ) {
        PLT_REGISTERS.fetch_add(1, Ordering::SeqCst);
        unsafe {
            *old_func = test_plt_original as *const () as *mut c_void;
        }
    }

    unsafe extern "C" fn fake_plt_commit() -> bool {
        PLT_COMMITS.fetch_add(1, Ordering::SeqCst);
        true
    }

    unsafe extern "C" fn fake_hook_jni(
        env: *mut c_void,
        class_name: *const c_char,
        methods: *mut JniNativeMethod,
        num_methods: c_int,
    ) {
        let _ = env;
        let class_text = unsafe { CStr::from_ptr(class_name) }.to_str().unwrap();
        assert_eq!(class_text, "com/example/Main");
        assert_eq!(num_methods, 1);
        JNI_HOOKS.fetch_add(1, Ordering::SeqCst);
        unsafe {
            let method = &mut *methods;
            assert_eq!(CStr::from_ptr(method.signature).to_str().unwrap(), "()V");
            method.fn_ptr = test_jni_original as *const () as *mut c_void;
        }
    }

    fn fake_api() -> HookApi {
        HookApi {
            impl_: ptr::null_mut(),
            env: 1usize as *mut c_void,
            set_option: Some(fake_set_option),
            hook_jni: Some(fake_hook_jni),
            plt_register: Some(fake_plt_register),
            plt_commit: Some(fake_plt_commit),
        }
    }

    #[test]
    fn parser_keeps_explicit_entries_and_rejects_unknown_lines() {
        let text = "\n# comment\nunknown command here\nplt libc.so getpid extra\n\
                    plt libc.so getpid\nplt libc.so getpid (I)I\n\
                    plt libc.so getpid ()I\nplt libc.so getuid ()I\n\
                    jni com.example.Main probe (I)V\njni com.example.Main probe\n\
                    jni com.example.Main probe ()I\njni com.example.Main probe ()V\n\
                    jni com.example.Main other ()V\n";
        let entries = parse_hooks(text);
        assert_eq!(
            entries,
            vec![
                HookEntry::Plt {
                    library: "libc.so".to_owned(),
                    symbol: "getpid".to_owned(),
                    signature: "()I".to_owned(),
                },
                HookEntry::Jni {
                    class_name: "com.example.Main".to_owned(),
                    method_name: "probe".to_owned(),
                    signature: "()V".to_owned(),
                },
            ]
        );
        let (_, rejected) = parse_hooks_detailed(text);
        assert_eq!(rejected, 9);
        assert!(parse_hooks("").is_empty());
        assert!(parse_hooks("# only comments\n").is_empty());
    }

    #[test]
    fn unsupported_signatures_are_rejected_without_hook_api_calls() {
        let _guard = TEST_LOCK.lock().unwrap();
        SET_OPTIONS.store(0, Ordering::SeqCst);
        PLT_REGISTERS.store(0, Ordering::SeqCst);
        PLT_COMMITS.store(0, Ordering::SeqCst);
        JNI_HOOKS.store(0, Ordering::SeqCst);
        let config = "plt libc.so getpid\nplt libc.so getpid (I)I\n\
                      plt libc.so getpid (void)int\n\
                      jni com.example.Main probe\n\
                      jni com.example.Main probe (I)V\n\
                      jni com.example.Main probe ()I\n";
        let (entries, rejected) = parse_hooks_detailed(config);
        assert!(entries.is_empty());
        assert_eq!(rejected, 6);
        let api = fake_api();
        let report = activate(Some(config), &api);
        assert_eq!(report, HookReport::default());
        assert_eq!(SET_OPTIONS.load(Ordering::SeqCst), 0);
        assert_eq!(PLT_REGISTERS.load(Ordering::SeqCst), 0);
        assert_eq!(PLT_COMMITS.load(Ordering::SeqCst), 0);
        assert_eq!(JNI_HOOKS.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn unsupported_plt_signature_is_not_used_next_to_valid_entry() {
        let text = "plt libc.so getpid (I)I\nplt libc.so getuid ()I\n";
        let entries = parse_hooks(text);
        assert_eq!(
            entries,
            vec![HookEntry::Plt {
                library: "libc.so".to_owned(),
                symbol: "getuid".to_owned(),
                signature: "()I".to_owned(),
            }]
        );
        assert_eq!(parse_hooks_detailed(text).1, 1);
    }

    #[test]
    fn makedev_and_maps_lookup_match_bionic_format() {
        assert_eq!(android_makedev(0xfe, 0x31), 0xfe31);
        assert_eq!(android_makedev(0x100, 0x123), 0x11_0023);
        let maps = "7f0000000000-7f0000003000 r--p 00000000 fe:31 1234 /system/lib64/libc.so\n\
                   7f0000003000-7f0000006000 r-xp 00003000 fe:31 1234 /system/lib64/libc.so\n\
                   7f0000010000-7f0000011000 rw-p 00000000 00:00 0 [anon]\n";
        assert_eq!(
            find_library_id(maps, "libc.so"),
            Some(LibraryId {
                dev: 0xfe31,
                inode: 1234
            })
        );
        assert_eq!(
            find_library_id(maps, "/system/lib64/libc.so"),
            Some(LibraryId {
                dev: 0xfe31,
                inode: 1234
            })
        );
        assert!(find_library_id(maps, "other.so").is_none());
        assert!(find_library_id(maps, "").is_none());
        assert!(find_library_id("bad line\n", "libc.so").is_none());
    }

    #[test]
    fn no_config_never_calls_hook_apis() {
        let _guard = TEST_LOCK.lock().unwrap();
        SET_OPTIONS.store(0, Ordering::SeqCst);
        PLT_REGISTERS.store(0, Ordering::SeqCst);
        PLT_COMMITS.store(0, Ordering::SeqCst);
        JNI_HOOKS.store(0, Ordering::SeqCst);
        let api = fake_api();
        let report = activate(None, &api);
        assert_eq!(report, HookReport::default());
        assert_eq!(SET_OPTIONS.load(Ordering::SeqCst), 0);
        assert_eq!(PLT_REGISTERS.load(Ordering::SeqCst), 0);
        assert_eq!(PLT_COMMITS.load(Ordering::SeqCst), 0);
        assert_eq!(JNI_HOOKS.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn null_api_pointers_are_handled_without_panic() {
        let _guard = TEST_LOCK.lock().unwrap();
        let api = HookApi {
            impl_: ptr::null_mut(),
            env: ptr::null_mut(),
            set_option: None,
            hook_jni: None,
            plt_register: None,
            plt_commit: None,
        };
        let report = activate(
            Some("plt libc.so getpid ()I\njni com.example.Main probe ()V\n"),
            &api,
        );
        assert_eq!(report.failed, 1);
        assert_eq!(report.plt_registered, 0);
        assert_eq!(report.jni_installed, 0);

        let mut api_with_option = fake_api();
        api_with_option.plt_register = None;
        api_with_option.hook_jni = None;
        let report = activate(
            Some("plt libc.so getpid ()I\njni com.example.Main probe ()V\n"),
            &api_with_option,
        );
        assert_eq!(report.failed, 2);
        assert_eq!(report.plt_registered, 0);
        assert_eq!(report.jni_installed, 0);
    }

    #[test]
    fn missing_library_or_jni_env_logs_and_continues() {
        let _guard = TEST_LOCK.lock().unwrap();
        let api = fake_api();
        let report = activate(Some("plt no_such_lib_xyz.so getpid ()I\n"), &api);
        assert_eq!(report.plt_registered, 0);
        assert_eq!(report.failed, 1);

        let mut api = fake_api();
        api.env = ptr::null_mut();
        let report = activate(Some("jni com.example.Main probe ()V\n"), &api);
        assert_eq!(report.jni_installed, 0);
        assert_eq!(report.failed, 1);
    }

    #[test]
    fn plt_probe_forwards_to_original_once_logged() {
        let _guard = TEST_LOCK.lock().unwrap();
        PLT_CALLS.store(0, Ordering::SeqCst);
        PLT_LOGGED.store(false, Ordering::SeqCst);
        ORIGINAL_PLT.store(ptr::null_mut(), Ordering::SeqCst);
        store_label(&PLT_LABEL, "symbol=getpid library=libc.so signature=()I".to_owned());
        let api = fake_api();
        let old = install_plt(
            &api,
            LibraryId {
                dev: 0xfe31,
                inode: 1234,
            },
            "getpid",
        )
        .unwrap();
        assert_eq!(old, test_plt_original as *const () as *mut c_void);
        ORIGINAL_PLT.store(old, Ordering::SeqCst);
        let first = unsafe { plt_probe() };
        let second = unsafe { plt_probe() };
        assert_eq!(first, 4242);
        assert_eq!(second, 4242);
        assert_eq!(PLT_CALLS.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn jni_probe_forwards_to_original() {
        let _guard = TEST_LOCK.lock().unwrap();
        JNI_CALLS.store(0, Ordering::SeqCst);
        JNI_LOGGED.store(false, Ordering::SeqCst);
        ORIGINAL_JNI.store(ptr::null_mut(), Ordering::SeqCst);
        let api = fake_api();
        let old = install_jni(&api, "com.example.Main", "probe").unwrap();
        assert_eq!(old, test_jni_original as *const () as *mut c_void);
        ORIGINAL_JNI.store(old, Ordering::SeqCst);
        unsafe { jni_probe(ptr::null_mut(), ptr::null_mut()) };
        assert_eq!(JNI_CALLS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn do_not_read_hook_config_with_invalid_dir() {
        assert!(read_hook_config(-1).is_none());
    }
}
