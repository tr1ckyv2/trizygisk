// SPDX-License-Identifier: GPL-2.0-only

//! `kernel_lkm`: policy and coordination core for the Tr1Hook userspace broker.
//!
//! The module owns target, mount-view and binding state in kernel memory.
//! It validates the fixed mount-view root policy and exposes a small private
//! `ioctl` ABI on `/dev/gki_linker`. It does not hook the kernel, patch
//! another module, or inject code into zygote.
//!
//! Kbuild compiles this crate as `no_std` Rust; the kernel's Rust rules add
//! the `no_std` crate attribute and select the kernel's own Rust edition and
//! target flags. Do not add `#![no_std]` here or the attribute is applied twice.

use kernel::c_str;
use kernel::miscdevice::{MiscDeviceOptions, MiscDeviceRegistration};
use kernel::prelude::*;

mod bridge;
mod mount_policy;

unsafe extern "C" {
    fn kernel_lkm_sysfs_hide();
    fn kernel_lkm_sysfs_exit();
}

/// Retires this module's `/sys/module/kernel_lkm` tree and frees the
/// detached private metadata on drop. Module/path/process hiding for
/// Tr1Hook belongs to Kasumi Next.
struct SysfsHiding;

impl SysfsHiding {
    fn hide() -> Self {
        // SAFETY: called once from module init after sysfs setup, before
        // module_exit can run.
        unsafe { kernel_lkm_sysfs_hide() };
        Self
    }
}

impl Drop for SysfsHiding {
    fn drop(&mut self) {
        // SAFETY: called once from module_exit after init succeeded.
        unsafe { kernel_lkm_sysfs_exit() };
    }
}

module! {
    type: LinkerModule,
    name: "kernel_lkm",
    author: "trizygisk",
    description: "Policy and coordination bridge for trizygisk",
    license: "GPL",
}

struct LinkerModule {
    _miscdev: Pin<KBox<MiscDeviceRegistration<bridge::LinkerDevice>>>,
    _sysfs_hiding: SysfsHiding,
}

impl kernel::Module for LinkerModule {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        // The policy state must be initialized before the device can be opened.
        bridge::init_policy_state();

        let options = MiscDeviceOptions {
            name: c_str!("gki_linker"),
        };
        let miscdev = KBox::pin_init(
            MiscDeviceRegistration::register(options, bridge::LinkerDevice),
            GFP_KERNEL,
        )?;

        let sysfs_hiding = SysfsHiding::hide();

        Ok(Self {
            _miscdev: miscdev,
            _sysfs_hiding: sysfs_hiding,
        })
    }
}
