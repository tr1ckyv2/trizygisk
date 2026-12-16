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

module! {
    type: LinkerModule,
    name: "kernel_lkm",
    author: "trizygisk",
    description: "Policy and coordination bridge for trizygisk",
    license: "GPL",
}

struct LinkerModule {
    _miscdev: Pin<KBox<MiscDeviceRegistration<bridge::LinkerDevice>>>,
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

        Ok(Self { _miscdev: miscdev })
    }
}
