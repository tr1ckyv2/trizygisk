# trizygisk

**English** | [Türkçe](README.tr.md) | [Русский](README.ru.md) | [简体中文](README.zh-CN.md)

`trizygisk` is a GKI policy and linker architecture written from scratch that does not use `zygote`/Zygisk injection. The kernel module stores the target, mount view, and binding state. The userspace `Tr1Hook` process verifies the process identity, prepares the view root, and manages the binding token issued by the kernel.

This project does not patch the files of another root/Zygisk module. The compatibility alignment with Kasumi Next is an independent implementation of the same defensive principles; it does not link to Kasumi Next binaries or to its private ABI.

> This repository is not a hook, ELF loader, or code injection engine. Actual mount setup and target-specific binding operations are outside this layer. "Binding" here means a target recognized by the kernel + a view generation + a token record.

## 1. Selected target and versions

| Field | Choice |
|---|---|
| Kernel architecture | `arm64` |
| GKI branch | GKI 2.0 ACK `android16-6.12` (Linux `6.12.97`) |
| Kernel configuration | Rust-for-Linux `CONFIG_RUST=y`, Linux 6.12 `miscdevice` / `ioctl` API |
| `KDIR` | `/path/to/gki/kernel/build` (Makefile default; replace with the real `android16-6.12` GKI build tree) |
| Kernel module language | `no_std` Rust, `kernel` crate; Kbuild v6.12 adds the `no_std` and edition flags itself |
| Kernel toolchain | Android Rust `1.82.0.p2` (`linux-x86/1.82.0.p2`, `rustc 1.82.0-dev`), LLVM/Clang 19 compatible GKI environment, `bindgen 0.72.1` |
| Userspace | Rust `edition = "2024"`, target `aarch64-linux-android` (`arm64-v8a`) |
| Userspace toolchain on this machine | `rustc 1.100.1`, `cargo 1.100.1` |

The kernel module is built with Kbuild, not Cargo, using the kernel's own `rustc` and `kernel` crate. For this reason `kernel_lkm` is outside the Cargo workspace. `kernel_lkm/Cargo.toml` says `edition = "2024"` as a source manifest; in the actual kernel build, the `rust_common_flags` flags of Kbuild determine `no_std` and the edition. The kernel source uses syntax valid in both 2021 and 2024 editions and does not add the `#![no_std]` attribute itself. Build the module separately for the exact KMI of the target device and with the same Rust toolchain that built the kernel.

Set `RUSTC_FORCE_RUSTC_VERSION=rustc-android` for GKI Rust symbols; otherwise the `kernel` and `core` symbol hashes do not match GKI `vmlinux.symvers`. KDIR must have `CONFIG_RUST_INLINE_HELPERS=y` and `RUSTC_CLANG_LLVM_COMPATIBLE=y`.

Kbuild enforces two gates in the `Kbuild` file:

1. `CONFIG_RUST=y` must be set.
2. The kernel version must be at least `6.12`; the `MiscDevice::ioctl` and `UserSlice` APIs used here correspond to this series.

## 2. Communication interface: private `misc` device + `ioctl`

`/dev/gki_linker` is a `misc` character device. Why `ioctl`:

- It does not export a new KMI symbol; the module is a standalone module that uses existing kernel symbols (see §6 for the KMI restriction on unsigned modules in stock GKI).
- It needs no `netlink` family registration or `sysfs` node tree.
- It provides fixed-size copied structures and a single locked state machine.
- Device node access can be restricted with SELinux/permissions.

The private `ioctl` magic number is `0xEC`. All payloads have fixed sizes; padding fields are written explicitly and locked down with `static_assert`/tests on both sides.

| Command | Number | Direction | Payload size | Purpose |
|---|---|---:|---:|---|
| `GKI_LINKER_GET_ABI` | `0x00` | read | 64 | ABI version, limits, profile name, capability mask |
| `GKI_LINKER_VIEW_REGISTER` | `0x10` | write | 168 | Register a view; a higher generation invalidates old bindings |
| `GKI_LINKER_VIEW_REMOVE` | `0x11` | write | 24 | Remove a view; with `FORCE`, also clean up targets and bindings |
| `GKI_LINKER_TARGET_REGISTER` | `0x20` | write | 72 | Register a target with `(pid, start_time)` |
| `GKI_LINKER_TARGET_LOOKUP` | `0x21` | read/write | 96 | Return the target's current view generation and binding state |
| `GKI_LINKER_TARGET_REMOVE` | `0x22` | write | 24 | Remove a target and its binding, if any |
| `GKI_LINKER_BIND` | `0x30` | read/write | 56 | Bind the target to the view generation; generate a token |
| `GKI_LINKER_UNBIND` | `0x31` | write | 40 | Remove the binding if the token matches |

Error codes:

| `errno` | Meaning |
|---|---|
| `EPERM` | The caller's process group ID does not match the reported `linker_pid`, or the target UID is outside the application range |
| `ENOENT` | View, target, or binding does not exist |
| `EAGAIN` | View generation or binding token is stale |
| `EEXIST` | The same view generation is already registered with a different root identity |
| `EBUSY` | The view is still in use, or the target is already bound and cannot be changed |
| `ENOSPC` | Fixed table limit exceeded |
| `EINVAL` / `ENOTTY` | Invalid field/ABI or unknown command |

Fixed limits: at most 64 targets, 16 views, 128-byte path, 32-byte application label (at most 31 ASCII characters).

### Kernel state machine

- **View generation:** If a higher `generation` is registered for the same `view_id`, the view is updated and all active bindings in that view are invalidated under a single lock. Targets remain; they must be bound again. The same generation with the same root identity is idempotent; a different root identity returns `EEXIST`.
- **PID reuse:** If the same `pid` appears with a different `start_time`, the old target and its binding are deleted. The old binding token cannot affect the new process.
- **Binding:** The target, view, and current view generation must match. Each target has at most one binding. Tokens are non-zero and increase monotonically without colliding with an active token.
- **Caller check:** `BIND` and `UNBIND` requests require the caller's process group ID (`current!().group_leader().pid()`) to equal the `linker_pid` value in the request.
- **Safe cleanup:** `TARGET_REMOVE` also deletes the target's binding. `VIEW_REMOVE` returns `EBUSY` if the view still has targets without `FORCE`; with `FORCE`, it removes all targets and bindings in that view in one operation. `UNBIND` with an old token cannot remove a new binding (`EAGAIN`).

## 3. Mount / path consistency (Kasumi Next compatible design)

The mount syscall is not called on the kernel side. Instead, the view's path and identity contract is enforced in the kernel:

- A view root can only be `/data/adb/gki_linker/views/<view_id>`. The path must exactly match the decimal form of the view ID, and the rest of the field must be NUL. `.`, `..`, double slashes, a trailing slash, or any other directory are rejected.
- A view root cannot be placed under protected prefixes such as `/system`, `/vendor`, `/apex`, `/product`, `/odm`, `/data/data`, `/data/user`, `/data/adb/modules`, `/data/adb/ksu`, `/data/adb/magisk`. This aims to prevent shadowing or mounting over a system path or another module's path.
- View registration carries `root_dev` and `root_ino` fields. Userspace verifies that the root directory is a real directory, not a symbolic link, that its canonical path equals the fixed path, and that its permissions are `0700`.
- During binding, the broker re-inspects the root. If `dev`/`ino` changed, the binding is rejected and a new view generation must be registered.
- Targets are accepted only in the application UID range (`uid >= 10000`); root and low-UID system processes cannot be targets. The application label has the form of an ASCII package name and cannot contain a path separator.

These principles align with Kasumi Next style isolated-view design: a fixed private root, canonical path, no touching another module's area, and generation consistency. This repository does not connect to Kasumi Next's own kernel module or userspace files.

**Scope limit:** Real mount namespace creation, bind mounts, `pivot_root`, and symbolic-link placement are not in this repository. `FixedViewStore` only prepares and verifies the fixed root directory. The layer that performs mounting must populate the view root according to this contract and then call `register_view` / the binding flow.

## 4. Userspace broker: Tr1Hook

`Tr1Hook` consists of three layers:

- `protocol.rs`: an exact mirror of the kernel ABI, `ioctl` numbers, path/label policy, and size tests.
- `connector.rs`: `IoctlTransport`, `DeviceTransport`, typed `Bridge`, `/proc`-based `ProcfsProbe`, `FixedViewStore`, and high-level `Tr1Hook`.
- `lib.rs`: error type, `errno` constants, and re-exports.

### Flow

1. `Tr1Hook::open_device()` opens `/dev/gki_linker` and validates the `GET_ABI` response. The connection is rejected if the ABI version, magic number, limits, device name, `kasumi-next-v1` profile name, or capability mask do not match.
2. `register_view(view_id, generation)` prepares/inspects the fixed root and registers `(dev, ino, generation)` with the kernel.
3. `register_target(pid, selector, view_id)` validates these fields:
   - `/proc/<pid>/stat` field 22: `start_time` (process identity against PID reuse),
   - `/proc/<pid>/status` effective UID from the `Uid:` line,
   - `/proc/<pid>/cmdline` first argument: package name or `package:private_process` form.
   Zombie/dead processes, root/system UIDs, and processes with mismatched label or UID are rejected.
4. `bind(target)` re-inspects the process, re-verifies the view root, and sends the `BIND` request with its own process identity. If the process identity changed, the old target is safely removed from the kernel and an `Identity` error is returned.
5. `lookup(pid)` returns the live process's current kernel record; if there is no `binding` field, the target is registered but unbound.
6. `unbind(binding)` removes the binding only if the token matches. If the token is already gone or stale, the operation is treated as successful; a new binding is not harmed.
7. `detach_target(target)`, `remove_view(view_id, generation, force)`, and `shutdown(force)` provide safe cleanup on error paths and at shutdown.

### Example use

```rust
use tr1hook::{AppSelector, Tr1Hook};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut linker = Tr1Hook::open_device()?;

    linker.register_view(7, 1)?;
    let selector = AppSelector::new("com.example.app", 10_123)?;
    let target = linker.register_target(4242, &selector, 7)?;
    let binding = linker.bind(&target)?;

    println!("binding_id={}", binding.binding_id);

    linker.unbind(&binding)?;
    linker.detach_target(&target)?;
    linker.remove_view(7, Some(1), false)?;
    Ok(())
}
```

`Tr1Hook<T, P, V>` accepts pluggable components for transport, process probe, and view store. Unit tests run the full lifecycle with a fake kernel, probe, and view store without a real `/proc` or `/dev`.

## 5. Trust boundary

- `/dev/gki_linker` should be accessible only to the privileged broker (root ownership and `0600` permissions; further restricted by SELinux policy). The kernel module does not perform an additional privilege check; access control belongs to the device node and SELinux layer.
- The broker must run in the init PID namespace; otherwise the PID from `current!().group_leader().pid()` and `/proc` can differ.
- The kernel enforces structural invariants and generation/token consistency. Live process verification and actual mount integrity are the responsibility of the userspace broker.
- `FixedViewStore` assumes the `/data/adb/gki_linker/views` base is controlled by root. It does not create directories outside the fixed prefix. For full protection against local filesystem races, the calling environment must keep this base trusted.
- Kernel state persists until the module is unloaded. If the broker crashes, a new broker can clean up by calling `remove_view(..., force=true)` or `shutdown(true)` for known `view_id` values. The kernel does not provide an `ioctl` to list registered views.

## 6. Build and verification

### Kernel module

Prerequisites: `CONFIG_RUST=y`, `CONFIG_RUST_INLINE_HELPERS=y`, prepared `kernel` crate metadata, a real `android16-6.12` `arm64` GKI build tree; Android Rust `1.82.0.p2` compatible with the kernel build, an LLVM/Clang 19 compatible GKI toolchain, and `bindgen`. Use the toolchain environment variables of your GKI build environment.

```sh
cd kernel_lkm
make KDIR=/path/to/gki/kernel/build
# Result: kernel_lkm.ko
make KDIR=/path/to/gki/kernel/build clean
```

Kbuild compiles `src/lib.rs` with its Rust rules via `kernel_lkm-y := src/lib.o` and links the composite module as `kernel_lkm.ko`. Do not try a random mainline kernel; the KMI and Rust ABI must match the device kernel.

### KMI whitelist check

At the end of `make`, `kernel_lkm/check_kmi_whitelist.py` runs. It compares the module's undefined symbols (`nm -u kernel_lkm.ko`) with the target GKI KMI whitelist. The whitelist is found in this order:

1. `KMI_WHITELIST=/path/to/abi_symbollist.raw` (if given explicitly),
2. `$(KDIR)/abi_symbollist.raw`,
3. the union of `$(KDIR)/gki/<arch>/symbols/*` files (`aarch64` for `arm64`).

Imported symbols outside the whitelist are listed and the build ends with an error, so it is visible before the module is loaded why an unsigned module gets `-EACCES` (`Protected symbol`) on stock GKI. Example output:

```text
kernel_lkm: ERROR: 14 of 26 imported symbol(s) are outside the target GKI KMI whitelist:
  _RNvMs1_NtCsdfZWD8DztAw_6kernel4taskNtB5_4Task7current
  ...
  _copy_from_user
  _copy_to_user
kernel_lkm: an unsigned external module cannot import these symbols on stock GKI; the loader rejects them with -EACCES ("Protected symbol") ...
```

To run the check as a warning only, use `KMI_WHITELIST_WARN_ONLY=1`. If the whitelist file is absent, the check fails; if you use an out-of-tree `KDIR`, provide its path with `KMI_WHITELIST`.

### Device smoke test example

`tr1hook/examples/device_smoke.rs` runs a 7-step lifecycle over the real `/dev/gki_linker`: ABI read, view registration, target registration, binding, lookup verification, unbind twice, target detach, and view removal. The target process must have an application UID (`>= 10000`) and the first argument of `/proc/<pid>/cmdline` must be in package name form (`com.example.app` or `com.example.app:process`).

```sh
# Static musl example (with the Android NDK linker or a compatible aarch64 linker):
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-ld \
  cargo build --release --example device_smoke --target aarch64-unknown-linux-musl

# On the device as root, with /dev/gki_linker loaded:
./device_smoke --pid <app-pid> [--view-id 7] [--generation 1]
# End of successful output: "SMOKE OK" and exit code 0.
```

On error, the example calls `shutdown(true)` to clean up kernel state left by this run. Because of `FixedViewStore`, the `/data/adb/gki_linker/views/<view_id>` directory must be creatable.

### Userspace

```sh
cargo test -p tr1hook
cargo check --target aarch64-linux-android -p tr1hook
```

To produce a real binary for `aarch64-linux-android`, configure an Android NDK linker (for example `CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER`); `cargo check` and the static musl `device_smoke` build were performed in this repository.

### Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request:

- `cargo test --workspace --locked`
- `cargo check --workspace --all-targets --locked`
- `kernel_lkm/check_kmi_whitelist.py` against a small ELF fixture and a temporary KMI whitelist to verify the pass and reject paths (the hosted runner does not have a full GKI `KDIR`).

### Results observed in this workspace

- `cargo test --workspace`: **14 tests passed, 0 failed**.
- `cargo check --workspace --examples`: **passed**.
- `cargo check --target aarch64-linux-android -p tr1hook`: **passed**.
- The `device_smoke` static `aarch64-unknown-linux-musl` example **built** (686K, static ELF).
- `kernel_lkm.ko` **built** with the real `android16-6.12` GKI KDIR (501K, `modinfo` vermagic: `6.12.97-android16-7-g68cbc68b62af-ab17208047-4k SMP preempt mod_unload modversions aarch64`; modpost resolved all symbols).
- The KMI whitelist check **reports 14 of 26 imported symbols** outside the whitelist for this module (Rust `kernel`/`core` symbols plus `_copy_from_user`/`_copy_to_user`); this matches the `Protected symbol` rejection on stock GKI.

### GKI loading limit and QEMU verification

The official GKI `Image-17208047` was booted in QEMU; `insmod kernel_lkm.ko` returned `Permission denied` (`insmod_rc=13`) on the stock image. Dmesg reason: `kernel_lkm: Protected symbol: ... (err -13)`. Stock GKI enables `CONFIG_TRIM_UNUSED_KSYMS=y` and `CONFIG_MODULE_SIG_PROTECT=y`; an unsigned external module cannot import vmlinux symbols outside the KMI whitelist (including Rust `kernel`/`core` crate symbols and `_copy_from_user`). Therefore this `kernel_lkm.ko` cannot be loaded as an unsigned module on a stock GKI Image. On a real device it must be signed with the GKI signing key or included in the GKI build/the symbols must be added to the whitelist; this environment has no private GKI signing key and no physical Android device.

The end-to-end `ioctl` flow was verified with a test kernel built locally for QEMU from the same real `android16-6.12` source tree (`/tmp/gki/common`): `6.12.97-gki-smoke`, `CONFIG_RUST=y`, `CONFIG_RUST_INLINE_HELPERS=y`, `CONFIG_TRIM_UNUSED_KSYMS=n`, `CONFIG_MODULE_SIG=n`, `CONFIG_MODVERSIONS=n` (based on arm64 defconfig). The module was also built from the same source with the same KDIR (36K, vermagic `6.12.97-gki-smoke SMP preempt mod_unload aarch64`). With QEMU `-M virt -cpu cortex-a72`:

- `insmod_rc=0`; dmesg: `kernel_lkm: gki_linker: policy bridge ready (ABI 1)`;
- misc device: `/dev/gki_linker` (`10:257`);
- target: `pid=62`, `uid=10123`, `cmdline=com.example.gki_smoke`;
- `device_smoke`: ABI `1`, `magic=0xec`, `profile=kasumi-next-v1`; all 7 steps passed, `SMOKE OK`, `device_smoke_rc=0`;
- dmesg: view registered, target registered, bound, unbound, target removed, view removed lines observed.

**Limit:** This verification was not on an official stock GKI image or a physical Android device, but on a QEMU ARM64 kernel built from the same `android16-6.12` source with a test configuration. Unsigned loading on stock GKI and real device behavior were not verified; a stock GKI test requires the module's GKI signature/KMI whitelist.

For the first check on a device (with a suitable GKI-signed `.ko`):

```sh
insmod kernel_lkm.ko
dmesg | grep gki_linker
# Expected: "gki_linker: policy bridge ready (ABI 1)"
ls -l /dev/gki_linker
```

## 7. License

This repository is licensed under the GNU General Public License v2.0 only
(`GPL-2.0-only`). See [LICENSE](LICENSE).

The Rust and kernel sources carry the SPDX identifier `GPL-2.0-only`. The
vendored `lkmloader` copy under
`prototypes/task_work_inject/build/kernelsu/lkmloader/` is an exception: it
remains under the MIT License (see its `LICENSE`), and the KernelSU module ZIP
ships that notice as `LICENSE.lkmloader`.
