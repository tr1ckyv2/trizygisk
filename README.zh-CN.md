# trizygisk

[English](README.md) | [Türkçe](README.tr.md) | [Русский](README.ru.md) | **简体中文**

`trizygisk` 是一个从零编写的 GKI 策略与绑定架构，不使用 `zygote`/Zygisk 注入。内核模块保存目标、挂载视图（view）和绑定状态。用户空间的 `Tr1Hook` 进程验证进程身份、准备视图根目录，并管理内核签发的绑定令牌。

本项目不会对其他 root/Zygisk 模块的文件打补丁。与 Kasumi Next 的兼容设计是相同防御原则的独立实现；它不链接 Kasumi Next 的二进制文件，也不使用其私有 ABI。

> 本仓库不是钩子、ELF 加载器或代码注入引擎。实际的挂载设置和目标特定的绑定操作不在这一层内。这里的“绑定”是指内核认可的目标 + 视图代 + 令牌记录。

## 1. 选定的目标与版本

| 字段 | 选择 |
|---|---|
| 内核架构 | `arm64` |
| GKI 分支 | GKI 2.0 ACK `android16-6.12`（Linux `6.12.97`） |
| 内核配置 | Rust-for-Linux `CONFIG_RUST=y`，Linux 6.12 `miscdevice` / `ioctl` API |
| `KDIR` | `/path/to/gki/kernel/build`（Makefile 默认值；请替换为真实的 `android16-6.12` GKI 构建树） |
| 内核模块语言 | `no_std` Rust、`kernel` crate；Kbuild v6.12 会自行添加 `no_std` 和 edition 标志 |
| 内核工具链 | Android Rust `1.82.0.p2`（`linux-x86/1.82.0.p2`、`rustc 1.82.0-dev`），兼容 LLVM/Clang 19 的 GKI 环境，`bindgen 0.72.1` |
| 用户空间 | Rust `edition = "2024"`，目标 `aarch64-linux-android`（`arm64-v8a`） |
| 本机用户空间工具链 | `rustc 1.100.1`、`cargo 1.100.1` |

内核模块使用 Kbuild 构建，而不是 Cargo，并使用内核自身的 `rustc` 和 `kernel` crate。因此 `kernel_lkm` 不在 Cargo 工作区内。`kernel_lkm/Cargo.toml` 在源码清单中写有 `edition = "2024"`；在实际内核构建中，`no_std` 和 edition 由 Kbuild 的 `rust_common_flags` 标志决定。内核源码使用的语法在 2021 和 2024 edition 中均有效，并且不会自行添加 `#![no_std]` 属性。请针对目标设备的精确 KMI，并使用构建该内核的同一 Rust 工具链单独构建模块。

对于 GKI Rust 符号，必须设置 `RUSTC_FORCE_RUSTC_VERSION=rustc-android`；否则 `kernel` 和 `core` 的符号哈希将与 GKI `vmlinux.symvers` 不匹配。KDIR 中必须包含 `CONFIG_RUST_INLINE_HELPERS=y` 和 `RUSTC_CLANG_LLVM_COMPATIBLE=y`。

Kbuild 在 `Kbuild` 文件中强制实施两个条件：

1. 必须启用 `CONFIG_RUST=y`。
2. 内核版本必须至少为 `6.12`；所使用的 `MiscDevice::ioctl` 和 `UserSlice` API 对应这一系列。

## 2. 通信接口：私有 `misc` 设备 + `ioctl`

`/dev/gki_linker` 是一个 `misc` 字符设备。为什么使用 `ioctl`：

- 它不导出新的 KMI 符号；模块是使用现有内核符号的独立模块（关于原生 GKI 中未签名模块的 KMI 限制，见 §6）。
- 不需要 `netlink` 族注册或 `sysfs` 节点树。
- 提供固定大小、可复制的结构和单一加锁状态机。
- 可以通过 SELinux/权限限制设备节点访问。

私有 `ioctl` 魔法数为 `0xEC`。所有载荷都是固定大小；填充字段显式写入，并在两端通过 `static_assert`/测试锁定。

| 命令 | 编号 | 方向 | 载荷大小 | 用途 |
|---|---|---:|---:|---|
| `GKI_LINKER_GET_ABI` | `0x00` | 读 | 64 | ABI 版本、限制、配置文件名、能力掩码 |
| `GKI_LINKER_VIEW_REGISTER` | `0x10` | 写 | 168 | 注册视图；更高的代会令旧绑定失效 |
| `GKI_LINKER_VIEW_REMOVE` | `0x11` | 写 | 24 | 移除视图；带 `FORCE` 时同时清理目标和绑定 |
| `GKI_LINKER_TARGET_REGISTER` | `0x20` | 写 | 72 | 用 `(pid, start_time)` 注册目标 |
| `GKI_LINKER_TARGET_LOOKUP` | `0x21` | 读/写 | 96 | 返回目标的当前视图代和绑定状态 |
| `GKI_LINKER_TARGET_REMOVE` | `0x22` | 写 | 24 | 移除目标及其绑定（如果有） |
| `GKI_LINKER_BIND` | `0x30` | 读/写 | 56 | 将目标绑定到视图代；生成令牌 |
| `GKI_LINKER_UNBIND` | `0x31` | 写 | 40 | 令牌匹配时移除绑定 |

错误码：

| `errno` | 含义 |
|---|---|
| `EPERM` | 调用者的进程组 ID 与上报的 `linker_pid` 不匹配，或目标 UID 不在应用范围内 |
| `ENOENT` | 视图、目标或绑定不存在 |
| `EAGAIN` | 视图代或绑定令牌已过期 |
| `EEXIST` | 同一视图代已使用不同的根身份注册 |
| `EBUSY` | 视图仍在使用，或目标已绑定且无法更改 |
| `ENOSPC` | 超出固定表限制 |
| `EINVAL` / `ENOTTY` | 字段/ABI 无效或命令未知 |

固定限制：最多 64 个目标、16 个视图、128 字节路径、32 字节应用标签（最多 31 个 ASCII 字符）。

### 内核状态机

- **视图代：** 如果为同一 `view_id` 注册更高的 `generation`，视图会更新，并在同一把锁下使该视图中的所有活动绑定失效。目标保留，但必须重新绑定。相同代和相同根身份是幂等的；不同根身份返回 `EEXIST`。
- **PID 重用：** 如果同一 `pid` 携带不同的 `start_time` 到来，旧目标及其绑定会被删除。旧绑定令牌无法影响新进程。
- **绑定：** 目标、视图和当前视图代必须匹配。每个目标最多只能有一个绑定。令牌非零，单调递增，且不会与活动令牌冲突。
- **调用者检查：** `BIND` 和 `UNBIND` 请求要求调用者的进程组 ID（`current!().group_leader().pid()`）等于请求中的 `linker_pid` 值。
- **安全清理：** `TARGET_REMOVE` 同时删除目标的绑定。没有 `FORCE` 时，如果视图仍有目标，`VIEW_REMOVE` 返回 `EBUSY`；带 `FORCE` 时，在单个操作中清理该视图中的所有目标和绑定。使用旧令牌调用 `UNBIND` 无法删除新绑定（`EAGAIN`）。

## 3. 挂载 / 路径一致性（兼容 Kasumi Next 的设计）

内核侧不调用 mount 系统调用。相反，内核强制实施视图的路径和身份契约：

- 视图根只能是 `/data/adb/gki_linker/views/<view_id>`。路径必须与视图 ID 的十进制形式完全匹配，字段剩余部分必须为 NUL。拒绝 `.`、`..`、双斜杠、尾部斜杠或其他目录。
- 视图根不能放在受保护前缀下面，例如 `/system`、`/vendor`、`/apex`、`/product`、`/odm`、`/data/data`、`/data/user`、`/data/adb/modules`、`/data/adb/ksu`、`/data/adb/magisk`。目的是防止遮蔽或挂载覆盖系统路径或其他模块的路径。
- 视图注册携带 `root_dev` 和 `root_ino` 字段。用户空间验证根目录是真实目录而非符号链接，其规范路径等于固定路径，并且权限为 `0700`。
- 绑定时，broker 会重新检查根目录。如果 `dev`/`ino` 发生变化，则拒绝绑定，必须注册新的视图代。
- 只接受应用 UID 范围（`uid >= 10000`）内的目标；root 和低 UID 系统进程不能作为目标。应用标签采用 ASCII 包名形式，不能包含路径分隔符。

这些原则与 Kasumi Next 风格的隔离视图设计一致：固定私有根、规范路径、不触碰其他模块区域以及代一致性。本仓库不连接 Kasumi Next 自己的内核模块或用户空间文件。

**范围限制：** 本仓库不包含实际创建 mount namespace、bind mount、`pivot_root` 和符号链接放置。`FixedViewStore` 只准备并验证固定根目录。执行挂载的层必须按该契约填充视图根，然后调用 `register_view` / 绑定流程。

## 4. 用户空间代理：Tr1Hook

`Tr1Hook` 由三层组成：

- `protocol.rs`：内核 ABI 的精确镜像、`ioctl` 编号、路径/标签策略和大小测试。
- `connector.rs`：`IoctlTransport`、`DeviceTransport`、类型化 `Bridge`、基于 `/proc` 的 `ProcfsProbe`、`FixedViewStore` 和高级 `Tr1Hook`。
- `lib.rs`：错误类型、`errno` 常量和重新导出。

### 流程

1. `Tr1Hook::open_device()` 打开 `/dev/gki_linker` 并验证 `GET_ABI` 响应。如果 ABI 版本、魔法数、限制、设备名、`kasumi-next-v1` 配置文件名或能力掩码不匹配，则拒绝连接。
2. `register_view(view_id, generation)` 准备/检查固定根，并将 `(dev, ino, generation)` 注册到内核。
3. `register_target(pid, selector, view_id)` 验证以下字段：
   - `/proc/<pid>/stat` 字段 22：`start_time`（用于防止 PID 重用的进程身份），
   - `/proc/<pid>/status` 中 `Uid:` 行的有效 UID，
   - `/proc/<pid>/cmdline` 的第一个参数：包名或 `包名:私有进程` 形式。
   僵尸/死亡进程、root/system UID、标签或 UID 不匹配的进程都会被拒绝。
4. `bind(target)` 重新检查进程，重新验证视图根，并使用自身进程身份发送 `BIND` 请求。如果进程身份发生变化，会从内核安全移除旧目标并返回 `Identity` 错误。
5. `lookup(pid)` 返回存活进程的当前内核记录；如果没有 `binding` 字段，说明目标已注册但未绑定。
6. `unbind(binding)` 仅在令牌匹配时移除绑定。如果令牌已不存在或已过期，操作视为成功，不会破坏新的绑定。
7. `detach_target(target)`、`remove_view(view_id, generation, force)` 和 `shutdown(force)` 在错误路径和关闭时提供安全清理。

### 使用示例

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

`Tr1Hook<T, P, V>` 接受可插拔的传输、进程探测和视图存储组件。单元测试使用模拟内核、探测和视图存储运行完整生命周期，不需要真实的 `/proc` 或 `/dev`。

## 5. 信任边界

- `/dev/gki_linker` 应仅允许特权 broker 访问（root 所有、`0600` 权限；并通过 SELinux 策略进一步限制）。内核模块本身不做额外权限检查；访问控制属于设备节点和 SELinux 层。
- broker 必须在 init PID 命名空间中运行；否则 `current!().group_leader().pid()` 与 `/proc` 中的 PID 可能不同。
- 内核强制实施结构不变量和代/令牌一致性。存活进程验证和实际挂载完整性由用户空间 broker 负责。
- `FixedViewStore` 假定 `/data/adb/gki_linker/views` 基础目录由 root 控制。它不会在固定前缀之外创建目录。要完全防止本地文件系统竞争，调用环境必须保持该基础目录可信。
- 内核状态会一直保留到模块卸载。如果 broker 崩溃，新 broker 可以针对已知的 `view_id` 调用 `remove_view(..., force=true)` 或 `shutdown(true)` 进行清理。内核不提供列出已注册视图的 `ioctl`。

## 6. 构建与验证

### 内核模块

前提条件：`CONFIG_RUST=y`、`CONFIG_RUST_INLINE_HELPERS=y`、已准备好的 `kernel` crate 元数据、真实的 `android16-6.12` `arm64` GKI 构建树；与内核构建兼容的 Android Rust `1.82.0.p2`、兼容 LLVM/Clang 19 的 GKI 工具链以及 `bindgen`。请使用你的 GKI 构建环境中的工具链环境变量。

```sh
cd kernel_lkm
make KDIR=/path/to/gki/kernel/build
# 结果：kernel_lkm.ko
make KDIR=/path/to/gki/kernel/build clean
```

Kbuild 通过 `kernel_lkm-y := src/lib.o` 使用其 Rust 规则编译 `src/lib.rs`，并将复合模块链接为 `kernel_lkm.ko`。不要尝试使用任意的 mainline 内核；KMI 和 Rust ABI 必须与设备内核匹配。

### KMI 白名单检查

`make` 结束时运行 `kernel_lkm/check_kmi_whitelist.py`。它将模块的未定义符号（`nm -u kernel_lkm.ko`）与目标 GKI KMI 白名单进行比较。白名单按以下顺序查找：

1. `KMI_WHITELIST=/path/to/abi_symbollist.raw`（如果显式指定），
2. `$(KDIR)/abi_symbollist.raw`，
3. `$(KDIR)/gki/<arch>/symbols/*` 文件的并集（`arm64` 对应 `aarch64`）。

白名单外的导入符号会被列出，构建以错误结束；这样在加载模块之前就能看到为什么未签名模块在原生 GKI 上会收到 `-EACCES`（`Protected symbol`）。示例输出：

```text
kernel_lkm: ERROR: 14 of 26 imported symbol(s) are outside the target GKI KMI whitelist:
  _RNvMs1_NtCsdfZWD8DztAw_6kernel4taskNtB5_4Task7current
  ...
  _copy_from_user
  _copy_to_user
kernel_lkm: an unsigned external module cannot import these symbols on stock GKI; the loader rejects them with -EACCES ("Protected symbol") ...
```

如果只想把检查作为警告运行，请使用 `KMI_WHITELIST_WARN_ONLY=1`。如果白名单文件不存在，检查会失败；如果使用外部 `KDIR`，请通过 `KMI_WHITELIST` 指定路径。

### 设备冒烟测试示例

`tr1hook/examples/device_smoke.rs` 通过真实的 `/dev/gki_linker` 执行 7 步生命周期：读取 ABI、注册视图、注册目标、绑定、lookup 验证、两次 unbind、分离目标和移除视图。目标进程必须具有应用 UID（`>= 10000`），且 `/proc/<pid>/cmdline` 的第一个参数必须是包名形式（`com.example.app` 或 `com.example.app:process`）。

```sh
# 静态 musl 示例（使用 Android NDK 链接器或兼容的 aarch64 链接器）：
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-ld \
  cargo build --release --example device_smoke --target aarch64-unknown-linux-musl

# 在设备上以 root 运行，且已加载 /dev/gki_linker：
./device_smoke --pid <应用pid> [--view-id 7] [--generation 1]
# 成功输出的结尾："SMOKE OK" 且退出码为 0。
```

出错时，示例会调用 `shutdown(true)` 清理本次运行留下的内核状态。由于使用 `FixedViewStore`，必须能够创建 `/data/adb/gki_linker/views/<view_id>` 目录。

### 用户空间

```sh
cargo test -p tr1hook
cargo check --target aarch64-linux-android -p tr1hook
```

如果要为 `aarch64-linux-android` 生成真实二进制文件，请配置 Android NDK 链接器（例如 `CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER`）；本仓库已完成 `cargo check` 和静态 musl `device_smoke` 构建。

### 持续集成

`.github/workflows/ci.yml` 在每次 push 和 pull request 时运行：

- `cargo test --workspace --locked`
- `cargo check --workspace --all-targets --locked`
- `kernel_lkm/check_kmi_whitelist.py`：使用小型 ELF 固件文件和临时 KMI 白名单验证通过和拒绝路径（托管 runner 上没有完整的 GKI `KDIR`）。

### 在本工作区观察到的结果

- `cargo test --workspace`：**14 个测试通过，0 个失败**。
- `cargo check --workspace --examples`：**通过**。
- `cargo check --target aarch64-linux-android -p tr1hook`：**通过**。
- `device_smoke` 静态 `aarch64-unknown-linux-musl` 示例**已构建**（686K，静态 ELF）。
- `kernel_lkm.ko` 使用真实的 `android16-6.12` GKI KDIR **已构建**（501K，`modinfo` vermagic：`6.12.97-android16-7-g68cbc68b62af-ab17208047-4k SMP preempt mod_unload modversions aarch64`；modpost 已解析全部符号）。
- KMI 白名单检查对该模块**报告 26 个导入符号中有 14 个**在白名单之外（Rust `kernel`/`core` 符号以及 `_copy_from_user`/`_copy_to_user`）；这与原生 GKI 上的 `Protected symbol` 拒绝一致。

### GKI 加载限制与 QEMU 验证

官方 GKI `Image-17208047` 已在 QEMU 中启动；在原生镜像上，`insmod kernel_lkm.ko` 返回 `Permission denied`（`insmod_rc=13`）。dmesg 原因：`kernel_lkm: Protected symbol: ... (err -13)`。原生 GKI 启用了 `CONFIG_TRIM_UNUSED_KSYMS=y` 和 `CONFIG_MODULE_SIG_PROTECT=y`；未签名外部模块无法导入 KMI 白名单之外的 vmlinux 符号（包括 Rust `kernel`/`core` crate 符号和 `_copy_from_user`）。因此该 `kernel_lkm.ko` 不能作为未签名模块在原生 GKI Image 上加载。在真实设备上，必须使用 GKI 签名密钥对其签名，或将其纳入 GKI 构建/把符号加入白名单；本环境没有私有 GKI 签名密钥，也没有物理 Android 设备。

端到端 `ioctl` 流程已使用从同一真实 `android16-6.12` 源码树（`/tmp/gki/common`）为 QEMU 本地构建的测试内核验证：`6.12.97-gki-smoke`、`CONFIG_RUST=y`、`CONFIG_RUST_INLINE_HELPERS=y`、`CONFIG_TRIM_UNUSED_KSYMS=n`、`CONFIG_MODULE_SIG=n`、`CONFIG_MODVERSIONS=n`（基于 arm64 defconfig）。模块也用同一源码和同一 KDIR 构建（36K，vermagic `6.12.97-gki-smoke SMP preempt mod_unload aarch64`）。使用 QEMU `-M virt -cpu cortex-a72`：

- `insmod_rc=0`；dmesg：`kernel_lkm: gki_linker: policy bridge ready (ABI 1)`；
- misc 设备：`/dev/gki_linker`（`10:257`）；
- 目标：`pid=62`、`uid=10123`、`cmdline=com.example.gki_smoke`；
- `device_smoke`：ABI `1`、`magic=0xec`、`profile=kasumi-next-v1`；全部 7 步通过，`SMOKE OK`、`device_smoke_rc=0`；
- dmesg：观察到 view registered、target registered、bound、unbound、target removed、view removed 行。

**限制：** 该验证不是在官方原生 GKI 镜像或物理 Android 设备上完成的，而是在使用测试配置从同一 `android16-6.12` 源码构建的 QEMU ARM64 内核上完成的。未验证原生 GKI 上的未签名加载和真实设备行为；原生 GKI 测试需要模块的 GKI 签名/KMI 白名单。

在设备上的首次检查（使用合适的 GKI 签名 `.ko`）：

```sh
insmod kernel_lkm.ko
dmesg | grep gki_linker
# 预期："gki_linker: policy bridge ready (ABI 1)"
ls -l /dev/gki_linker
```

## 7. 许可证

本仓库仅按 GNU 通用公共许可证第 2.0 版（`GPL-2.0-only`）授权。参见
[LICENSE](LICENSE)。

Rust 与内核源码带有 SPDX 标识符 `GPL-2.0-only`。
`prototypes/task_work_inject/build/kernelsu/lkmloader/` 下内置的
`lkmloader` 副本是例外：它仍按 MIT 许可证授权（参见其 `LICENSE`），
KernelSU 模块 ZIP 会以 `LICENSE.lkmloader` 文件包含该声明。
