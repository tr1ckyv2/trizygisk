# tr1inj Rust Crash Handler Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Move the last C test helper (`tr1inj_install_crash_handler` plus `crash_pc`/`crash_sp`) into Rust, add a real signal-path test, and remove all test C compilation.

**Architecture:** `src/crash.rs` owns the SIGSEGV/SIGBUS `sigaction` setup, architecture-specific `ucontext_t` pc/sp extraction, marker read, and exact `CHILD signal=...` diagnostic. It uses the cached `libc` crate for ABI-correct `sigaction`, `siginfo_t`, `ucontext_t`, and `dprintf`/`_exit` bindings. `src/child.rs` calls the Rust installer; `build.rs`, `tr1inj_test.c`, and `tr1inj_scenario.h` are deleted.

**Tech Stack:** Rust 2024, `libc = "0.2.167"`, raw Linux signal ABI, existing `tr1inj-check` crate.

**Spec:** This slice request: preserve `sigaction`, `SA_SIGINFO`, and the old flags exactly (`SA_SIGINFO` only, no `SA_ONSTACK`), use separate x86_64/aarch64 cfg branches, test a real child crash, remove C/build.rs and `cc`, keep the kernel module and `TR1INJ_TESTING` gate unchanged, prove host tests plus QEMU full/prod-smoke/debug, then commit once and push `main`.

## Global Constraints

- Kernel module (`prototypes/task_work_inject/tr1inj_proto.c`) and `TR1INJ_TESTING` gate must not change.
- Old helper installs SIGSEGV and SIGBUS with `sa_flags = SA_SIGINFO` only; `SA_ONSTACK` was not set and must stay unset.
- Old diagnostic format stays byte-for-byte: `CHILD signal=%d code=%d addr=%p pc=%p sp=%p marker=0x%llx\n` on fd 2, then `_exit(99)`.
- `crash_pc`/`crash_sp` use separate `#[cfg(target_arch = "x86_64")]` and `#[cfg(target_arch = "aarch64")]` branches; other architectures return 0.
- No allocation or formatting in the signal handler; marker is read with one volatile load through the stored pointer.
- Red to green for each task; host tests increase; QEMU full, prod-smoke, debug green; clippy/fmt/diff-check clean; one commit, push `main`.
- QEMU log comparisons normalize timestamps/TIDs, PIDs, pointer/marker/stack/entry addresses, MAPS bodies/line counts, and `pss_delta`/`private_dirty_delta` drift.

## Review Focus

- A real SIGSEGV in a spawned child exits 99 and emits pc inside the trigger function and non-zero sp, not a zero or truncated context.
- Marker pointer is stored before either `sigaction` call and read once; a non-zero test marker appears as `marker=0x...`.
- `sigaction` flags remain exactly `SA_SIGINFO`; `SA_ONSTACK` is absent as in the old C.
- aarch64 extraction reads `uc_mcontext.pc`/`uc_mcontext.sp`; x86_64 reads `gregs[REG_RIP]`/`gregs[REG_RSP]`.
- No C profile/build script/`cc` reference remains for the test crate; aarch64 musl and host builds both work.

---

### Task 1: Rust crash handler with red→green signal test

**Files:**
- Create: `prototypes/task_work_inject/check/src/crash.rs`
- Modify: `prototypes/task_work_inject/check/src/lib.rs`
- Modify: `prototypes/task_work_inject/check/Cargo.toml`
- Modify: `prototypes/task_work_inject/check/src/child.rs`

**Interfaces:**
- Consumes: `sys::_exit` and raw libc signal symbols from the `libc` crate.
- Produces: `crash::install_crash_handler(marker: *const u64)`, `crash::crash_pc(&libc::ucontext_t) -> usize`, `crash::crash_sp(&libc::ucontext_t) -> usize`.

- [x] **Step 1: Add RED tests** in `src/crash.rs` for synthetic x86_64/aarch64 context pc/sp extraction, exact `SA_SIGINFO`-only flags, and a spawned child test (`crash_child_trigger` guarded by `TR1INJ_CRASH_CHILD`) that crashes with a null write; parent parses `CHILD signal=11 ...`, asserts exit 99, `SEGV_MAPERR`, non-zero aligned address, pc in trigger function range, non-zero sp, and marker echo.
- [x] **Step 2: Run `cargo test --offline -p tr1inj-check crash` and record RED** (stubbed handler or missing symbols).
- [x] **Step 3: Implement `crash.rs`** with `AtomicPtr` marker, signal handler, cfg pc/sp branches, `dprintf` FFI, and `install_crash_handler`; update `lib.rs` and `child.rs` to call it and drop the extern C declaration.
- [x] **Step 4: Run `cargo test --offline -p tr1inj-check` and record GREEN.**

### Task 2: Remove C helper, build.rs, and test C compilation

**Files:**
- Delete: `prototypes/task_work_inject/tr1inj_test.c`
- Delete: `prototypes/task_work_inject/tr1inj_scenario.h`
- Delete: `prototypes/task_work_inject/check/build.rs`
- Modify: `prototypes/task_work_inject/check/Cargo.toml` (dependency only, no C)

- [x] **Step 1: Delete the C sources and `build.rs`**, remove remaining `TR1INJ_SCENARIO_*`/C references, keep the kernel `Makefile` untouched.
- [x] **Step 2: Build host and aarch64 musl** without `TR1INJ_SCENARIO_*`; run host tests; verify `git diff` shows kernel module and gate unchanged.

### Task 3: QEMU evidence, comparison, review, commit

- [x] **Step 1: Run full, prod-smoke, debug QEMU** and require all `*_rc=0`, `rmmod_while_alive_rc=1`, `hide_lost=0`, no BUG/panic/Oops.
- [x] **Step 2: Compare normalized logs** against `/tmp/gki/slice4-*.log`; record normalizations and differences.
- [x] **Step 3: Run `cargo clippy --all-targets -D warnings`, `cargo fmt --check`, `git diff --check`; self-review; fix findings RED→GREEN.**
- [x] **Step 4: Commit once and push `main`.**
