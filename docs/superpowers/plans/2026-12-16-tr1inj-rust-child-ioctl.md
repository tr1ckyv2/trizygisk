# tr1inj Rust Child and Ioctl Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the last C test pieces into Rust: scenario ioctl wrappers, the target child body, and the exec child. Keep only one minimal C helper for the crash signal handler if its architecture-specific `ucontext` ABI is risky.

**Architecture:** `src/ioctl.rs` owns the inject and `PROCMAP_QUERY` request layouts, ioctl numbers, `errno` handling, and procfs-open behavior. `src/child.rs` owns target child branches, pipe protocol use, marker polling, `mprotect`/`munmap`, `execv`, and `exec_child`; it uses safe helpers from `procfs` and `protocol`. `src/sys.rs` holds the shared raw Linux FFI declarations and constants. `tr1inj_test.c` shrinks to `tr1inj_install_crash_handler`, which installs the SIGSEGV/SIGBUS handler and reads the marker through a pointer because `ucontext_t` pc/sp layout differs by architecture.

**Tech Stack:** Rust 2024, raw Linux libc symbols, C11 helper for signal context only, existing `tr1inj-check` crate.

**Spec:** This slice request: move `tr1inj_ioctl_inject`, `tr1inj_ioctl_procmap_query`, `tr1inj_child_main`, and `tr1inj_exec_child` to Rust; lock ioctl numbers and struct layouts; keep output and rc identical; leave only truly low-level C with a reason.

## Global Constraints

- Kernel module, Makefile, and `TR1INJ_TESTING` gate must not change.
- Wire format stays: 16-byte child info, 8-byte address, 1-byte release, 4-byte ack.
- `ROOT ...`, `CHILD ...`, `*_rc=` lines and child exit codes stay identical.
- Actual kernel ABI is authoritative: `struct procmap_query` is 104 bytes and `PROCMAP_QUERY` is `0xc0686611`; the request text says 64 bytes, which disagrees with the kernel header used by this image.
- Red to green for each task; tests increase; QEMU full, prod-smoke, debug green; clippy/fmt/diff-check clean; one commit on `main`, push.

## Review Focus

- `ioctl` return value and `errno` are captured immediately, with `errno` cleared before each call, including the duplicate inject path.
- Child setup order stays `setgid`, `setuid`, optional `prctl`, crash handler install, baseline maps stats, info pipe write, marker poll.
- Marker address is the Rust static atomic address; kernel writes the magic value there and early `exec` race still works.
- Every child failure branch prints the same message and returns the same exit code (2, 3, 4, 5, 6, 7, 8, 9).
- C helper gets a `volatile const uint64_t *` marker pointer and never allocates in the signal handler.

---

### Task 1: Ioctl layouts and wrappers in Rust

**Files:**
- Create: `prototypes/task_work_inject/check/src/ioctl.rs`
- Modify: `prototypes/task_work_inject/check/src/lib.rs`
- Modify: `prototypes/task_work_inject/check/src/scenario.rs`

- [ ] **Step 1: Add RED layout tests** for `InjectReq` (32 bytes), `ProcmapQuery` (104 bytes, offsets 0/16/24/40/88/96), `PROTO_IOC_INJECT=0xc0205401`, `PROCMAP_QUERY_IOC=0xc0686611`, and `ProcmapResult` (40 bytes).
- [ ] **Step 2: Run `cargo test -p tr1inj-check` and record RED** (missing types/constants).
- [ ] **Step 3: Implement `ioctl.rs`** with repr(C) structs and `ioctl_inject`/`ioctl_procmap_query` matching old C semantics; switch scenario/child callers to it.
- [ ] **Step 4: Run tests and record GREEN.**

### Task 2: Shared syscall module and Rust child body

**Files:**
- Create: `prototypes/task_work_inject/check/src/sys.rs`
- Create: `prototypes/task_work_inject/check/src/child.rs`
- Modify: `prototypes/task_work_inject/check/src/lib.rs`
- Modify: `prototypes/task_work_inject/check/src/scenario.rs`
- Modify: `prototypes/task_work_inject/check/src/protocol.rs`
- Modify: `prototypes/task_work_inject/check/src/procfs.rs`

- [ ] **Step 1: Add RED child/protocol tests:** `ChildInfo` write helper matches encode, child marker constant/address alignment, child mode defaults/exec race value, and `dump_maps_stdout` uses existing maps file read.
- [ ] **Step 2: Run tests and record RED.**
- [ ] **Step 3: Implement `sys.rs`** with shared libc declarations, `errno`, `ioctl`, pipe/fork/wait/kill, uid/gid, `prctl`, `read`/`write`, `mprotect`, `munmap`, `nanosleep`, `usleep`, `sleep`, `execv`, and marker helpers.
- [ ] **Step 4: Implement `child.rs`** with all scenario branches and exact lines/exit codes; switch `spawn_child` to call Rust child and `exec_child` to Rust.
- [ ] **Step 5: Run tests and record GREEN.**

### Task 3: Reduce C to crash handler only

**Files:**
- Rewrite: `prototypes/task_work_inject/tr1inj_test.c`
- Rewrite: `prototypes/task_work_inject/tr1inj_scenario.h`
- Modify: `prototypes/task_work_inject/check/build.rs`

- [ ] **Step 1: RED static check** that C still contains the four moved functions.
- [ ] **Step 2: Rewrite C** to `tr1inj_install_crash_handler(const uint64_t *marker)` only; header declares only that helper.
- [ ] **Step 3: Build host and aarch64; verify C compiles clean** with `-Wall -Wextra`.

### Task 4: QEMU, comparison, review, commit

- [ ] **Step 1: Run full, prod-smoke, debug QEMU** and require all rc values, `rmmod_while_alive_rc=1`, `hide_lost=0`, no BUG/panic/Oops.
- [ ] **Step 2: Compare normalized logs** against `/tmp/gki/slice3-*.log`; record normalizations.
- [ ] **Step 3: Run clippy/fmt/test/diff-check; self-review; fix findings RED→GREEN.**
- [ ] **Step 4: Commit once and push `main`.**
