# tr1inj Rust Test Runner Slice Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the tr1inj test runner's shell/external-process work into one Rust binary while the C test binary keeps the child-scenario modes and the kernel module stays unchanged.

**Architecture:** `tr1inj_runner` owns module load/unload, sysfs parameter read/write, `/dev/tr1inj` open plus the low-UID ioctl probe, dmesg reading/filtering, scenario process launch, `ROOT hide_lost` reporting, and result/exit-code reporting. `tr1inj_test.c` becomes the C scenario worker: it keeps all `--hold`, `--unmap`, `--failtw`, `--exec`, `--execrace-*`, `--procpaths*` logic, receives the already-open device fd through `TR1INJ_DEV_FD`, and emits an internal hide_lost placeholder that Rust replaces live. Existing `tr1inj_check` stays for maps/module checks; shared check code moves into the crate library.

**Tech Stack:** Rust 1.100.1 (edition 2024), std plus minimal libc externs for ioctl/fcntl/errno/strerror, static `aarch64-unknown-linux-musl`; release profile already has `opt-level=3`, `lto="fat"`, `panic="abort"`, `codegen-units=1`. C scenario worker built with the existing clang/lld musl command.

**Spec:** User request 2026-12-16, "test koşucusunun kabuk/dış süreç işlerini Rust'a al" (no separate design document).

## Global Constraints

- Kernel module `prototypes/task_work_inject/tr1inj_proto.c` must not change in this turn.
- Keep module name `tr1inj_proto`, parameter names `debug`, `pre_lock_delay_ms`, `lock_hold_ms`, `post_unlock_delay_ms`, `force_tw_fail`, `hide_lost`.
- Keep output lines `ROOT ...`, `CHILD ...`, `*_rc=` and scenario exit codes identical to the old runner.
- Keep child scenarios in C and invoke them with the same flags.
- Add no external crates; latest stable Rust; release settings stay `opt-level=3`, fat LTO, `panic=abort`, `codegen-units=1`.
- Every task is RED before GREEN. QEMU full suite must have all `*_rc=0`, `rmmod_while_alive_rc=1`, `hide_lost=0`, no BUG/panic/Oops. Production smoke and `TR1INJ_TESTING`/`debug` behavior must stay green.
- One commit on `main` and push to `tr1inj` repo `tr1ckyv2/trizygisk`.

## Review Focus

- Inherited device fd must survive exec (`CLOEXEC` cleared) and not leak into unrelated commands.
- `ROOT hide_lost=@RUNNER@` replacement must keep line order, read sysfs at that moment, and force the scenario rc to 1 when `hide_lost != 0`.
- Race/failtw parameter writes happen before the scenario spawn; race reset happens at the old runner boundary; missing test params on a production module must produce the old failure behavior.
- dmesg filtering must keep `tr1inj_proto:` lines, drop `loading out-of-tree`, and make BUG/panic/Oops/Call trace fail the suite without false positives.
- Child exit codes, signals, wait status mapping, and the intentional non-zero `rmmod_while_alive_rc=1` must match shell `$?`.
- Production module audit must reject presence of test-only parameter strings while accepting `parm=debug:`.

---

### Task 1: Capture the old-runner baseline

**Files:**
- Read: `prototypes/task_work_inject/tr1inj_test.c`, `/tmp/gki/old-full-init.sh`, `/tmp/gki/old-prod-init.sh`
- Save: `/tmp/gki/baseline-old-full.log`, `/tmp/gki/baseline-old-prod.log`, `/tmp/gki/tr1inj_test_old`

**Interfaces:**
- Consumes: current committed test module and C runner.
- Produces: green baseline logs and the preserved old C binary for normalized before/after comparison.

- [ ] **Step 1: Run the old full suite with the test module and confirm every expected rc line is green.**
- [ ] **Step 2: Run the old production smoke and save its output.**
- [ ] **Step 3: Keep `tr1inj_test_old` and both baseline logs for Task 5 comparison.**

### Task 2: Rust pure-logic tests and library split

**Files:**
- Create: `prototypes/task_work_inject/check/src/lib.rs`, `prototypes/task_work_inject/check/src/runner.rs`
- Modify: `prototypes/task_work_inject/check/src/main.rs`, `prototypes/task_work_inject/check/Cargo.toml`
- Test: unit tests in `src/lib.rs` and `src/runner.rs` via `cargo test -p tr1inj-check`

**Interfaces:**
- `tr1inj_check::{TEST_PARAMS, check_maps, check_module}`
- `tr1inj_check::runner`: pure helpers for `PROTO_IOC_INJECT` (expected `0xc0205401`), `filter_module_logs`, `is_bug_line`, `replace_hide_lost_line`, and `debug_logs_present`.
- `tr1inj_check` binary keeps its existing `maps`/`module` CLI and output lines.

- [ ] **Step 1: Write failing unit tests for ioctl request value, dmesg module-line filtering, bug-line detection, hide_lost placeholder replacement, and debug-log detection.**
- [ ] **Step 2: Run `cargo test -p tr1inj-check` and observe the RED failure.**
- [ ] **Step 3: Move existing check functions into `lib.rs`, keep the `tr1inj_check` CLI thin, and implement the pure runner helpers.**
- [ ] **Step 4: Run `cargo test -p tr1inj-check` and observe GREEN.**

### Task 3: Cut the C scenario worker boundary

**Files:**
- Modify: `prototypes/task_work_inject/tr1inj_test.c`
- Test: static source check plus C compile.

**Interfaces:**
- Consumes: `TR1INJ_DEV_FD` env var (decimal inherited fd for `/dev/tr1inj`), parameters already written by Rust.
- Produces: scenario process output with an internal `ROOT hide_lost=@RUNNER@` placeholder; all other `ROOT`/`CHILD` lines unchanged; C no longer opens `/dev/tr1inj`, performs the low-UID ioctl, writes/reads module parameters, or resets race parameters.

- [ ] **Step 1: RED static check that `tr1inj_test.c` still contains `open("/dev/tr1inj"`, `write_param`, `read_lost`, and low-UID self ioctl.**
- [ ] **Step 2: Remove `write_param`, `reset_race_params`, `read_lost`, the self-target open/ioctl, race/failtw parameter writes, and reset calls. Read the inherited fd from `TR1INJ_DEV_FD`. Emit `ROOT hide_lost=@RUNNER@` and omit `lost` from C's return-code calculation.**
- [ ] **Step 3: Stabilize the child `smaps_rollup` check by ignoring unrelated PSS/dirty drift while still checking hidden-VMA-sensitive Rss/Private_Clean/Referenced.**
- [ ] **Step 4: GREEN static check and build the new C worker with clang/lld; confirm exit/compile success.**

### Task 4: Implement `tr1inj_runner`

**Files:**
- Create: `prototypes/task_work_inject/check/src/bin/tr1inj_runner.rs`
- Modify: `prototypes/task_work_inject/check/Cargo.toml`, `prototypes/task_work_inject/check/src/runner.rs`
- Test: unit tests plus QEMU boot with minimal init `/tr1inj_runner suite`/`prod-smoke`/`debug`.

**Interfaces:**
- CLI: `tr1inj_runner suite`, `tr1inj_runner prod-smoke`, `tr1inj_runner debug`.
- `suite` loads `/lkmloader /tr1inj_proto.ko`, creates `/dev/tr1inj`, clears/reads dmesg, checks default logs/debug param, writes `debug=1`, runs `/tr1inj_test` with each old flag, prints the old `tr1inj_*_rc=` lines, unloads/reloads with the old sequence, checks `rmmod_while_alive_rc=1`, sleeps 4s, checks final unload, and fails on BUG/Oops/panic lines or missing logs.
- `prod-smoke` audits `/tr1inj_proto.ko` with `check_module`, loads it, prints default logs/debug, prints `test_param_present=0/1`, runs normal/procpaths/procpaths2 scenarios, unloads, and reports the old `prod_*_rc=` lines.
- `debug` verifies default `ready`-only logs and `debug=N`, enables `debug=1`, runs a normal scenario, prints/validates `injected`, `released`, `kretprobe missed=0`, `unloaded`.
- Scenario runner opens `/dev/tr1inj`, performs the low-UID `EPERM` ioctl and prints the old line, clears `CLOEXEC`, passes `TR1INJ_DEV_FD`, pumps child stdout line by line, replaces the hide_lost placeholder with a live sysfs read, and maps exit codes like shell `$?`.

- [ ] **Step 1: Build the aarch64-musl `tr1inj_runner`; confirm the binary exists and fails QEMU RED before the new init path is wired.**
- [ ] **Step 2: Run host unit tests and observe GREEN.**
- [ ] **Step 3: Build the new C worker and copy both binaries plus the existing `tr1inj_check` into the initrd.**
- [ ] **Step 4: Replace the full-suite init shell orchestration with mounts plus `/tr1inj_runner suite`; run QEMU and observe all expected rc lines GREEN.**
- [ ] **Step 5: Replace the production-smoke init with `/tr1inj_runner prod-smoke`; run QEMU with the production module and observe GREEN.**
- [ ] **Step 6: Run the debug init with `/tr1inj_runner debug`; observe default single `ready` line and debug=1 old log lines.**

### Task 5: Compare old and new behaviour and verify constraints

**Files:**
- Read/compare: baseline logs, new QEMU logs, git diff.

**Interfaces:**
- Consumes: Task 1 baseline logs, Task 4 logs.
- Produces: comparison result, kernel unchanged proof, `TR1INJ_TESTING` string/ symbol proof, release binary size/build cost.

- [ ] **Step 1: Normalize PIDs/timestamps/delays and compare old vs new `ROOT`/`CHILD`/`*_rc=` lines; confirm same lines and exit codes.**
- [ ] **Step 2: Verify kernel module diff is empty; verify test module contains the four test params and production module does not; verify `debug` param remains.**
- [ ] **Step 3: Verify no BUG/panic/Oops and `hide_lost=0`; collect release binary size and cargo verbose flags (`opt-level=3`, `lto=fat`, `panic=abort`, `codegen-units=1`).**

### Task 6: Review, quality gates, commit

**Files:**
- Read: final diff across check crate, C worker, plan.
- Test: final QEMU runs after any fixes.

- [ ] **Step 1: Review correctness, readability, architecture (Rust runner is the deep module; C keeps only scenario state), security (inherited fd, ioctl struct layout, argument validation), and performance (no busy polling; line-streamed output; binary size).**
- [ ] **Step 2: Fix any Critical/Important finding with a RED→GREEN check and rerun the affected QEMU suite.**
- [ ] **Step 3: Clean build artifacts and create one conventional commit on `main`; push to `origin main`.**
