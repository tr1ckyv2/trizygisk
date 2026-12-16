# tr1inj Rust Orchestration Slice Implementation Plan

**Goal:** Move root-child pipe orchestration, fork/exec/waitpid ordering, and root-side scenario timing from the C worker into `tr1inj_runner`. The C side keeps only the target child body and scenario ioctl wrappers.

**Architecture:** Rust owns the `info`/`cmd`/`ack` pipes, forks the child, calls the C child body, performs root `/proc` checks with `tr1inj_check::procfs`, and prints all `ROOT` lines. C exposes `tr1inj_child_main`, `tr1inj_exec_child`, `tr1inj_ioctl_inject`, and `tr1inj_ioctl_procmap_query` through a static library linked into `tr1inj_runner` by `build.rs`. Wire layout stays: 16-byte child info, 8-byte address command, 1-byte procpaths2 release, 4-byte ack. Stdout stays inherited for every scenario; async scenarios return without waiting for the child.

**Constraints:** Kernel module and `TR1INJ_TESTING` gate unchanged. Output lines and `*_rc=` unchanged. Full/prod-smoke/debug QEMU green, `rmmod_while_alive_rc=1`, `hide_lost=0`, no BUG/panic. Clippy/fmt clean (close prior style warnings). One commit on `main`, push.

**Baseline:** `/tmp/gki/slice3-baseline-{full,prod,debug}.log` from commit `84ea322`.

## Review Focus

- Wire bytes: `pid`/`reserved` LE u32 + `marker_addr` LE u64; cmd addr LE u64; release byte `1`; ack LE i32. Reject short/extra/truncated messages with explicit protocol errors.
- Fork safety: create pipes before fork; flush stdout before fork; child closes unused ends and device fd; C child body returns exit code; Rust parent reaps only when old flow reaped.
- Async timing: hold/unmap/exec/race/failtw return early without wait; stdout inherited for all scenarios; hold suite still runs `rmmod` while child alive.
- Root timing: same ordering for baseline reads, inject, duplicate, race/failtw early returns, procpaths/procpaths2 send/ack/release, hide_lost read, waitpid, rc.
- C remains only target child body and scenario ioctl wrappers; no root orchestration or root `printf` in C.
- C header/struct layouts match Rust `#[repr(C)]`; `build.rs` compiles the C library for host tests and cross target via env settings.

---

### Task 1: Baseline and protocol RED→GREEN

- [ ] Save current QEMU logs as slice3 baseline.
- [ ] Add `protocol.rs` tests: exact encode/decode, truncated/extra/malformed messages, ack mismatch/success, ordered cmd/ack/release script.
- [ ] Run `cargo test -p tr1inj-check` and record RED.
- [ ] Implement protocol module and record GREEN.

### Task 2: Scenario plan and timing tests

- [ ] Add scenario plan helpers/tests: flag parsing into child modes, wait/early-return policy, stdout inherit policy, race child exec mode, hide_lost formatting, wait status decode/rmmod expectation.
- [ ] Record RED then implement pure plan helpers and record GREEN.

### Task 3: Cut root orchestration out of C

- [ ] RED static check that C still has `main`, root checks, and old root printing.
- [ ] Rewrite C as library: target child body (`tr1inj_child_main`), `tr1inj_exec_child`, inject/duplicate/procmap wrappers; add `tr1inj_scenario.h`.
- [ ] Add `check/build.rs` to compile C into a static library linked into Rust binaries; remove staticlib crate type.
- [ ] Implement Rust fork/pipe orchestration in `scenario.rs`; keep `runner.rs` module/suite logic.
- [ ] Run host tests, format, clippy, build aarch64 runner.

### Task 4: QEMU and comparison

- [ ] Run full suite; all expected rc lines, `rmmod_while_alive_rc=1`, `hide_lost=0`, no BUG/panic/Oops.
- [ ] Run prod-smoke and debug.
- [ ] Compare normalized lines and ordered rc lines against slice3 baseline; record normalizations.
- [ ] Verify kernel diff 0 and `TR1INJ_TESTING` gate.

### Task 5: Review, quality gates, commit

- [ ] Fix Clippy/fmt warnings in `tr1inj-check` to zero; review correctness/architecture/performance.
- [ ] Fix Critical/Important findings with RED→GREEN and rerun affected QEMU modes.
- [ ] Create one conventional commit and push `main`.
