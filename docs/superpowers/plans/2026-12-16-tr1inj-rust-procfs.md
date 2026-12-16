# tr1inj Rust `/proc` Reader Slice Implementation Plan

**Goal:** Move the C worker's `/proc` reading, parsing, and comparison logic into a tested Rust module in the `tr1inj_check` library while the C worker keeps only the scenario flow, root-child pipe protocol, and scenario ioctls.

**Architecture:** `tr1inj_check::procfs` owns `/proc` parsers (`statm`, `status`, `maps`/`smaps`, `smaps_rollup`, `stat`, `map_files`, `pagemap`, `numa_maps`) and all validation helpers (`delta`, `hidden=`, `wx=`, `rx=`, `flags=`). The C worker links the Rust static library and calls `extern "C"` wrappers for file reads and comparisons; it keeps `fork`/pipes, `PROTO_IOC_INJECT`, duplicate ioctl, `PROCMAP_QUERY`, `mprotect`, exec/unmap/hold/failtw scenarios, and the exact `ROOT`/`CHILD` printf formats. Root-child pipe messages stay unchanged.

**Constraints:** Kernel module and `TR1INJ_TESTING` gate unchanged. No new external crates. Output lines and `*_rc=` values identical. QEMU full + prod-smoke + debug green, `rmmod_while_alive_rc=1`, `hide_lost=0`, no BUG/panic/Oops. One commit on `main`, push to `tr1ckyv2/trizygisk`.

**Baseline for this slice:** `/tmp/gki/slice2-baseline-full.log`, `/tmp/gki/slice2-baseline-prod.log`, `/tmp/gki/slice2-baseline-debug.log`, `/tmp/gki/tr1inj_test_worker_5658f97`.

## Review Focus

- Every parser matches the old C behavior: field order, required fields, units, empty/malformed input handling.
- `rollup_equal` checks only `rss`/`private_clean`/`referenced` for the child; root still checks all seven deltas.
- `maps_stats` and `root_file_check` parse the maps permission field for `wx=`/`rx=`; `root_file_check` returns `present && rx && !wx`.
- `map_files` returns count/hidden entry/lstat rc and errno; `pagemap` leaves the fill value untouched on a zero-byte read and returns the byte count.
- `numa_maps` parser is covered by host tests even if the QEMU image has `CONFIG_NUMA` off; live path stays optional (`avail=0`).
- C worker keeps only scenario/ioctl logic; static check rejects old `/proc` parser helpers in C.
- QEMU comparison normalizes binary-size-dependent `MAPS`/`lines` counts and dynamic PIDs/addresses/rollup drift.

---

### Task 1: Save slice baseline and write failing Rust parser tests

**Files:**
- Create: `prototypes/task_work_inject/check/src/procfs.rs`
- Modify: `prototypes/task_work_inject/check/src/lib.rs`
- Test: `cargo test -p tr1inj-check`

- [ ] **Step 1: Copy current QEMU logs and worker binary to slice baseline names.**
- [ ] **Step 2: Add `pub mod procfs;` and tests for every parser/evaluator with sample `/proc` text, including a `numa_maps` sample.**
- [ ] **Step 3: Run `cargo test -p tr1inj-check` and record RED failures.**

### Task 2: Implement parsers, evaluators, and C ABI wrappers

**Files:**
- Modify: `prototypes/task_work_inject/check/src/procfs.rs`

- [ ] **Step 1: Implement pure parsers and validators for statm, status, maps/smaps, smaps_rollup, stat, map_files, pagemap, numa_maps, and procmap flags.**
- [ ] **Step 2: Add `#[repr(C)]` result structs and `extern "C"` entry points; add layout tests for C-compatible structs.**
- [ ] **Step 3: Run host tests and record GREEN.**

### Task 3: Cut `/proc` logic out of the C worker

**Files:**
- Create: `prototypes/task_work_inject/tr1inj_proc.h`
- Modify: `prototypes/task_work_inject/tr1inj_test.c`, `prototypes/task_work_inject/check/Cargo.toml`

- [ ] **Step 1: RED static check that C still has `read_all`, `statm_vals`, `status_vm`, `parse_rollup`, `parse_stat_selected`, `maps_stats`, `map_files_check`, `read_pagemap_one`, `root_file_check`, `root_numa_check`.**
- [ ] **Step 2: Replace C helpers with calls to the Rust ABI; keep only scenario/ioctl/pipe code and exact print formats.**
- [ ] **Step 3: Build the Rust staticlib, link the C worker with clang/lld, and record GREEN compile/static check.**

### Task 4: QEMU verification and old/new comparison

**Files:**
- Rebuild: `/tmp/gki/tr1inj_test_worker`, initrd binaries.
- Compare: slice2 baseline logs vs new full/prod/debug logs.

- [ ] **Step 1: Run QEMU full suite; require all `*_rc=0`, `rmmod_while_alive_rc=1`, `hide_lost=0`, no BUG/panic/Oops.**
- [ ] **Step 2: Run prod-smoke and debug; require old lines and rc values.**
- [ ] **Step 3: Compare normalized output lines and ordered `*_rc=` lines; record normalizations.**
- [ ] **Step 4: Verify kernel module diff is 0 and `TR1INJ_TESTING` parameter gate unchanged.**

### Task 5: Review, quality gates, commit, push

- [ ] **Step 1: Review correctness, readability, architecture, security, and performance (Rust module depth, FFI types, binary size, build cost).**
- [ ] **Step 2: Fix any Critical/Important finding with RED→GREEN and rerun affected QEMU modes.**
- [ ] **Step 3: Run fmt/test/clean, create one conventional commit on `main`, and push.**
