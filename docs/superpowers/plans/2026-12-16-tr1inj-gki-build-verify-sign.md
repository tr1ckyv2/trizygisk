# tr1inj GKI Build, Verify, and Sign Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Add a single-command script and README for an in-tree/out-of-tree GKI android16-6.12 aarch64 build with stock KMI vermagic, optional module signing, and a Rust verifier for the produced `.ko`.

**Architecture:** `prototypes/task_work_inject/build/build-module.sh` stages the unchanged module source/Makefile, runs Kbuild against `KDIR` (out-of-tree or copied under `KDIR/drivers/misc/tr1inj_proto_build`), applies the requested `KERNELRELEASE`, optionally signs with `scripts/sign-file`, and runs `tr1inj_module_check`. `src/module_check.rs` parses ELF64 `.modinfo`, `.symtab`, `__versions`, and `Module.symvers`/KMI symbol lists; `src/bin/tr1inj_module_check.rs` is the CLI.

**Tech Stack:** POSIX shell, Kbuild (`make`, LLVM/Clang, aarch64), Rust 2024, existing `tr1inj-check` crate, `scripts/sign-file`.

**Spec:** This slice request: build path for stock GKI with KMI-matching vermagic and `__versions`/CRC; verifier checks vermagic, module_layout CRC, undefined symbols in Module.symvers/KMI whitelist, GPL license, aarch64 ABI, forbidden symbols; real unit tests with red fixtures; optional signing with key path parameter and no keys in repo; README explains `CONFIG_MODULE_SIG_FORCE`; module source/Makefile/TR1INJ_TESTING unchanged; QEMU full/prod/debug green; sizes reported; one commit + push.

## Global Constraints

- `prototypes/task_work_inject/tr1inj_proto.c`, `prototypes/task_work_inject/Makefile`, and `TR1INJ_TESTING` gate must not change.
- No signing key, certificate, or private material enters the repository; key/cert paths are CLI parameters.
- Build script must support both out-of-tree and in-tree (copy into `KDIR`) builds and print a verifier report; any check failure exits non-zero.
- Verifier must fail on broken vermagic, missing/mismatched `module_layout`/CRC, undefined symbol absent from `Module.symvers`, symbol outside KMI whitelist, non-GPL license, wrong architecture, missing symbol version, and forbidden symbol.
- `.ko` size before/after recorded; QEMU full/prod-smoke/debug all `*_rc=0`, `rmmod_while_alive_rc=1`, `hide_lost=0`, no BUG/panic.
- Red to green each task; `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, `git diff --check` clean; one commit, push `main`.

## Review Focus

- A stock-device release string passed via `--release` changes both `include/config/kernel.release` and `include/generated/utsrelease.h`, so `.modinfo` vermagic matches the device kernel, not a local `-4k-g...` build suffix.
- A module with a symbol in `Module.symvers` but outside the KMI whitelist still fails; a GPL-only import with non-GPL license fails; a malformed ELF fails cleanly.
- Signing appends the kernel signature marker and does not corrupt ELF parsing; unsigned build remains valid metadata and is clearly reported.
- In-tree staging copies into `KDIR`, builds with the same Kbuild tree, copies the `.ko` out, and cleans its temporary directory.
- BTF generation is skipped only when `pahole` is unusable; module behavior and source stay identical.

---

### Task 1: Rust module verifier with red fixtures

**Files:**
- Create: `prototypes/task_work_inject/check/src/module_check.rs`
- Create: `prototypes/task_work_inject/check/src/bin/tr1inj_module_check.rs`
- Modify: `prototypes/task_work_inject/check/src/lib.rs`, `prototypes/task_work_inject/check/Cargo.toml`

**Interfaces:**
- `verify_module(data: &[u8], opts: &VerifyOptions) -> Result<VerifyReport, String>`
- `parse_symvers(&str) -> BTreeMap<String, SymversEntry>`, `add_whitelist_text(&str, &mut BTreeSet<String>)`, `read_whitelist(&Path)`.
- CLI: `tr1inj_module_check --module KO --symvers FILE --whitelist FILE_OR_DIR --vermagic STRING [--forbid SYMBOL]...`.

- [x] Step 1: Add RED unit tests using in-memory ELF64 fixtures: valid pass, broken vermagic, missing module_layout, CRC mismatch, symbol absent from symvers, symbol outside whitelist, forbidden `kallsyms_lookup_name`, non-GPL license/GPL-only import, wrong architecture, missing symbol version, whitelist/symvers parsers.
- [x] Step 2: Run `cargo test --offline -p tr1inj-check module_check` and record RED.
- [x] Step 3: Implement ELF/modinfo/symtab/versions parser, checks, report, and CLI; run tests GREEN.
- [x] Step 4: Run verifier on real `tr1inj_proto.ko` and confirm checks pass with stock release.

### Task 2: Build script and README

**Files:**
- Create: `prototypes/task_work_inject/build/build-module.sh`
- Create: `prototypes/task_work_inject/build/README.md`
- Modify: `.gitignore` (ignore local `build/out` build output only)

- [x] Step 1: Implement script arguments (`--kdir`, `--mode out-of-tree|in-tree`, `--release`, `--out`, `--testing`, `--sign-key`, `--sign-cert`, `--sign-hash`, `--symvers`, `--kmi`, `--vermagic`, `--no-verify`) and stock release header update.
- [x] Step 2: Build out-of-tree and in-tree with the local android16-6.12 tree; verify both `.ko` files with `tr1inj_module_check` and stock KMI release.
- [x] Step 3: Sign a temp copy with a temp key outside the repo; confirm signature marker and verifier pass without keys committed.
- [x] Step 4: README documents one-command usage, KMI/CRC requirements, signing/prerequisites for `CONFIG_MODULE_SIG_FORCE`, unsigned rejection, and device checklist.

### Task 3: QEMU evidence, quality gates, commit

- [x] Step 1: Record `.ko` sizes before/after; run QEMU full/prod-smoke/debug with new `.ko`; require all rc, `rmmod_while_alive_rc=1`, `hide_lost=0`, no BUG/panic.
- [x] Step 2: Run `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, `git diff --check`; ensure module source/Makefile diff 0.
- [x] Step 3: Self-review, commit once, push `main`.
