# tr1inj_proto Zygisk Module Conversion Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the `tr1inj_proto` KernelSU module into a Zygisk module while keeping the existing `lkmloader` preinit load and WebUI `device-smoke` flow unchanged.

**Architecture:** Keep the C kernel module and `lkmloader` preinit path as-is. Add a Rust `cdylib` that implements the Zygisk API v5 ABI, ship it as `zygisk/arm64-v8a.so`, and grow it in small inert-then-active steps: an entry stub first, a root companion next, and kernel `/dev/tr1inj` coordination last. Each step must leave the current lkmloader path and WebUI tests passing.

**Tech Stack:** Rust 2024 (`cdylib` target `aarch64-linux-android`), Magisk/KernelSU Zygisk API v5 C ABI, Android NDK clang linker, existing KernelSU module ZIP scripts, existing WebUI and custom-kernel GitHub Actions workflow.

**Spec:** User request "tr1inj_proto modülünü Zygisk modülüne dönüştürmeye başla; mevcut lkmloader yükleme ve test akışını bozmadan ilk adımı planla ve uygula."

## Global Constraints

- Do not change `prototypes/task_work_inject/tr1inj_proto.c`, `Makefile`, the `TR1INJ_TESTING` gate, `preinit/preinit.conf`, `lkmloader`, or the WebUI functional test flow.
- The Zygisk companion is user space and MUST be Rust; C stays limited to the kernel module.
- No new external Rust crates; keep the existing `libc`-only workspace style.
- Zygisk ABI version is `5`; exported symbols are `zygisk_module_entry` and `zygisk_companion_entry`; module library path is `zygisk/arm64-v8a.so`.
- Do not enable JNI/PLT hooks or app-process mutation until a later task explicitly adds them.
- Unit tests and CI (`cargo test --workspace --locked`, `cargo check --workspace --all-targets --locked`) must stay green; custom build workflow must still produce the prod ZIP.

## Review Focus

- Calling `zygisk_module_entry` with a null table or a table without `registerModule` must fail safely without touching memory.
- The ABI struct offsets must match the C Zygisk API v5 layout on 64-bit; a wrong offset would crash zygote/app processes at load time.
- `zygisk_companion_entry` must close a valid socket and ignore a negative fd; it must not assume a root companion is registered yet.
- Adding the Zygisk library must not change the ZIP contents or `preinit.conf` in Task 1, so the current device flow remains identical.
- The Android cross-build must fail loudly when the NDK or `aarch64-linux-android` rust target is missing.

---

### Task 1: Zygisk API v5 Rust scaffold and build script (this change)

**Files:**
- Create: `prototypes/task_work_inject/zygisk/Cargo.toml`
- Create: `prototypes/task_work_inject/zygisk/src/lib.rs`
- Create: `prototypes/task_work_inject/build/build-zygisk.sh`
- Modify: `Cargo.toml` (add workspace member), `Cargo.lock`
- Modify: `.github/workflows/build-module-custom.yml` (build stub `.so` and upload as a separate artifact)

**Interfaces:**
- Produces: crate `tr1inj-zygisk`, lib `tr1inj_zygisk` (`cdylib`), exported `zygisk_module_entry(api: *mut ApiTable, env: *mut c_void)` and `zygisk_companion_entry(client: c_int)`.
- Produces: `build-zygisk.sh --out DIR [--ndk DIR]` writes `DIR/arm64-v8a.so` and verifies exported symbols.

- [x] Step 1: Add the crate and ABI v5 structs/entry stubs with unit tests for struct layout, registration, null handling, and companion fd handling.
- [x] Step 2: Add `build-zygisk.sh`; run host unit tests, clippy, fmt check, and script argument checks.
- [x] Step 3: Run CI and the custom-kernel workflow; confirm the `tr1inj-zygisk-stub` artifact builds and the existing prod ZIP artifact still succeeds unchanged. CI runs `49956742722` and `49956757469` passed. Custom workflow run `49956757389` passed all jobs (verifier, kernel module build, ZIP package); `tr1inj-zygisk-stub` artifact was uploaded (168038 bytes).
- [x] Step 4: Record the resulting commit and next step. Commit `ac981d5` (`feat(zygisk): add API v5 entry scaffold and build script`). Next: Task 2, package `zygisk/arm64-v8a.so` in the ZIP without touching `preinit.conf` or lkmloader.

### Task 2: Package the Zygisk stub in the module ZIP

**Files:**
- Modify: `prototypes/task_work_inject/build/package-ksu-zip.sh`, `kernelsu/customize.sh`, `kernelsu/README.md.in`, `tests/package-ksu-zip-test.sh`, `.github/workflows/build-module-custom.yml`, `webroot/app.js`/`meta.js` if file checks gain the new entry.

- [x] Add `--zygisk-so PATH`, package it as `zygisk/arm64-v8a.so`, keep `preinit.conf` and lkmloader unchanged. Commit `5be932f`; artifact ZIP check shows `preinit/preinit.conf` unchanged and `preinit/bin/lkmloader` SHA-256 `c24a0a35...` unchanged.
- [x] Update module description/README from "not a Zygisk module" to "minimal Zygisk module"; update WebUI file list and package tests. Commit `5be932f`; `customize.sh` checks the Zygisk file, `meta.js`/`app.js` verify its presence and SHA-256, and `package-ksu-zip-test.sh` covers both ZIP variants and missing `--zygisk-so`.
- [x] Build prod ZIP with Zygisk stub. Commit `7ec681f`; CI run `49963536835` passed; custom workflow run `49963581567` passed; `tr1inj_proto-ksu-custom-7ec681f.zip` (SHA-256 `e922287b...`) contains `zygisk/arm64-v8a.so` (aarch64 ELF, 371568 bytes).
- [x] Install on device, confirm lkmloader/WebUI tests still pass and Zygisk loads the stub without app crashes. Device report `tr1inj_proto-webui-report (6).txt` (build `7ec681f`): all steps GEÇTİ except the two known UYARI; `module_files` reports `zygisk/arm64-v8a.so` (371568 bytes, SHA-256 `e44397cc...` matching `meta.js`), `preinit/bin/lkmloader` SHA-256 unchanged (`c24a0a35...`), `tr1inj_proto: ready` in dmesg, `device-smoke` passed. The report confirms the file was installed; it does not prove Zygisk loaded the module or that the companion path ran (Task 4 device validation).

### Task 3: Root companion and kernel-device coordination

**Files:**
- Modify: `prototypes/task_work_inject/zygisk/src/lib.rs`, new modules under `zygisk/src/`.
- Read/reuse: `prototypes/task_work_inject/check/src/ioctl.rs` (`InjectReq`, `PROTO_IOC_INJECT`).

- [x] Implement the companion Unix socket protocol with fixed-size messages and unit tests. Commit `dd9f2f4`: `protocol.rs` has 48-byte request and 24-byte response with magic/version/length checks; `procfs.rs` parses `starttime`, effective UID and writable `/proc/<pid>/maps` ranges; tests cover layout, rejects and bounds.
- [x] Connect from `preAppSpecialize` only for an explicit target selector; default behavior stays inert. Commit `5c3ae2d`: `preAppSpecialize` reads the JNI process name, opens `zygisk/target.conf` relative to the module dir fd, connects and exempts the companion socket only on an exact match; no file means no connection. `postAppSpecialize` sends the request after the app UID is active.
- [x] Companion opens `/dev/tr1inj`, validates PID/start time/UID, and sends `PROTO_IOC_INJECT` with bounds checks. Commit `1a98814`: companion rejects bad fields, verifies `/proc/<pid>/stat` start time, `/proc/<pid>/status` effective UID `>= 10000`, and that the marker address lies in a writable mapping; then sends one ioctl and returns fixed-size status/errno/address.
- [x] Keep test-only paths behind `TR1INJ_TESTING`; no automatic injection in prod builds. Kernel test parameters and the `TR1INJ_TESTING` gate in `Makefile`/`tr1inj_proto.c` are unchanged; the ZIP ships no `zygisk/target.conf`, so prod installs stay inert without an explicit selector. README updated (`7f02cd7`). Host checks: `cargo test --workspace --locked` (89 tests, including 21 Zygisk tests), `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo fmt --all -- --check` passed; package test passed. CI run `50151428381` and custom workflow run `50151940919` passed all jobs; artifact `tr1inj_proto-ksu-custom-bc79e0d.zip` (inner SHA-256 `683e1265...`) contains `zygisk/arm64-v8a.so` 394704 bytes SHA-256 `096d60c5...` (aarch64 ELF, both exports), `preinit/bin/lkmloader` SHA-256 `c24a0a35...` unchanged, `preinit.conf` unchanged, no `zygisk/target.conf` in ZIP. Device validation of the companion path is still pending (Task 4).

### Task 4: Zygisk app hooks and device validation

**Files:**
- Modify: `prototypes/task_work_inject/zygisk/src/*`, WebUI diagnostics, README files.

- [ ] Add opt-in JNI/PLT hook registration for the target process only after companion path tests pass.
- [ ] Add WebUI check for `zygisk/arm64-v8a.so` presence/SHA and Zygisk status; keep existing tests first.
- [ ] Validate on device with Zygisk enabled: lkmloader still loads module, `device-smoke` still passes, Zygisk stub logs/companion handshake works, no kernel BUG/panic.
