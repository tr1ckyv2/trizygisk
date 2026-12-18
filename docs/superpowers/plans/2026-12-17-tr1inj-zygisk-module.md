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
- [x] Default (inert) device validation: report `tr1inj_proto-webui-report (1).txt` for build `bc79e0d` shows all steps GEÇTİ except the two known UYARI (`CONFIG_MODULE_SIG_PROTECT_LIST`, stock `module_layout` CRC). `module_files` reports `zygisk/arm64-v8a.so` 394704 bytes SHA-256 `096d60c5...` matching `meta.js`; `preinit/bin/lkmloader` SHA-256 `c24a0a35...` unchanged; `tr1inj_proto: ready` in dmesg; `device-smoke` passed; no `target.conf` in the module directory, so the module stayed inert.

### Task 4: Zygisk app hooks and device validation

**Goal:** Prove the companion path on the device first, surface Zygisk state in the WebUI, and only then add opt-in JNI/PLT probe hooks. The default install must stay inert.

**Files:**
- Modify: `prototypes/task_work_inject/zygisk/src/lib.rs`, new modules under `prototypes/task_work_inject/zygisk/src/` (for example `hooks.rs`), `prototypes/task_work_inject/build/kernelsu/webroot/app.js`, `prototypes/task_work_inject/build/kernelsu/webroot/index.html` if a field is added, `prototypes/task_work_inject/build/kernelsu/README.md.in`, `prototypes/task_work_inject/build/tests/package-ksu-zip-test.sh`, `prototypes/task_work_inject/build/README.md` if build flags change, plan file.
- Read/reuse: `prototypes/task_work_inject/zygisk/src/{target.rs,companion.rs,procfs.rs,protocol.rs}`, `prototypes/task_work_inject/check/src/ioctl.rs`.

**Constraints:**
- No `zygisk/target.conf` and no `zygisk/hook.conf` in the ZIP. No selector file means no companion connection and no hook.
- JNI/PLT hooks are opt-in only for a process that matches `zygisk/target.conf` and only when `zygisk/hook.conf` exists; prod builds never auto-inject or auto-hook.
- Hooks must forward to the original function; a probe hook only logs and never changes app behavior. No new external Rust crates.
- Keep `preinit.conf`, `lkmloader`, kernel C code and existing WebUI steps unchanged; add the Zygisk step after the existing file check and before functional tests.

- [x] Step 1: Companion device test with `target.conf`. Create `zygisk/target.conf` in `/data/adb/modules/tr1inj_proto` with one test process name (a test app the user can launch), reboot, launch the app, and collect the WebUI report plus `dmesg`/`logcat`. Expected: companion accepts the request (PID/start time/UID/maps checks pass), one `PROTO_IOC_INJECT` ioctl succeeds, marker changes, no new kernel BUG/panic, module still loaded and `device-smoke` still passes. Record the exact failure or success lines before writing hooks. Commit `101d4c6`: the app UID cannot write the companion socket (SELinux EACCES), so the request is sent in `preAppSpecialize` with zygote privileges, the companion waits (max 3 s) for the target UID/marker mapping, and `postAppSpecialize` waits (max 2 s) for the kernel marker write. CI run `50190276448` passed; custom prod run `50190502939` passed; `tr1inj_proto-ksu-custom-101d4c6.zip` (SHA-256 `0a9da2f5...`) tested on device with `com.sahibinden`: `target match ... request sent`, `companion ioctl ok addr=0x1000000000`, `companion ok ... waited_ms=10`, `dmesg` `tr1inj_proto: injected pid=15975`; no BUG/panic; AVC denials were only the app's own `/proc` reads; WebUI report (7) `device-smoke` GEÇTİ.
- [x] Step 2: Make the companion result observable. Add a small log line on the matched path from `preAppSpecialize`/`postAppSpecialize` and from `companion.rs` (for example Android log tag `tr1inj_zygisk`, status and errno) behind the target match only; do not log on the inert path. Host tests keep a no-op fallback when not targeting Android. Commit `dc54c5f`: new `zygisk/src/log.rs` writes to logcat tag `tr1inj_zygisk` on Android and is a no-op on host; API/registration and pre/post-specialize errors and the matched companion path log status/errno/fd, companion logs request, rejection reason, device open and ioctl result; normal inert path stays silent. CI run `50182057937` passed (cargo test/check). Custom prod run `50182082222` passed; `tr1inj_proto-ksu-custom-dc54c5f.zip` (SHA-256 `b692bdcf...`) contains `zygisk/arm64-v8a.so` 405912 bytes SHA-256 `140dc261...` with the `tr1inj_zygisk` tag and no `target.conf`/`hook.conf`. Device logcat validation is pending.
- [x] Step 3: WebUI Zygisk diagnostics (new `stepZygisk` and `runStep("zygisk", ...)`). Check: (a) `zygisk/arm64-v8a.so` exists and SHA-256 matches `meta.js` (existing `module_files` already checks this; reuse fields, do not duplicate a failing check), (b) `zygisk/target.conf` absent/present and list target names (show as inert if absent), (c) `zygisk/hook.conf` absent/present, (d) recent `tr1inj_zygisk` logcat lines if `logcat` is available (bounded `logcat -d -t 200`), with a clear INFO/WARN when logcat or a Zygisk runtime signal is unavailable. Add report header fields such as `zygisk_target_conf=absent|present` and `zygisk_hook_conf=absent|present`. Keep all existing steps and their order; update WebUI README and package test expectations if the report/header changes. Commit `51005e7`: `stepZygisk` runs after `module_files` (before `preinit`), reuses the file/SHA result stored by `module_files`, shows target/hook selector state and target names (inert when `target.conf` is absent), shows up to 20 `tr1inj_zygisk` logcat lines from `logcat -d -t 200` or an explicit INFO/WARN when logcat/entries are unavailable, and adds `zygisk_target_conf=`/`zygisk_hook_conf=` to the report header. README and package test updated. CI run `50186005330` passed; custom prod run `50186015731` passed; `tr1inj_proto-ksu-custom-51005e7.zip` (SHA-256 `8fae392a...`) contains `webroot/app.js` matching source and no `target.conf`/`hook.conf`. Package test could not run locally (no `zip` binary); the packaging step itself succeeded in the workflow. WebUI diagnostics are not yet viewed on device.
- [x] Step 4: Opt-in JNI/PLT hook module (only after Steps 1–2 pass on device). Extend `ApiHandles` with `hookJniNativeMethods`, `pltHookRegister` and `pltHookCommit` function pointers with ABI v5 signatures: `hookJniNativeMethods(env, className, methods, numMethods)` with `JNINativeMethod { name, signature, fnPtr }`, `pltHookRegister(dev, inode, symbol, newFunc, oldFunc)`, `pltHookCommit()`. Add `zygisk/hook.conf` parsing (comments/blank lines, max size like `target.conf`) with explicit entries only; unknown lines are ignored. Without the file, never call the hook APIs. Commit `c61b749` (includes `64171e3` fix): `ApiTable`/`ApiHandles` have typed `hookJniNativeMethods`, `pltHookRegister` (v4 `dev: u64, inode: u64`), `pltHookCommit`, `setOption`; `hooks.rs` parses `plt <library> <symbol>` and `jni <class> <method> ()V`, reads `zygisk/hook.conf` only after a target match and at most 16 KiB like `target.conf`; no file means no hook API call.
- [x] Step 5: Hook activation and probe behavior. In `preAppSpecialize` only for a target match, register the configured PLT probe (resolve the target library device/inode from `/proc/self/maps`; forward to old function, log once) and/or JNI probe (resolve class/native method; forward to old function, log once). Call `pltHookCommit` after registering all hooks. Handle null API pointers, missing symbols, missing library/class and failed registration by logging and continuing without crashing; never block the app. Add unit tests for `hook.conf` parsing, null table pointers, and no-hook-without-config. Commit `c61b749`: at most one PLT and one JNI probe per process; maps device uses bionic `makedev`; probes forward to the original and log the first hit (`plt probe hit`, `jni probe hit`); `DLCLOSE_MODULE_LIBRARY` is set only when hooks were installed so the module stays mapped; null APIs, missing library/env, failed JNI resolution and commit are logged without crashing. Host tests added for parser, maps/makedev, null API pointers, missing config, no hook API call without config, probe forwarding; CI run `50195277779` passed (`cargo test --workspace --locked`, `cargo check`; 30 Zygisk tests). Clippy/fmt/package test could not run locally (no Rust/zip on this host). Custom prod run `50195557696` passed; `tr1inj_proto-ksu-custom-c61b749.zip` (SHA-256 `1f17c177...`) contains `zygisk/arm64-v8a.so` 426528 bytes SHA-256 `5760ba42...` with hook log strings and no `target.conf`/`hook.conf`. Device validation of hooks is pending.
- [ ] Step 6: Device validation with hooks off first, then opt-in hook probe in a test app; confirm companion handshake still works, app starts, no crash, no kernel BUG/panic, `lkmloader` and `device-smoke` still pass. Run host `cargo test --workspace --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo fmt --all -- --check`, package test, then CI and the custom workflow for a new prod ZIP. Update README and this plan with results and commits.