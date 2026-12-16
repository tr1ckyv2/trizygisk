# tr1inj KernelSU ZIP Workflow Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a manually runnable GitHub Actions workflow that builds the frozen `tr1inj_proto.ko` for stock GKI `android16-6.12`, verifies it, and packages a KernelSU/KazeSU-installable ZIP as an artifact (and tag release asset).

**Architecture:** A new `.github/workflows/build-module.yml` runs the existing Rust verifier build once, then inside the pinned `ghcr.io/ylarod/ddk-min` image downloads the exact stock GKI source tag and official CI config/`Module.symvers`/KMI symbol list with `build/prepare-gki-tree.sh`, and builds and verifies the module for the target KMI using `build/build-module.sh`. A packaging script under `build/` turns the verified `.ko`, version, and release into a deterministic KernelSU module ZIP with `module.prop`, per-KMI `.ko`, a short README, `customize.sh`, and KernelSU `preinit/preinit.conf`. The ZIP loads the module at boot through KernelSU/KazeSU's built-in `preinit` `insmod` action; no third-party loader is included because the module imports only KMI symbols and `lkmloader` does not bypass signature checks.

**Tech Stack:** GitHub Actions (`workflow_dispatch`, tag push), DDK-min container, Bash, Kbuild, Rust verifier (`tr1inj_module_check`), KernelSU module ZIP format.

**Spec:** This request (workflow_dispatch build, real KMI build + verifier PASS, KernelSU ZIP artifact with module.prop/README/per-KMI .ko, evaluate lkmloader, honest prototype scope).

## Global Constraints

- `prototypes/task_work_inject/tr1inj_proto.c`, `prototypes/task_work_inject/Makefile`, and `TR1INJ_TESTING` gate must not change.
- Existing `.github/workflows/ci.yml` tests must keep working; the new workflow is a separate file.
- No signing key or certificate enters the repository or ZIP; the module is unsigned unless a user supplies a trusted key outside normal CI.
- Every build must use `build-module.sh` and fail the job when `tr1inj_module_check` does not report `RESULT: PASS`.
- Target KMI is `android16-6.12` (OnePlus 13 stock release `6.12.97-android16-7-g68cbc68b62af-ab17208047-4k` by default); older DDK KMIs are not built because unchanged source uses 6.12-only `PROCMAP_QUERY`.
- RED→GREEN test for the packaging script; `cargo test`, `cargo clippy --all-targets -D warnings`, `cargo fmt --check`, `git diff --check` clean; one commit on `main`, then push.

## Review Focus

- A wrong device release in `uname -r` must be caught at install time by `customize.sh` instead of installing a module with the wrong vermagic.
- The ZIP must clearly say the module injects nothing by itself and needs a separate root trigger; no Zygisk wording or files.
- `preinit` must tolerate load failure (`insmod?`) so a rejected/unsigned module cannot block boot.
- Template placeholders must never leak into the ZIP README, and unknown KMIs must fail packaging.
- Release asset upload must only happen for tag runs, not ordinary manual runs.

---

### Task 1: KernelSU ZIP packaging script and tests

**Files:**
- Create: `prototypes/task_work_inject/build/package-ksu-zip.sh`
- Create: `prototypes/task_work_inject/build/kernelsu/customize.sh`
- Create: `prototypes/task_work_inject/build/kernelsu/preinit.conf`
- Create: `prototypes/task_work_inject/build/kernelsu/README.md.in`
- Create: `prototypes/task_work_inject/build/tests/package-ksu-zip-test.sh`

**Interfaces:**
- `package-ksu-zip.sh --version SHA --ko KMI=PATH --release KMI=RELEASE --out ZIP [--author NAME] [--description TEXT]`
- Output ZIP entries: `module.prop`, `README.md`, `customize.sh`, `preinit/preinit.conf`, `ko/<KMI>/tr1inj_proto.ko`.

- [x] Step 1: Write `package-ksu-zip-test.sh` covering ZIP layout, `module.prop` fields, README placeholders/version/release, KMI selection copy in `customize.sh`, wrong-kernel abort, and missing-argument failure.
- [x] Step 2: Run test (RED: script missing).
- [x] Step 3: Implement packaging script and templates; run test (GREEN).

### Task 2: GitHub Actions build workflow

**Files:**
- Create: `.github/workflows/build-module.yml`
- Create: `prototypes/task_work_inject/build/prepare-gki-tree.sh`

- [x] Step 1: Build verifier binary, prepare exact stock GKI tree and official CI artifacts, build+verify module in the KMI DDK-min container with `build-module.sh`, package ZIP from verified `.ko`, upload artifact, and publish release asset on `v*` tags.
- [x] Step 2: Validate YAML syntax with actionlint if available.

### Task 3: Real build/verify, quality gates, commit

- [x] Step 1: Run the packaging test and real DDK build/verify if the sandbox can run the DDK image; otherwise record the exact blocker.
- [x] Step 2: Run `cargo test --workspace --locked`, clippy, fmt, and `git diff --check`; confirm module source/Makefile unchanged.
- [x] Step 3: Self-review, single commit, push `main`.
