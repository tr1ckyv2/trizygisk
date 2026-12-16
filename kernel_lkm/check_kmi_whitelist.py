#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Report kernel_lkm imports outside the target GKI KMI whitelist.

Stock GKI kernels enable CONFIG_TRIM_UNUSED_KSYMS and
CONFIG_MODULE_SIG_PROTECT. An unsigned external module cannot import a
symbol outside the KMI whitelist: the loader rejects it with -EACCES
("Protected symbol"). This check shows those imports at build time.
"""

import argparse
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ARCH_DIRS = {
    "arm64": "aarch64",
    "aarch64": "aarch64",
    "x86_64": "x86_64",
    "arm": "arm",
    "i386": "x86",
    "x86": "x86",
}


def parse_whitelist_file(path: Path) -> set[str]:
    symbols: set[str] = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        symbols.add(line.split()[0])
    return symbols


def find_whitelist(
    kdir: Path, arch: str, explicit: Path | None
) -> tuple[set[str], str]:
    if explicit is not None:
        if not explicit.is_file():
            raise FileNotFoundError(f"whitelist file not found: {explicit}")
        return parse_whitelist_file(explicit), str(explicit)

    raw = kdir / "abi_symbollist.raw"
    if raw.is_file():
        symbols = parse_whitelist_file(raw)
        if symbols:
            return symbols, str(raw)

    arch_dir = ARCH_DIRS.get(arch, arch)
    candidates = [
        kdir / "gki" / arch_dir / "symbols",
        kdir / "source" / "gki" / arch_dir / "symbols",
    ]
    for directory in candidates:
        if not directory.is_dir():
            continue
        files = sorted(path for path in directory.iterdir() if path.is_file())
        symbols: set[str] = set()
        for path in files:
            symbols |= parse_whitelist_file(path)
        if symbols:
            return symbols, f"{directory} ({len(files)} files)"

    tried = [str(raw)] + [str(directory) for directory in candidates]
    raise FileNotFoundError(
        "target GKI KMI whitelist not found; tried: " + ", ".join(tried)
    )


def find_nm() -> list[str]:
    candidates: list[str] = []
    if os.environ.get("NM"):
        candidates.append(os.environ["NM"])
    for name in ("nm", "llvm-nm"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    for candidate in candidates:
        argv = shlex.split(candidate)
        if not argv:
            continue
        executable = argv[0]
        if not os.path.isabs(executable):
            executable = shutil.which(executable) or ""
        if executable and os.path.exists(executable):
            return [executable] + argv[1:]
    raise FileNotFoundError("nm/llvm-nm not found (set NM=...)")


def read_imports(module: Path) -> set[str]:
    if not module.is_file():
        raise FileNotFoundError(f"module not found: {module}; build it first")
    nm = find_nm()
    command = nm + ["-u", str(module)]
    proc = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"{' '.join(command)} failed: {proc.stderr.strip() or proc.returncode}"
        )

    imports: set[str] = set()
    for line in proc.stdout.splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0] == "U" and len(fields) >= 2:
            imports.add(fields[1])
        elif len(fields) >= 2 and fields[-2] == "U":
            imports.add(fields[-1])
        else:
            imports.add(fields[-1])
    return imports


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", required=True, type=Path)
    parser.add_argument("--kdir", required=True, type=Path)
    parser.add_argument("--arch", default="arm64")
    parser.add_argument("--whitelist", type=Path)
    parser.add_argument("--warn-only", action="store_true")
    args = parser.parse_args()

    try:
        imports = read_imports(args.module)
        whitelist, source = find_whitelist(args.kdir, args.arch, args.whitelist)
    except (OSError, RuntimeError, ValueError) as exc:
        level = "WARNING" if args.warn_only else "ERROR"
        print(
            f"kernel_lkm: {level}: KMI whitelist check cannot run: {exc}",
            file=sys.stderr,
        )
        return 0 if args.warn_only else 2

    missing = sorted(imports - whitelist)
    print(f"kernel_lkm: GKI KMI whitelist: {source}", flush=True)
    if not missing:
        print(
            f"kernel_lkm: KMI whitelist check passed: all {len(imports)} "
            "imported symbol(s) are allowed"
        )
        return 0

    level = "WARNING" if args.warn_only else "ERROR"
    print(
        f"kernel_lkm: {level}: {len(missing)} of {len(imports)} imported "
        "symbol(s) are outside the target GKI KMI whitelist:",
        file=sys.stderr,
    )
    for symbol in missing:
        print(f"  {symbol}", file=sys.stderr)
    print(
        "kernel_lkm: an unsigned external module cannot import these symbols "
        "on stock GKI; the loader rejects them with -EACCES "
        '("Protected symbol") because CONFIG_TRIM_UNUSED_KSYMS and '
        "CONFIG_MODULE_SIG_PROTECT are enabled.",
        file=sys.stderr,
    )
    print(
        "kernel_lkm: sign the module with the GKI key or add the symbols to "
        "the GKI whitelist; KMI_WHITELIST_WARN_ONLY=1 reports without failing "
        "the build.",
        file=sys.stderr,
    )
    return 0 if args.warn_only else 1


if __name__ == "__main__":
    sys.exit(main())
