# lkmloader

`lkmloader` is a small standalone Android/Linux kernel-module loader. It is
intended as a fallback when a normal `finit_module` call cannot resolve a
symbol that still exists in the built-in kernel image but is no longer
exported to modules.

The loader:

- validates ELF32 and ELF64 relocatable module images;
- reads only the built-in-kernel portion of `/proc/kallsyms`;
- rewrites matching undefined symbols as absolute symbols;
- writes the patched image to a sealed memfd and loads it with `finit_module`;
- on an exact kmsg-confirmed vermagic mismatch, rebuilds `.modinfo` and retries once;
- falls back to `init_module` only when the fd-based path is unavailable.

## Usage

```sh
lkmloader MODULE.ko [PARAMETER...]
```

The caller must have permission to read kernel symbol addresses and load a
module. `lkmloader` temporarily changes `kptr_restrict` only when it can also
restore the previous value.

## Build

```sh
cmake -S . -B build \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-26
cmake --build build --target lkmloader
```

## License

MIT. See `LICENSE`.

## Source and credit

Vendored from [Rouyashiki/lkmloader](https://github.com/Rouyashiki/lkmloader).
The build files and `LICENSE` are unmodified upstream copies. `src/loader.cpp`
has one local addition: it reads the `module_layout` CRC from a stock device
`.ko` file and writes it into the target module's `__versions` entry and its
extended modversions entry (`__version_ext_crcs` / `__version_ext_names`) before
loading. Copyright (c) 2026 Anatdx.
