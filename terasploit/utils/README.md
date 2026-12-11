# Terasploit Native Module Scanner

A CPython Stable ABI extension that scans Python module directories for Terasploit. Linux wheels are built with [cibuildwheel](https://cibuildwheel.pypa.io/).

## Building

```bash
# By default this builds CPython 3.12 manylinux wheels for: `x86_64`, `i686`, `aarch64`, `armv7l`, `ppc64le`, `s390x`, and `riscv64`.

# Wheels are written to `wheelhouse/`.

python -m pip install cibuildwheel
./build-wheels.sh
```

### Customizing the build

```bash
# The defaults are `CIBW_BUILD=cp312-manylinux_*` and `CIBW_ARCHS_LINUX="x86_64 i686 aarch64 armv7l ppc64le s390x riscv64"`.

# Override them when running the script:
CIBW_ARCHS_LINUX="x86_64 aarch64" ./build-wheels.sh
```

If you change the default architectures, update both `build-wheels.sh` and `pyproject.toml`.

> **Note:** Listing an architecture only requests it. Whether a wheel is actually produced depends on your cibuildwheel version, its manylinux images, and your host's ability to run or emulate that architecture. Check the cibuildwheel support matrix and the build output.

## ABI compatibility

The extension targets the CPython 3.10 Stable ABI (`abi3`), so a wheel works on CPython 3.10+ as long as its platform and architecture match the machine. This is separate from Keystone: building `path_native` for an architecture does not add Keystone support for it.

## Extracting the extensions

```bash
# The default destination is `../Terasploit/terasploit/utils/native/`. The script expects a wheel for every configured architecture and stops with an error if one is missing.

./extract-native.sh [destination]
```

Result:

```text
native/
├── <arch>/
│   └── path_native.abi3.so
```

with one `<arch>` directory for each architecture built (`x86_64`, `i686`, `aarch64`, `armv7l`, `ppc64le`, `s390x`, `riscv64`).

## Python API

```python
import path_native

modules, latest_mtime = path_native.scan_modules("/path/to/modules")
latest_mtime = path_native.latest_mtime("/path/to/modules")
mtime, modules = path_native.scan("/path/to/modules")
mtime, _ = path_native.scan("/path/to/modules", collect_modules=False)
```

`scan_modules()` returns `(modules, latest_mtime)` to match Terasploit's `ModuleIndex`. `scan()` keeps the original `(latest_mtime, modules_or_None)` order.