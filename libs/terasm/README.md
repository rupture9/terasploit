# Terasm

Terasm is a Python assembler interface built on [Keystone Engine](https://github.com/keystone-engine/keystone). It bundles prebuilt `libkeystone.so` libraries and automatically loads the one that matches your host architecture, so you don't need to install Keystone separately.

## Features

- Automatic host architecture detection and library selection
- Support for multiple instruction set architectures and assembly syntaxes
- Results as raw bytes or hex strings
- Assembling at a specified address
- Symbol resolver support

## Supported hosts

Prebuilt libraries are included for these Linux architectures: `x86_64`, `i686`, `aarch64`, `armv7l`, `ppc64le`, and `s390x`.

These are the *host* platforms the library runs on. They don't limit what you can assemble: an x86_64 host can assemble ARM, MIPS, PowerPC, and other instruction sets.

## Native library layout

Libraries live under `native/`, one directory per host architecture:

```text
terasm/
├── native/
│   └── <arch>/
│       └── libkeystone.so
├── assembler.py
├── cpu.py
├── engine.py
└── ...
```

On import, Terasm loads `native/<arch>/libkeystone.so` for the current host. If the OS, architecture, or library is unsupported or missing, it raises an `ImportError`.

### Using your own build

To support another host, or to use your own Keystone build, run the builder from the Terasploit root directory:

```bash
./build-terasm-libs.sh
```

The script installs Docker and QEMU (apt-based hosts only), fetches a pinned Keystone commit, and builds `libkeystone.so` in a container for each architecture. Output goes to `build/<arch>/libkeystone.so`. Copy each result into `terasm/native/<arch>/`.

By default it builds `x86_64 i686 aarch64 armv7l ppc64le s390x`. You can override the architectures and the number of parallel jobs:

```bash
ARCHS="x86_64 aarch64" BUILD_JOBS=4 ./build-terasm-libs.sh
```

To build Keystone manually instead, see the [Keystone repository](https://github.com/keystone-engine/keystone). Either way, the library must match the host architecture and be compatible with the Keystone API Terasm expects.

## Usage

### Basic assembly

```python
from terasm import Assembler, CPU

result = Assembler.assemble(CPU.x86(32), "mov eax, 1; ret")

print(result.hex)  # b801000000c3
print(result.data)  # b'\xb8\x01\x00\x00\x00\xc3'
print(result.insn_count)  # 2
```

### Persistent assembler

```python
# Reuse one instance for multiple operations with the same CPU configuration:

with Assembler(CPU.x86(64)) as assembler:
    result = assembler.asm("mov rax, 1; ret")
    print(result.hex)
```

### Assembling at an address

```python
result = Assembler.assemble(CPU.x86(64), "call 0x2000", addr=0x1000)
print(result.hex)
```

## License

See the project's license file. Bundled third-party components, including Keystone Engine, are covered in [THIRD_PARTY_NOTICES](../../THIRD_PARTY_NOTICES).