import shutil
import warnings
from pathlib import Path

from libs.terasm.assembler import (
    Assembler,
    EncodedData,
    TerasmError,
)
from libs.terasm.cpu import CPU


class Terasm:
    """Assemble source code with NASM or LLVM MC."""

    arches = frozenset({"x86", "arm", "arm64", "mips", "ppc", "sparc", "systemz", "hexagon"})
    backends = frozenset({"nasm", "llvm"})

    def __init__(
        self,
        arch: str,
        mode: int,
        backend: str = "nasm",
        endian: str = "le",
    ) -> None:
        """Initialize an assembler for the requested architecture and backend."""
        self.arch = arch.lower()
        self.mode = mode
        self.backend = backend.lower()
        self.endian = endian.lower()

        self._validate_configuration()
        self.cpu = self._make_cpu()
        self.assembler = Assembler(self.cpu)
        self._warn_if_toolchain_missing()

    def _validate_configuration(self) -> None:
        """Validate architecture, backend, byte order, and backend compatibility."""
        if self.arch not in self.arches:
            raise TerasmError(
                "unsupported-architecture",
                message=f"Unsupported architecture: {self.arch}",
            )
        if self.backend not in self.backends:
            raise TerasmError(
                "unsupported-backend",
                message=f"Unsupported backend: {self.backend}. Choose 'nasm' or 'llvm'.",
            )
        if self.endian not in ("le", "be"):
            raise ValueError("endian must be 'le' or 'be'")

        expected_backend = "nasm" if self.arch == "x86" else "llvm"
        if self.backend != expected_backend:
            raise TerasmError(
                "backend-architecture-mismatch",
                message=(f"{self.arch} uses the {expected_backend} backend; {self.backend} cannot assemble this target."),
            )

    def _make_cpu(self) -> CPU:
        """Create the CPU configuration for the selected architecture."""
        factories = {
            "x86": lambda: CPU.x86(self.mode, syntax="nasm"),
            "arm": self._make_arm_cpu,
            "arm64": self._make_arm64_cpu,
            "mips": lambda: CPU.mips(
                bits=self.mode,
                big_endian=self.endian == "be",
            ),
            "ppc": lambda: CPU.ppc(
                bits=self.mode,
                big_endian=self.endian == "be",
            ),
            "sparc": lambda: CPU.sparc(bits=self.mode),
            "systemz": self._make_systemz_cpu,
            "hexagon": self._make_hexagon_cpu,
        }

        factory = factories.get(self.arch)
        if factory is None:
            raise TerasmError(
                "unsupported-architecture",
                message=f"Unsupported architecture: {self.arch}",
            )

        return factory()

    def _make_arm_cpu(self) -> CPU:
        """Create an ARM or Thumb CPU configuration."""
        if self.mode not in (16, 32):
            raise ValueError("ARM mode must be 16 (Thumb) or 32 (ARM)")

        return CPU.arm(
            thumb=self.mode == 16,
            big_endian=self.endian == "be",
        )

    def _make_arm64_cpu(self) -> CPU:
        """Create an AArch64 CPU configuration."""
        if self.mode != 64:
            raise ValueError("AArch64 mode must be 64")

        return CPU.arm64()

    def _make_systemz_cpu(self) -> CPU:
        """Create a 64-bit SystemZ CPU configuration."""
        if self.mode != 64:
            raise ValueError("SystemZ mode must be 64")

        return CPU.systemz()

    def _make_hexagon_cpu(self) -> CPU:
        """Create a 32-bit Hexagon CPU configuration."""
        if self.mode != 32:
            raise ValueError("Hexagon mode must be 32")

        return CPU.hexagon()

    def _warn_if_toolchain_missing(self) -> None:
        """Warn when the selected assembler backend lacks required executables."""
        versions = range(22, 13, -1)
        if self.backend == "nasm":
            missing = [] if shutil.which("nasm") else ["nasm"]
            install_hint = "sudo apt install nasm"
        else:
            missing = []

            llvm_mc_found = shutil.which("llvm-mc") or any(shutil.which(f"llvm-mc-{version}") for version in versions)
            if not llvm_mc_found:
                missing.append("llvm-mc")

            llvm_objcopy_found = shutil.which("llvm-objcopy") or any(shutil.which(f"llvm-objcopy-{version}") for version in versions)
            if not llvm_objcopy_found and not shutil.which("objcopy"):
                missing.append("llvm-objcopy (or objcopy)")

            install_hint = "sudo apt install llvm"
        if missing:
            warnings.warn(
                f"Terasm {self.backend} backend is not ready: "
                f"missing {', '.join(missing)}. "
                f"Install the required toolchain ({install_hint}). "
                "Assembly will fail until it is installed.",
                RuntimeWarning,
                stacklevel=2,
            )

    def assemble(self, asm_code: str | bytes, addr: int = 0) -> bytes:
        """Assemble source code and return raw machine-code bytes."""
        return self.assembler.asm(asm_code, addr=addr).data

    def assemble_result(self, asm_code: str | bytes, addr: int = 0) -> EncodedData:
        """Assemble source code and return its encoded-data result."""
        return self.assembler.asm(asm_code, addr=addr)

    def assemble_string(self, asm_code: str | bytes) -> bytes:
        """Assemble source code using the compatibility interface."""
        return self.assemble(asm_code)

    def assemble_file(
        self,
        filepath: str | Path,
        fmt: str = "hex",
        addr: int = 0,
    ) -> str:
        """Read, assemble, and format an assembly source file."""
        path = Path(filepath)
        try:
            source = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise TerasmError(
                "file-read-failed",
                message=f"Unable to read assembly file {path}: {exc}",
            ) from exc

        return self.format_output(self.assemble(source, addr=addr), fmt)

    @staticmethod
    def format_output(data: bytes, fmt: str = "hex") -> str:
        """Format machine-code bytes as hexadecimal, C escapes, or Python bytes."""
        if fmt == "c":
            return "".join(f"\\x{byte:02x}" for byte in data)
        if fmt == "python":
            escaped = "".join(f"\\x{byte:02x}" for byte in data)
            return f'shellcode = b"{escaped}"'
        if fmt == "hex":
            return data.hex()

        raise ValueError(f"Unsupported output format: {fmt}")

    @staticmethod
    def cstring_asm(value: str) -> str:
        """Convert a string into a NUL-terminated NASM byte directive."""
        data = value.encode("utf-8") + b"\x00"
        values = ", ".join(f"0x{byte:02x}" for byte in data)
        return f"db {values}"

    def close(self) -> None:
        """Close the underlying assembler."""
        self.assembler.close()

    def __enter__(self) -> Terasm:
        """Return this assembler as a context manager."""
        return self

    def __exit__(self, *_: object) -> None:
        """Close the assembler when leaving its context."""
        self.close()


__all__ = ["CPU", "Assembler", "EncodedData", "Terasm", "TerasmError"]
