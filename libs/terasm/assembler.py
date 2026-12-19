import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from libs.terasm.cpu import CPU


class TerasmError(Exception):
    """Represent an assembly, configuration, or toolchain error."""

    def __init__(
        self,
        errno: int | str,
        insn_count: int | None = None,
        message: str | None = None,
    ) -> None:
        self.errno = errno
        self.insn_count = insn_count
        self.message = message or str(errno)
        super().__init__(self.message)

    def __str__(self) -> str:
        """Return the error message."""
        return self.message


class EncodedData:
    """Store the result and metadata of a successful assembly operation."""

    __slots__ = ("addr", "data", "hex", "insn_count")

    def __init__(self, data: bytes, insn_count: int, addr: int) -> None:
        self.data = data
        self.hex = data.hex()
        self.insn_count = insn_count
        self.addr = addr

    def __repr__(self) -> str:
        """Return a representation containing the result metadata."""
        return f"<EncodedData insns={self.insn_count} bytes={len(self.data)} hex={self.hex!r}>"

    def __len__(self) -> int:
        """Return the number of encoded bytes."""
        return len(self.data)

    def __bytes__(self) -> bytes:
        """Return the encoded machine-code bytes."""
        return self.data


class Assembler:
    """Dispatch assembly operations to NASM or LLVM MC."""

    def __init__(self, cpu: CPU) -> None:
        self._cpu = cpu
        self._sym_resolver_ref: Callable[..., Any] | None = None
        self._closed = False
        self._backend = self._select_backend(cpu)

    @staticmethod
    def _select_backend(cpu: CPU) -> str:
        """Select an assembler backend compatible with the CPU configuration."""
        if cpu.arch == CPU.ARCH_X86:
            if cpu.syntax in (None, "intel", "nasm"):
                return "nasm"
            if cpu.syntax in ("att", "gas"):
                return "llvm"
        if cpu.arch in CPU.LLVM_ARCHES:
            return "llvm"

        raise TerasmError(
            "unsupported-architecture",
            message=f"Terasm does not support CPU configuration: {cpu!r}",
        )

    def __enter__(self) -> Assembler:
        """Return this assembler as a context manager."""
        return self

    def __exit__(self, *_: object) -> None:
        """Close the assembler when leaving its context."""
        self.close()

    def close(self) -> None:
        """Release assembler resources and mark the instance as closed."""
        self._closed = True

    @property
    def syntax(self) -> str | None:
        """Return the current assembly syntax."""
        return self._cpu.syntax

    @syntax.setter
    def syntax(self, style: str) -> None:
        """Change the assembly syntax and select a compatible backend."""
        self._cpu = self._cpu.with_syntax(style)
        self._backend = self._select_backend(self._cpu)

    @property
    def sym_resolver(self) -> Callable[..., Any] | None:
        """Return the configured symbol resolver, if available."""
        return self._sym_resolver_ref

    @sym_resolver.setter
    def sym_resolver(self, resolver: Callable[..., Any]) -> None:
        """Reject symbol resolvers unsupported by the external assemblers."""
        raise TerasmError(
            "unsupported-option",
            message=("Terasm's NASM/LLVM MC backends do not provide a symbol-resolver callback."),
        )

    @staticmethod
    def _tool(env_name: str, candidates: tuple[str, ...]) -> str:
        """Resolve an executable using an environment override or candidate names."""
        configured = os.environ.get(env_name)
        if configured:
            path = shutil.which(configured) or (configured if Path(configured).is_file() else None)
            if path:
                return path

            raise TerasmError(
                "missing-tool",
                message=f"{env_name} points to an unavailable executable: {configured}",
            )

        expanded = list(candidates)

        for candidate in candidates:
            if candidate.startswith("llvm-"):
                expanded.extend(f"{candidate}-{version}" for version in range(22, 13, -1))

        for candidate in expanded:
            path = shutil.which(candidate)
            if path:
                return path

        raise TerasmError(
            "missing-tool",
            message=(f"Required executable not found. Install one of: {', '.join(candidates)}"),
        )

    @staticmethod
    def _count_instructions(source: str, backend: str) -> int:
        """Estimate the number of instruction statements in assembly source."""
        count = 0

        data_directives = (
            r"^(bits|org|section|segment|default|global|extern|"
            r"db|dw|dd|dq|dt|resb|resw|resd|resq|times|equ)\b"
        )

        for raw_line in source.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if backend == "nasm":
                line = line.split(";", 1)[0].strip()
            else:
                line = line.split("//", 1)[0].strip()

                if line.startswith("#"):
                    continue
            if not line or line.endswith(":") or line.startswith((".", "%")):
                continue
            if backend == "nasm" and re.match(
                data_directives,
                line,
                re.IGNORECASE,
            ):
                continue
            if re.match(
                r"^[A-Za-z_.$][\w.$]*\s+equ\b",
                line,
                re.IGNORECASE,
            ):
                continue

            count += 1
        return count

    def _assemble_nasm(self, source: str, addr: int) -> bytes:
        """Assemble x86 source into a flat binary using NASM."""
        nasm = self._tool("NASM", ("nasm",))

        with tempfile.TemporaryDirectory(prefix="terasm-") as temp_dir:
            root = Path(temp_dir)
            source_path = root / "input.asm"
            output_path = root / "output.bin"

            prefix = f"BITS {self._cpu.mode}\nORG 0x{addr:x}\n" if addr else f"BITS {self._cpu.mode}\n"
            source_path.write_text(prefix + source, encoding="utf-8")

            command = [
                nasm,
                "-f",
                "bin",
                "-o",
                str(output_path),
                str(source_path),
            ]

            try:
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=20,
                )
            except subprocess.TimeoutExpired as exc:
                raise TerasmError(
                    "tool-timeout",
                    message="NASM exceeded the 20-second assembly timeout.",
                ) from exc
            except OSError as exc:
                raise TerasmError(
                    "tool-execution-failed",
                    message=f"Unable to execute NASM: {exc}",
                ) from exc

            if result.returncode:
                detail = result.stderr.strip() or result.stdout.strip() or "NASM failed without diagnostics."

                raise TerasmError(
                    "assembly-failed",
                    message=f"NASM assembly failed:\n{detail}",
                )

            if not output_path.exists():
                raise TerasmError(
                    "assembly-failed",
                    message="NASM completed without producing an output file.",
                )

            return output_path.read_bytes()

    def _assemble_llvm(self, source: str, addr: int) -> bytes:
        """Assemble source into a flat binary using LLVM MC."""

        # We don't really need addr if we are using llvm since passing addr=0x1000 (for example)
        # to LLVM currently gives the misleading impression that the code was assembled for that address.

        del addr

        llvm_mc = self._tool("LLVM_MC", ("llvm-mc",))
        objcopy = self._tool("LLVM_OBJCOPY", ("llvm-objcopy", "objcopy"))

        triple = self._cpu.target_triple
        if not triple:
            raise TerasmError(
                "unsupported-architecture",
                message=f"No LLVM target triple is defined for {self._cpu!r}.",
            )

        syntax = self._cpu.syntax
        if self._cpu.arch == CPU.ARCH_X86 and syntax in (None, "intel"):
            prefix = ".intel_syntax noprefix\n"
        elif self._cpu.arch == CPU.ARCH_ARM:
            prefix = ".syntax unified\n.thumb\n" if self._cpu.mode == 16 else ".syntax unified\n.arm\n"
        else:
            prefix = ""

        assembly = prefix + source

        with tempfile.TemporaryDirectory(prefix="terasm-") as temp_dir:
            root = Path(temp_dir)
            source_path = root / "input.s"
            object_path = root / "output.o"
            output_path = root / "output.bin"

            source_path.write_text(assembly, encoding="utf-8")

            command = [
                llvm_mc,
                f"-triple={triple}",
                "-filetype=obj",
                str(source_path),
                "-o",
                str(object_path),
            ]

            try:
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=20,
                )
            except subprocess.TimeoutExpired as exc:
                raise TerasmError(
                    "tool-timeout",
                    message="LLVM MC exceeded the 20-second assembly timeout.",
                ) from exc
            except OSError as exc:
                raise TerasmError(
                    "tool-execution-failed",
                    message=f"Unable to execute LLVM MC: {exc}",
                ) from exc
            if result.returncode:
                detail = result.stderr.strip() or result.stdout.strip() or "LLVM MC failed without diagnostics."

                raise TerasmError(
                    "assembly-failed",
                    message=f"LLVM MC assembly failed for {triple}:\n{detail}",
                )

            command = [
                objcopy,
                "-O",
                "binary",
                "--only-section=.text",
                str(object_path),
                str(output_path),
            ]

            try:
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=20,
                )
            except subprocess.TimeoutExpired as exc:
                raise TerasmError(
                    "tool-timeout",
                    message="Object extraction exceeded the 20-second timeout.",
                ) from exc
            except OSError as exc:
                raise TerasmError(
                    "tool-execution-failed",
                    message=f"Unable to execute object copier: {exc}",
                ) from exc
            if result.returncode:
                detail = result.stderr.strip() or result.stdout.strip() or "Object copy failed without diagnostics."

                raise TerasmError(
                    "object-extraction-failed",
                    message=f"Unable to extract .text from LLVM object:\n{detail}",
                )
            if not output_path.exists():
                raise TerasmError(
                    "object-extraction-failed",
                    message="LLVM object did not contain an extractable .text section.",
                )

            return output_path.read_bytes()

    def asm(self, source: str | bytes, addr: int = 0) -> EncodedData:
        """Assemble source and return encoded bytes with metadata."""
        if self._closed:
            raise TerasmError(
                "closed-assembler",
                message="This Terasm assembler has already been closed.",
            )
        if not isinstance(addr, int) or isinstance(addr, bool) or addr < 0:
            raise ValueError("addr must be a non-negative integer")
        if self._backend == "llvm" and addr:
            raise TerasmError(
                "unsupported-option",
                message=("Nonzero addr is not supported by the LLVM MC backend. Use addr=0 or assemble with NASM."),
            )
        if isinstance(source, bytes):
            source = source.decode("utf-8")

        raw = self._assemble_nasm(source, addr) if self._backend == "nasm" else self._assemble_llvm(source, addr)
        return EncodedData(
            raw,
            self._count_instructions(source, self._backend),
            addr,
        )

    @classmethod
    def assemble(
        cls,
        cpu: CPU,
        source: str | bytes,
        addr: int = 0,
    ) -> EncodedData:
        """Assemble source for a CPU using a temporary assembler instance."""
        with cls(cpu) as assembler:
            return assembler.asm(source, addr)
