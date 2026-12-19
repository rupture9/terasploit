from libs.terasm.assembler import (
    Assembler,
    EncodedData,
    TerasmError,
)
from libs.terasm.cpu import CPU
from libs.terasm.terasm_const import (
    TA_API_MAJOR,
    TA_API_MINOR,
    TA_ARCH_ARM,
    TA_ARCH_ARM64,
    TA_ARCH_HEXAGON,
    TA_ARCH_MIPS,
    TA_ARCH_PPC,
    TA_ARCH_SPARC,
    TA_ARCH_SYSTEMZ,
    TA_ARCH_X86,
)


supported_architectures = frozenset(
    {
        TA_ARCH_ARM,
        TA_ARCH_ARM64,
        TA_ARCH_HEXAGON,
        TA_ARCH_MIPS,
        TA_ARCH_PPC,
        TA_ARCH_SPARC,
        TA_ARCH_SYSTEMZ,
        TA_ARCH_X86,
    }
)


def version() -> tuple[int, int, int]:
    """Return the Terasm API version."""
    return TA_API_MAJOR, TA_API_MINOR, 0


def arch_supported(arch: int) -> bool:
    """Return whether a Terasm architecture identifier has a backend."""
    return arch in supported_architectures


def debug_info() -> str:
    """Return a diagnostic string describing the available assemblers."""
    return "terasm-nasm-llvm-mc-api1.0"


__all__ = [
    "CPU",
    "TA_API_MAJOR",
    "TA_API_MINOR",
    "TA_ARCH_ARM",
    "TA_ARCH_ARM64",
    "TA_ARCH_HEXAGON",
    "TA_ARCH_MIPS",
    "TA_ARCH_PPC",
    "TA_ARCH_SPARC",
    "TA_ARCH_SYSTEMZ",
    "TA_ARCH_X86",
    "Assembler",
    "EncodedData",
    "TerasmError",
    "arch_supported",
    "debug_info",
    "version",
]
