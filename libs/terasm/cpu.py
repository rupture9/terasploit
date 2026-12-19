from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class CPU:
    """Immutable target CPU descriptor."""

    arch: int
    mode: int
    syntax: str | None
    name: str
    target_triple: str | None = None

    ARCH_ARM = 1
    ARCH_ARM64 = 2
    ARCH_MIPS = 3
    ARCH_X86 = 4
    ARCH_PPC = 5
    ARCH_SPARC = 6
    ARCH_SYSTEMZ = 7
    ARCH_HEXAGON = 8
    ARCH_EVM = 9

    LLVM_ARCHES = frozenset(
        {
            ARCH_ARM,
            ARCH_ARM64,
            ARCH_MIPS,
            ARCH_PPC,
            ARCH_SPARC,
            ARCH_SYSTEMZ,
            ARCH_HEXAGON,
        }
    )

    def with_syntax(self, syntax: str) -> CPU:
        """Return a copy of this CPU descriptor with the requested syntax."""
        return CPU(self.arch, self.mode, syntax.lower(), self.name, self.target_triple)

    @classmethod
    def x86(cls, bits: int = 32, syntax: str = "intel") -> CPU:
        """Create an x86 CPU descriptor with the requested bitness and syntax."""
        if bits not in (16, 32, 64):
            raise ValueError(f"x86 bits must be 16, 32, or 64 - got {bits}")

        syntax = syntax.lower()
        if syntax not in ("intel", "nasm", "att", "gas"):
            raise ValueError("x86 syntax must be intel, nasm, att, or gas")

        triple = {
            16: "i386-pc-linux-gnu",
            32: "i386-pc-linux-gnu",
            64: "x86_64-pc-linux-gnu",
        }[bits]

        return cls(cls.ARCH_X86, bits, syntax, f"x86-{bits}-{syntax}", triple)

    @classmethod
    def arm(
        cls,
        thumb: bool = False,
        big_endian: bool = False,
        v8: bool = False,
    ) -> CPU:
        """Create an ARM or Thumb CPU descriptor with the requested target options."""
        arch = "thumbv7" if thumb else "armv7"
        endian = "eb" if big_endian else ""
        triple = f"{arch}{endian}-unknown-linux-gnueabi"
        if v8:
            triple = f"{arch.replace('v7', 'v8')}{endian}-unknown-linux-gnueabi"

        return cls(
            cls.ARCH_ARM,
            16 if thumb else 32,
            "gas",
            "arm-thumb" if thumb else "arm",
            triple,
        )

    @classmethod
    def arm64(cls) -> CPU:
        """Create a 64-bit AArch64 CPU descriptor."""
        return cls(
            cls.ARCH_ARM64,
            64,
            "gas",
            "arm64",
            "aarch64-unknown-linux-gnu",
        )

    @classmethod
    def mips(
        cls,
        bits: int = 32,
        big_endian: bool = False,
        micro: bool = False,
        mips3: bool = False,
        mips32r6: bool = False,
    ) -> CPU:
        """Create a MIPS CPU descriptor for the requested bitness and endianness."""
        if bits not in (32, 64):
            raise ValueError(f"MIPS bits must be 32 or 64 - got {bits}")
        if micro or mips3 or mips32r6:
            raise ValueError("microMIPS, MIPS III, and MIPS32r6 modes are not mapped by the LLVM MC backend yet")

        arch = "mips64" if bits == 64 else "mips"
        if not big_endian:
            arch += "el"

        suffix = "-linux-gnuabi64" if bits == 64 else "-linux-gnu"
        return cls(
            cls.ARCH_MIPS,
            bits,
            "gas",
            f"mips{bits}",
            arch + suffix,
        )

    @classmethod
    def ppc(cls, bits: int = 32, big_endian: bool = True) -> CPU:
        """Create a PowerPC CPU descriptor for the requested bitness and endianness."""
        if bits not in (32, 64):
            raise ValueError(f"PPC bits must be 32 or 64 - got {bits}")

        arch = "powerpc64" if bits == 64 else "powerpc"
        if not big_endian:
            arch += "le"

        return cls(
            cls.ARCH_PPC,
            bits,
            "gas",
            f"ppc{bits}",
            f"{arch}-unknown-linux-gnu",
        )

    @classmethod
    def sparc(cls, bits: int = 32, v9: bool = False) -> CPU:
        """Create a SPARC CPU descriptor with optional SPARC V9 support."""
        if bits not in (32, 64):
            raise ValueError(f"SPARC bits must be 32 or 64 - got {bits}")

        arch = "sparcv9" if v9 or bits == 64 else "sparc"
        return cls(
            cls.ARCH_SPARC,
            bits,
            "gas",
            f"sparc{bits}",
            f"{arch}-unknown-linux-gnu",
        )

    @classmethod
    def systemz(cls) -> CPU:
        """Create a 64-bit IBM SystemZ CPU descriptor."""
        return cls(
            cls.ARCH_SYSTEMZ,
            64,
            "gas",
            "systemz",
            "s390x-unknown-linux-gnu",
        )

    @classmethod
    def hexagon(cls) -> CPU:
        """Create a 32-bit Qualcomm Hexagon CPU descriptor."""
        return cls(
            cls.ARCH_HEXAGON,
            32,
            "gas",
            "hexagon",
            "hexagon-unknown-linux-musl",
        )

    @classmethod
    def evm(cls) -> CPU:
        """Create an Ethereum Virtual Machine CPU descriptor."""
        return cls(cls.ARCH_EVM, 0, None, "evm", None)

    def __repr__(self) -> str:
        """Return a concise representation of the CPU descriptor."""
        return f"<CPU {self.name}>"
