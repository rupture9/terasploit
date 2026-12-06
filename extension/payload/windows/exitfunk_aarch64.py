from extension.payload.windows.aarch64 import WindowsAarch64


class ExitfunkX64(WindowsAarch64):
    """Implements arbitrary exit routines for Windows payloads."""

    def exitfunk_hash(self, value: str) -> int:
        """Return the API hash for the selected exit function."""
        match value.lower():
            case "thread":
                return self.ror13_hash("ExitThread")
            case "seh":
                return self.ror13_hash("SetUnhandledExceptionFilter")
            case "none":
                return self.ror13_hash("ExitProcess")
            case "process" | "":
                return 0x78B5B983
            case _:
                return 0x78B5B983

    def asm_exitfunk_aarch64(self, opts) -> str:
        """Generates assembly to trigger an unhandled exception for termination."""
        exitfunk = str(opts["exitfunk"]).lower()
        hash_value = self.exitfunk_hash(exitfunk)

        exit_lo = hash_value & 0xFFFF
        exit_hi = (hash_value >> 16) & 0xFFFF
        if exitfunk == "seh":
            return f"""
            exitfunk:
                ldr     x3, [x29, #0x00]
                movz    w0, #{exit_lo:#06x}
                movk    w0, #{exit_hi:#06x}, lsl #16
                ldr     x9, [x29, #0x08]
                blr     x9
                mov     x10, x0
                mov     x0, xzr
                blr     x10
                br      xzr
            """
        else:
            return f"""
            exitfunk:
                ldr     x3, [x29, #0x00]
                movz    w0, #{exit_lo:#06x}
                movk    w0, #{exit_hi:#06x}, lsl #16
                ldr     x9, [x29, #0x08]
                blr     x9
                mov     x10, x0
                movn    x0, #0
                mov     w1, wzr
                blr     x10
                brk     #0
            """

    def __repr__(self) -> str:
        """Returns a string representation of the container and its attributes."""
        return f"{self.__class__.__name__}(Architecture={'Aarch64'!r})"
