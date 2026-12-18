from collections.abc import Sequence

from libs.arch import ARCH_ALL
from libs.platform import PLATFORM_ALL
from terasploit.module.payload import (
    SINGLE,
    Payload,
    PayloadHandler,
)


class TerasploitModule(Payload):
    """Generic HTTP-based command execution payload."""

    NAME: str = "Generic HTTP Command Execution (Single)"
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
    ARCH: Sequence = [ARCH_ALL]
    PLATFORM: Sequence = [PLATFORM_ALL]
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
