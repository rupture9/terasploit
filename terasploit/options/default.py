import dataclasses
from dataclasses import field
from typing import Any

from terasploit.options.validators import OptionType


@dataclasses.dataclass
class Option:
    """Descriptor for a single user-configurable setting."""

    name: str
    default: Any
    required: bool = False
    desc: str = ""
    opt_type: str | None = None
    choices: list[str] = field(default_factory=list)

    def __post_init__(self):
        self.choices = self.choices or []

    @property
    def key(self):
        """Return name in uppercase to serve as key."""
        return self.name.upper()

    def __repr__(self):
        return f"Option({self.name!r}, default={self.default!r}, required={self.required}, opt_type={self.opt_type!r})"


# Default options base on category.

NETWORK_OPTIONS = [
    Option(
        "LHOST",
        None,
        True,
        "Attacker IP or hostname for payload callbacks",
        OptionType.ADDRESS,
    ),
    Option(
        "LPORT",
        4444,
        True,
        "Local payload handler port",
        OptionType.PORT,
    ),
    Option(
        "RHOST",
        None,
        True,
        "Remote target host address",
        OptionType.ADDRESS,
    ),
    Option(
        "RPORT",
        None,
        True,
        "Remote target service port",
        OptionType.PORT,
    ),
    Option(
        "SRVHOST",
        None,
        False,
        "Server address to use",
        OptionType.ADDRESS,
    ),
    Option(
        "SRVPORT",
        8080,
        False,
        "Server port to use",
        OptionType.PORT,
    ),
    Option(
        "VHOST",
        None,
        False,
        "HTTP virtual host used in the Host header",
        OptionType.STRING,
    ),
    Option(
        "CHOST",
        None,
        False,
        "Client source address for outgoing connections",
        OptionType.ADDRESS,
    ),
    Option(
        "CPORT",
        None,
        False,
        "Client source port for outgoing connections",
        OptionType.PORT,
    ),
    Option(
        "PROXIES",
        None,
        False,
        "Proxy chain in type:host:port format",
        OptionType.STRING,
    ),
    Option(
        "TIMEOUT",
        5.0,
        False,
        "Connection timeout in seconds",
        OptionType.FLOAT,
    ),
    Option(
        "SSL",
        False,
        False,
        "Negotiate SSL/TLS for outgoing connections",
        OptionType.BOOL,
    ),
    Option(
        "SSLVersion",
        "TLSv1_2",
        False,
        "Specify the version of SSL/TLS to be used (TLSv1, TLSv1_1, TLSv1_2, TLSv1_3)",
        OptionType.ENUM,
        choices=["TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3"],
    ),
]


PAYLOAD_OPTIONS = [
    Option(
        "BADCHARS",
        None,
        False,
        "Bytes the payload must not contain (e.g. '\\x00')",
        OptionType.STRING,
    ),
    Option(
        "BADCHARS_STRICT",
        "false",
        False,
        "Block delivery if bad bytes cannot be encoded",
        OptionType.BOOL,
    ),
    Option(
        "EXITFUNC",
        "process",
        True,
        "Exit technique to use",
        OptionType.ENUM,
        choices=["none", "seh", "process", "thread", "sleep"],
    ),
    Option(
        "SHELL",
        "/bin/sh",
        True,
        "The shell to use for execution",
        OptionType.ENUM,
        [
            "/bin/sh",
            "/bin/bash",
            "/bin/zsh",
            "/bin/dash",
            "cmd.exe",
            "powershell.exe",
            "C:\\Windows\\System32\\cmd.exe",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        ],
    ),
    Option(
        "URI",
        "/",
        True,
        "The URI path to attempt to upload.",
        OptionType.PATH,
    ),
    Option(
        "SHELL_URI",
        "/",
        True,
        "The URI path to acess the payload.",
        OptionType.PATH,
    ),
    Option(
        "SHELL_PARAM",
        "cmd",
        True,
        "The HTTP POST parameter that carries the command.",
        OptionType.STRING,
    ),
    Option(
        "WEBSHELL",
        "cmd.php",
        False,
        "The filename to give the payload (leave blank for random).",
        OptionType.STRING,
    ),
    Option(
        "SHELL_METHOD",
        "POST",
        True,
        "The HTTP method to use in remote web shell.",
        OptionType.STRING,
    ),
]

# Pre-defined option sets
FRAMEWORK_CORE_OPTIONS = [
    Option(
        "VERBOSE",
        "false",
        False,
        "Enable debug/verbose output for all log channels (true/false)",
        OptionType.BOOL,
    ),
    Option(
        "PROMPT",
        "tsf",
        False,
        "Text label displayed at the start of the console prompt",
        OptionType.STRING,
    ),
    Option(
        "PROMPT_CHAR",
        ">",
        False,
        "Character appended after the prompt label",
        OptionType.STRING,
    ),
    Option(
        "MAX_THREADS",
        "10",
        False,
        "Maximum number of concurrent exploit execution threads",
        OptionType.INTEGER,
    ),
    Option(
        "HISTORY_LENGTH",
        "1000",
        False,
        "Number of console commands retained in the readline history file",
        OptionType.INTEGER,
    ),
    Option(
        "TIMESTAMP_OUTPUT",
        "false",
        False,
        "Prepend an HH:MM:SS timestamp to every console log line",
        OptionType.BOOL,
    ),
    Option(
        "SESSION_TIMEOUT",
        "1800",
        False,
        "Idle seconds before a session is flagged as stale",
        OptionType.INTEGER,
    ),
    Option(
        "WORKSPACE",
        None,
        False,
        "Active workspace name - session files are grouped under session/<workspace>/",
        OptionType.STRING,
    ),
]

DRIVER_ADVANCED_OPTIONS = [
    Option(
        "DisablePayloadHandler",
        "false",
        False,
        "Disable the handler code for the selected payload",
        OptionType.BOOL,
    ),
    Option(
        "EnableContextEncoding",
        "false",
        False,
        "Use transient context when encoding payloads",
        OptionType.BOOL,
    ),
    Option(
        "ExitOnSession",
        "true",
        False,
        "Return from the exploit after a session has been created",
        OptionType.BOOL,
    ),
    Option(
        "ListenerTimeout",
        "0",
        False,
        "The maximum number of seconds to wait for new sessions",
        OptionType.INTEGER,
    ),
    Option(
        "WfsDelay",
        "2",
        False,
        "Additional delay in seconds to wait for a session",
        OptionType.FLOAT,
    ),
]

PAYLOAD_ADVANCED_OPTIONS = [
    # Session comm-test - applies to any payload that opens a shell session.
    Option(
        "SessionCommunicationTimeout",
        "10",
        False,
        ("Seconds to wait for the shell comm-test echo response after a session is opened. Set to 0 to skip the comm test entirely."),
        OptionType.FLOAT,
    ),
    Option(
        "SessionRetryTotal",
        "1",
        False,
        ("Total number of comm-test retry attempts before the session is declared invalid."),
        OptionType.INTEGER,
    ),
    Option(
        "SessionRetryWait",
        "5",
        False,
        "Seconds to wait between comm-test retry attempts.",
        OptionType.FLOAT,
    ),
]

REVERSE_TCP_ADVANCED_OPTIONS = [
    Option(
        "ReverseAllowProxy",
        "false",
        False,
        "Allow reverse TCP even when a proxy is configured in the environment",
        OptionType.BOOL,
    ),
    Option(
        "ReverseListenerBindAddress",
        None,
        False,
        "Specific IP address to bind to on the local system (overrides LHOST)",
        OptionType.ADDRESS,
    ),
    Option(
        "ReverseListenerBindPort",
        None,
        False,
        "Port to bind to on the local system if different from LPORT",
        OptionType.PORT,
    ),
    Option(
        "ReverseListenerComm",
        None,
        False,
        ("Communication channel for the listener - an IP acts as a bind-address override; an interface name (e.g. eth0) requires OS-level routing."),
        OptionType.STRING,
    ),
    Option(
        "ReverseListenerThreaded",
        "false",
        False,
        "Accept every inbound connection in a separate thread (experimental)",
        OptionType.BOOL,
    ),
]

STAGER_ADVANCED_OPTIONS = [
    Option(
        "StagerRetryCount",
        "10",
        False,
        "Number of times the stager retries if the first connect fails",
        OptionType.INTEGER,
    ),
    Option(
        "StagerRetryWait",
        "5",
        False,
        "Seconds to wait between stager reconnect attempts",
        OptionType.INTEGER,
    ),
]

PAYLOAD_EVASION_OPTIONS = [
    # Stage encoding - encode the stage in transit to evade IDS signatures.
    Option(
        "EnableStageEncoding",
        "false",
        False,
        (
            "Encode the stage payload before sending. When true the stage is "
            "run through the encoder selected by StageEncoder (or auto-selected "
            "when StageEncoder is blank)."
        ),
        OptionType.BOOL,
    ),
    Option(
        "StageEncoder",
        None,
        False,
        ("Encoder to use when EnableStageEncoding is true. Leave blank to auto-select the highest-ranked compatible encoder."),
        OptionType.STRING,
    ),
    Option(
        "StageEncoderSavedRegisters",
        None,
        False,
        ("Comma-separated list of registers the stage encoder must preserve (e.g. 'rbx,r12'). Passed to the encoder as a hint."),
        OptionType.STRING,
    ),
]

POST_MODULE_OPTIONS = [
    Option(
        "SESSION",
        None,
        True,
        "Session ID to run this module against",
        OptionType.STRING,
    ),
]
