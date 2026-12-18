import dataclasses
import datetime
import re
import sys
from typing import IO


# Terminal color constants

# Reset
RESET = "\033[0m"

# Text Attributes / Styles
BOLD = "\033[1m"
DIM = "\033[2m"
ITALIC = "\033[3m"
UNDERLINE = "\033[4m"
BLINK = "\033[5m"
REVERSE = "\033[7m"
HIDDEN = "\033[8m"
STRIKETHROUGH = "\033[9m"

# Standard Foreground Colors
BLACK = "\033[30m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"
WHITE = "\033[37m"

# Bright / High-Intensity Foreground Colors
GRAY = "\033[90m"
BRIGHT_RED = "\033[91m"
BRIGHT_GREEN = "\033[92m"
BRIGHT_YELLOW = "\033[93m"
BRIGHT_BLUE = "\033[94m"
BRIGHT_MAGENTA = "\033[95m"
BRIGHT_CYAN = "\033[96m"
BRIGHT_WHITE = "\033[97m"

# Standard Background Colors
BG_BLACK = "\033[40m"
BG_RED = "\033[41m"
BG_GREEN = "\033[42m"
BG_YELLOW = "\033[43m"
BG_BLUE = "\033[44m"
BG_MAGENTA = "\033[45m"
BG_CYAN = "\033[46m"
BG_WHITE = "\033[47m"

# Bright / High-Intensity Background Colors
BG_GRAY = "\033[100m"
BG_BRIGHT_RED = "\033[101m"
BG_BRIGHT_GREEN = "\033[102m"
BG_BRIGHT_YELLOW = "\033[103m"
BG_BRIGHT_BLUE = "\033[104m"
BG_BRIGHT_MAGENTA = "\033[105m"
BG_BRIGHT_CYAN = "\033[106m"
BG_BRIGHT_WHITE = "\033[107m"


ANSI_PATTERN = re.compile(r"\033\[[0-?]*[ -/]*[@-~]")


@dataclasses.dataclass
class State:
    """Holds the state of the console print function."""

    # When True, debug() calls produce output; otherwise they are no-ops.
    verbosity: bool = False

    # When True, every log line is prefixed with the current wall-clock time.
    timestamp: bool = False

    # File to write the output
    file: IO = sys.stdout


def set_verbose(enabled=True):
    """Toggle debug output on or off."""
    State.verbosity = enabled


def get_verbose():
    """Return True when debug output is currently enabled."""
    return State.verbosity


def set_timestamp(enabled=True):
    """Toggle wall-clock timestamp prefixes on log lines."""
    State.timestamp = enabled


def write(text, flush=False):
    """Write output to the configured stream and optionally to the loot file."""
    State.file.write(text)
    if flush:
        State.file.flush()


def print_line(*args, sep=" ", end="\n", flush=False):
    """Write plain text to the active console stream."""
    text = (sep if sep is not None else " ").join(map(str, args))
    write(text + (end if end is not None else "\n"), flush=flush)


def blank_line():
    """Write one intentional blank line."""
    print_line()


def section(title):
    """Render a consistent section heading with one preceding blank line."""
    blank_line()
    print_line(f"{title}\n")


def key_value(label, value, width=16):
    """Render a consistently aligned label and value pair."""
    print_line(f"{label:<{width}} {value if value not in (None, '') else '-'}")


def log(label, color, *message, sep=" ", end="\n", flush=False):
    """Format and write one consistently aligned status message."""
    prefix = f"{color}{label}{RESET} "
    if State.timestamp:
        now = datetime.datetime.now().strftime("%H:%M:%S")
        prefix = f"[{CYAN}{now}{RESET}] {prefix}"

    write(
        prefix + (sep if sep is not None else " ").join(map(str, message)) + (end if end is not None else "\n"),
        flush=flush,
    )


def info(*message, sep=" ", end="\n", flush=False):
    """Emit an informational message."""
    log("[*]", BOLD + BLUE, *message, sep=sep, end=end, flush=flush)


def success(*message, sep=" ", end="\n", flush=False):
    """Emit a successful operation message."""
    log("[+]", BOLD + GREEN, *message, sep=sep, end=end, flush=flush)


def warning(*message, sep=" ", end="\n", flush=False):
    """Emit a warning message."""
    log("[!]", BOLD + YELLOW, *message, sep=sep, end=end, flush=flush)


def error(*message, sep=" ", end="\n", flush=False):
    """Emit an error message."""
    log("[!]", BOLD + RED, *message, sep=sep, end=end, flush=flush)


def debug(*message, sep=" ", end="\n", flush=False):
    """Emit a debug message when verbosity is enabled."""
    if State.verbosity:
        log("[debug]", CYAN, *message, sep=sep, end=end, flush=flush)
