from pathlib import Path

from terasploit.metadata import VERSION
from terasploit.ui.printf import (
    RED,
    RESET,
    REVERSE,
    YELLOW,
    blank_line,
    key_value,
    print_line,
)


CATEGORIES = ("exploit", "auxiliary", "payload", "encoder", "post")
BANNER = f"""{RED}
  _______                              __       __ __
 |       .-----.----.---.-.-----.-----|  .-----|__|  |_
 |.|   | |  -__|   _|  _  |__ --|  _  |  |  _  |  |   _|  |{REVERSE}{YELLOW}v{VERSION}{RESET}{RED}|
 `-|.  |-|_____|__| |___._|_____|   __|__|_____|__|____|
   |:  |                        |__|
   |::.|
   `---'{RESET} Exploitation framework for red team operations
"""


def count_artifacts(directory: str = "session", ext: str = "*.json") -> int:
    """Count stored artifacts from a specified directory."""
    artifact_dir = Path(__file__).resolve().parents[2] / "data" / directory
    if not artifact_dir.is_dir():
        return 0
    return sum(1 for f in artifact_dir.rglob(ext) if f.is_file())


def format_count(count: int, label: str) -> str:
    """Format count and label into one string."""
    return f"{count} {label}"


def display_banner(module_list: list[str] | tuple[str, ...], silent: bool = False) -> None:
    """Display terasploit framework banner."""
    if silent:
        return

    counts = {category: 0 for category in CATEGORIES}
    for name in module_list:
        category = next(
            (item for item in CATEGORIES if name == item or name.startswith(f"{item}.")),
            None,
        )
        if category is not None:
            counts[category] += 1

    module_count = ", ".join(format_count(counts[category], category) for category in CATEGORIES)

    loot_count = count_artifacts(directory="loot", ext="*")
    session_count = count_artifacts(directory="session", ext="*.json")
    artifact_count = f"{format_count(loot_count, 'loot')}, {format_count(session_count, 'session records')}"

    print_line(BANNER)
    blank_line()
    key_value(" Modules", module_count, width=11)
    key_value(" Artifacts", artifact_count, width=11)
    blank_line()
