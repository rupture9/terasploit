from collections.abc import Sequence

from terasploit.console.helpers import to_path
from terasploit.ui import tables as tbl
from terasploit.ui.printf import (
    BOLD,
    CYAN,
    GRAY,
    GREEN,
    RED,
    RESET,
    YELLOW,
    error,
    print_line,
    section,
    warning,
)


class ModulesCommands:
    """Handle modules console commands."""

    # Each entry is (label, attribute). attribute=None is a sentinel meaning
    # "print the resolved module path instead of a TerasploitModule attribute".
    META_FIELDS: Sequence = [
        ("Name", "NAME"),
        ("Module", None),
        ("Platform", "PLATFORM"),
        ("Arch", "ARCH"),
        ("Rank", "RANK"),
        ("Disclosure Date", "DISCLOSURE_DATE"),
        ("Description", "DESCRIPTION"),
        ("Author", "AUTHOR"),
        ("License", "LICENSE"),
        ("References", "REFERENCES"),
    ]

    def __init__(self, console) -> None:
        self.console = console

    def cmd_search(self, args):
        """Search the module index and display results in a table."""
        if not args:
            warning("Usage: search <query> [more words...]")
            return

        query = " ".join(args)
        results = self.console.module_registry.search_registered_modules(query, fuzzy=len(args) > 1)
        if not results:
            warning(f"No modules matching '{query}'.")
            return

        section(f'Search results for "{query}"')
        tbl.modules_table(results)

    def cmd_info(self, args):
        """Display registered metadata or metadata for the active module."""
        if args:
            name = args[0].replace("/", ".")
            record = self.console.module_registry.get_registered_module(name)
            if record is None:
                error(f"Module not found in metadata database: {args[0]!r}")
                return
            if record.get("parse_error"):
                error(f"Unable to read metadata for module {args[0]!r}: {record['parse_error']}")
                return

            self._print_metadata(name, record.get("metadata", {}))
            return

        entry = self.console.module_storage.module()
        if entry is None:
            warning("No module loaded.  Run 'info <module>' or load one first.")
            return

        name = entry.name
        record = self.console.module_registry.get_registered_module(name)
        if record is not None and not record.get("parse_error"):
            self._print_metadata(name, record.get("metadata", {}))
            return

        # Keep the loaded-module fallback for metadata unavailable in the registry.
        self._print_metadata(name, type(entry.module))

    def _print_metadata(self, name, source):
        """Print module metadata from a database record or loaded class."""
        section(f"Module information: {to_path(name)}")

        for label, attribute in self.META_FIELDS:
            if attribute is None:
                print_line(f"   {BOLD}{label}:{RESET} {to_path(name)}")
                continue
            if isinstance(source, dict):
                value = source.get(attribute)
                if attribute == "RANK":
                    value = source.get("RANK_LABEL", value)
            else:
                value = getattr(source, attribute, None)
            if value is None or value == "":
                continue
            if isinstance(value, (list, tuple)):
                if value:
                    print_line(f"   {BOLD}{label}:{RESET}")
                    for item in value:
                        print_line(f"      {item}")
            else:
                if attribute == "RANK":
                    value = self._format_rank(value)
                print_line(f"   {BOLD}{label}:{RESET} {value}")

    @staticmethod
    def _format_rank(rank):
        """Return a rank label with its severity color."""
        rank = str(rank).lower()
        colors = {
            "excellent": GREEN,
            "great": GREEN,
            "high": CYAN,
            "normal": YELLOW,
            "low": RED,
            "manual": GRAY,
            "unknown": GRAY,
        }
        color = colors.get(rank, GRAY)
        return f"{color}{rank}{RESET}"
