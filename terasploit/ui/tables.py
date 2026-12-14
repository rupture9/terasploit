import dataclasses
import textwrap
from dataclasses import field
from typing import Any

from terasploit.ui.printf import (
    CYAN,
    GRAY,
    GREEN,
    RED,
    RESET,
    YELLOW,
    print_line,
    warning,
)


@dataclasses.dataclass
class Constants:
    """Holds the constant variable of tables."""

    # Default maximum width used when wrapping long description text
    default_desc_wrap: int = 80

    # Default maximum width for the Current Setting column.
    # Set wider than DESC_WRAP so paths, URIs, and comma-separated lists
    # get reasonable room before wrapping.
    default_val_wrap: int = 16

    # Extra spacing added around table column content for readability
    table_padding: int = 3

    # String used to separate rendered table columns
    col_sep: str = "  "

    # This is annotated as Any because annotating this with `object` would
    # give us an error. What's actually stored in here came from
    # terasploit.utils.path - class ModuleIndex. We don't want to import
    # ModuleIndex here to avoid the risks of circular imports.
    module_index: Any = None
    module_registry: Any = None


def set_module_index(index):
    """Register the active ModuleIndex for module file resolution."""
    Constants.module_index = index


def set_module_registry(registry):
    """Register the persistent module catalog for metadata lookups."""
    Constants.module_registry = registry


@dataclasses.dataclass
class TableSchema:
    """Layout specification for a terminal table column set."""

    headers: tuple[str, ...]
    min_widths: list[int] = field(default_factory=list)
    wrap_widths: list[int] = field(default_factory=list)
    padding: int = Constants.table_padding

    def __post_init__(self):
        self.headers = tuple(self.headers)
        n_cols = len(self.headers)
        self.min_widths = (list(self.min_widths) + [0] * n_cols)[:n_cols]
        self.wrap_widths = (list(self.wrap_widths) + [0] * n_cols)[:n_cols]


class TableRenderer:
    """Render a list of row tuples using a TableSchema."""

    def __init__(self, schema):
        self._schema = schema

    @property
    def schema(self):
        """Return the active table schema."""
        return self._schema

    def _fmt_cell(self, text, width, is_last=False):
        """Format a single table cell."""
        if is_last:
            return text

        return f"{text:<{width}}"

    def _compute_widths(self, rows):
        """Compute final per-column widths from content, headers, and min widths."""
        schema = self._schema
        widths = list(schema.min_widths)

        n_cols = len(schema.headers)
        for idx in range(n_cols):
            widths[idx] = max(widths[idx], len(schema.headers[idx]))

        for row in rows:
            for idx, cell in enumerate(row):
                if idx >= n_cols:
                    break
                if schema.wrap_widths[idx] == 0:
                    widths[idx] = max(widths[idx], len(str(cell)))

        return widths

    def _wrap_cell(self, text, col_idx):
        """Split *text* into lines for the given column index."""
        wrap_at = self._schema.wrap_widths[col_idx]
        if not wrap_at or len(text) <= wrap_at:
            return [text]

        return textwrap.wrap(text, width=wrap_at) or [""]

    def _render_header(self, widths):
        """Render table header and separator."""
        schema = self._schema
        pad = " " * schema.padding
        n_cols = len(schema.headers)

        header_parts = [
            self._fmt_cell(
                schema.headers[idx],
                widths[idx],
                is_last=idx == n_cols - 1,
            )
            for idx in range(n_cols)
        ]

        sep_parts = [
            self._fmt_cell(
                "-" * len(schema.headers[idx]),
                widths[idx],
                is_last=idx == n_cols - 1,
            )
            for idx in range(n_cols)
        ]

        print_line(pad + Constants.col_sep.join(header_parts))
        print_line(pad + Constants.col_sep.join(sep_parts))

    def _render_row(self, row, widths):
        """Render a single wrapped row."""
        schema = self._schema
        pad = " " * schema.padding
        n_cols = len(schema.headers)

        wrapped = [self._wrap_cell(str(row[idx]) if idx < len(row) else "", idx) for idx in range(n_cols)]

        n_lines = max(len(lines) for lines in wrapped)
        for line_idx in range(n_lines):
            line_parts = []

            for col_idx in range(n_cols):
                col_lines = wrapped[col_idx]
                cell_text = col_lines[line_idx] if line_idx < len(col_lines) else "." if line_idx > 0 else ""
                line_parts.append(self._fmt_cell(cell_text, widths[col_idx], is_last=col_idx == n_cols - 1))

            print_line(pad + Constants.col_sep.join(line_parts))

    def render(self, rows):
        """Print the complete table to the console."""
        widths = self._compute_widths(rows)

        self._render_header(widths)
        for row in rows:
            self._render_row(row, widths)


def render_table(
    headers,
    rows,
    *,
    min_widths=None,
    wrap_widths=None,
    padding=Constants.table_padding,
):
    """Render rows with automatic terminal-aware column wrapping."""
    schema = TableSchema(
        headers=tuple(headers),
        min_widths=min_widths or [],
        wrap_widths=wrap_widths or [],
        padding=padding,
    )
    TableRenderer(schema).render(rows)


def _dottedto_path(dotted):
    """Convert a dotted module name to its slash-separated display form."""
    return dotted.replace(".", "/")


def options_table(section_title, defs, vals):
    """Render a block of configurable options to the terminal."""
    rows = []
    for _key, opt in sorted(defs.items()):
        current = vals.get(_key)
        cur_str = str(current) if current is not None else ""
        req_str = "yes" if opt.required else "no"
        rows.append((opt.name, cur_str, req_str, opt.desc))

    print_line()
    print_line(f"{section_title}:")
    print_line()

    if not rows:
        print_line("   (no options)")
        print_line()
        return

    longest_name = max(len(r[0]) for r in rows)
    schema = TableSchema(
        headers=("Name", "Current Setting", "Required", "Description"),
        min_widths=[longest_name + 2, 16, 8, 20],
        wrap_widths=[0, Constants.default_val_wrap, 0, Constants.default_desc_wrap],
        padding=Constants.table_padding,
    )

    TableRenderer(schema).render(rows)


def current_settings_table(section_title, defs, vals):
    """Render a compact "current settings" view for the active module."""
    rows = []
    for _key, opt in sorted(defs.items()):
        current = vals.get(_key)
        if current is None or str(current).strip() == "":
            continue
        rows.append((opt.name, str(current)))

    print_line()
    print_line(f"{section_title}:")
    print_line()

    if not rows:
        print_line("   (no options are currently set)")
        print_line()
        return

    longest_name = max(len(r[0]) for r in rows)
    longest_val = max(len(r[1]) for r in rows)

    # Only apply value wrapping when a value actually exceeds the wrap width
    # to avoid wrapping short, readable values unnecessarily.
    val_wrap = Constants.default_val_wrap if longest_val > Constants.default_val_wrap else 0
    schema = TableSchema(
        headers=("Name", "Current Setting"),
        min_widths=[longest_name + 2, 16],
        wrap_widths=[0, val_wrap],
        padding=Constants.table_padding,
    )

    TableRenderer(schema).render(rows)


def targets_table(targets, title="Targets"):
    """Render the targets or auxiliary modes declared by the active module."""
    if not targets:
        return

    print_line()
    print_line(f"{title}:")
    print_line()

    w_id = max(len("Id"), max(len(str(t[0])) for t in targets))
    w_name = max(len("Name"), max(len(str(t[1])) for t in targets))

    print_line(f"   {'Id':<{w_id}}  {'Name':<{w_name}}")
    print_line(f"   {'-' * 2:<{w_id}}  {'-' * 4}")

    for tid, tname in targets:
        print_line(f"   {tid!s:<{w_id}}  {tname!s:<{w_name}}")


def _format_module_rank(metadata):
    """Return a normalized, colorized rank label from module metadata."""
    rank = metadata.get("RANK_LABEL") or metadata.get("RANK", "unknown")
    if isinstance(rank, int):
        rank = {
            0: "manual",
            100: "low",
            200: "normal",
            300: "good",
            400: "great",
            500: "excellent",
        }.get(rank, str(rank))
    else:
        rank = getattr(rank, "name", str(rank))

    rank = str(rank).lower()
    colors = {
        "excellent": GREEN,
        "great": GREEN,
        "good": GREEN,
        "high": CYAN,
        "normal": YELLOW,
        "low": RED,
        "manual": GRAY,
        "unknown": GRAY,
    }
    return f"{colors.get(rank, GRAY)}{rank}{RESET}"


def modules_table(modules):
    """Render registered module records without importing their implementations."""
    if not modules:
        warning("No modules found.")
        return

    rows = []
    for item in modules:
        if isinstance(item, str):
            record = (Constants.module_registry.get_registered_module(item) if Constants.module_registry is not None else None) or {
                "fullname": item,
                "metadata": {},
            }
        else:
            record = item

        fullname = record.get("fullname", "")
        metadata = record.get("metadata", {})
        rank = _format_module_rank(metadata)
        module_id = record.get("module_id")
        rows.append((str(module_id) if module_id is not None else "-", _dottedto_path(fullname), rank))

    path_width = max(len(row[1]) for row in rows)
    rank_width = max(len("Rank"), 9)

    schema = TableSchema(
        headers=("#", "Path", "Rank"),
        min_widths=[3, path_width, rank_width],
        # Size the path column to the longest module path; never wrap it.
        wrap_widths=[0, 0, 0],
        padding=3,
    )
    TableRenderer(schema).render(rows)
