from extension.shell.base import BaseShell
from extension.shell.generic import GenericShell
from extension.shell.http import HttpShell
from extension.shell.mysql import MySQLConsole
from extension.shell.quasarix import QuasarixShell
from extension.shell.unix import UnixShell
from extension.shell.windows import WindowsShell


def is_http_transport(session):
    """Check whether the session uses an HTTP transport."""
    metadata = getattr(session.transport, "metadata", None)
    if metadata is None:
        return False
    if callable(metadata):
        metadata = metadata()

    return isinstance(metadata, dict) and metadata.get("type") == "http"


def is_mysql_transport(session):
    """Check whether the session uses an MySQL transport."""
    metadata = getattr(session.transport, "metadata", None)
    if metadata is None:
        return False
    if callable(metadata):
        metadata = metadata()

    return isinstance(metadata, dict) and metadata.get("type") == "mysql"


def is_quasarix_transport(session):
    """Check whether the session uses an Quasarix transport."""
    metadata = getattr(session.transport, "metadata", None)
    if metadata is None:
        return False
    if callable(metadata):
        metadata = metadata()

    return isinstance(metadata, dict) and metadata.get("type") == "quasarix"


def select_shell(session, platform=None, session_registry_fn=None, loot_manager=None):
    """Return the shell implementation appropriate for the session transport."""
    if is_http_transport(session):
        return HttpShell(
            session=session,
            session_registry_fn=session_registry_fn,
            loot_manager=loot_manager,
        )
    if is_mysql_transport(session):
        return MySQLConsole(
            session=session,
            session_registry_fn=session_registry_fn,
        )
    if is_quasarix_transport(session):
        return QuasarixShell(
            session=session,
            session_registry_fn=session_registry_fn,
        )

    platform_key = (platform or getattr(session, "platform", None) or "").lower().strip()
    shell_map = {
        "unix": UnixShell,
        "linux": UnixShell,
        "bsd": UnixShell,
        "macos": UnixShell,
        "darwin": UnixShell,
        "windows": WindowsShell,
        "win": WindowsShell,
        "win32": WindowsShell,
        "win64": WindowsShell,
    }
    shell_cls = shell_map.get(platform_key, GenericShell)

    return shell_cls(
        session=session,
        session_registry_fn=session_registry_fn,
        loot_manager=loot_manager,
    )


def __getattr__(name):
    """Load TCP shell classes only when callers explicitly request them."""
    if name == "BaseShell":
        return BaseShell
    if name == "GenericShell":
        return GenericShell
    if name == "UnixShell":
        return UnixShell
    if name == "WindowsShell":
        return WindowsShell

    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
