from contextlib import contextmanager

from terasploit.ui.printf import error


@contextmanager
def suppress_error(*exceptions, showmsg=True):
    """Suppress exceptions and expose their messages."""
    try:
        yield
    except exceptions as exc:
        if not showmsg:
            return
        error(f"Error: {exc}")
