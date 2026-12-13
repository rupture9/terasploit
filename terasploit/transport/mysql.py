import contextlib
from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class MySQLTransport:
    """Own an authenticated MySQL client connection and its endpoint metadata."""

    client: Any
    addr: tuple
    handler: str = "mysql"

    def close(self) -> None:
        """Log off and close the underlying MySQL connection."""
        with contextlib.suppress(Exception):
            self.client.close()

    @property
    def sock(self):
        """Expose the underlying socket for generic session tooling."""
        io = getattr(self.client, "io", None)
        return getattr(io, "sock", None)

    @property
    def is_open(self) -> bool:
        """Return whether the underlying socket still appears usable."""
        sock = self.sock
        if sock is None:
            return False
        with contextlib.suppress(OSError):
            return sock.fileno() >= 0
        return False

    @property
    def metadata(self) -> dict[str, Any]:
        """Return transport metadata suitable for session inspection."""
        return {
            "type": "mysql",
            "handler": self.handler,
            "addr": self.addr,
            "server_version": getattr(self.client, "server_version", None),
        }
