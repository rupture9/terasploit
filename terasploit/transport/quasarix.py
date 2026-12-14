import contextlib
import socket
from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class QuasarixTransport:
    """Own a connected TCP stream and its endpoint metadata."""

    sock: Any
    addr: tuple
    handler: str = "quasarix_reverse"

    def send(self, data: bytes) -> None:
        """Send all bytes through the TCP stream."""
        self.sock.sendall(data)

    def send_stage(self, data: bytes) -> None:
        """Deliver stage bytes over the TCP stream."""
        self.sock.sendall(data)

    def recv(self, length: int = 4096) -> bytes:
        """Receive up to length bytes from the TCP stream."""
        return self.sock.recv(length)

    def close(self) -> None:
        """Shut down and close the TCP stream."""
        with contextlib.suppress(OSError):
            self.sock.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            self.sock.close()

    @property
    def is_open(self) -> bool:
        """Return whether the transport still has a socket reference."""
        return self.sock is not None and self.sock.fileno() >= 0

    @property
    def metadata(self) -> dict[str, Any]:
        """Return transport metadata suitable for session inspection."""
        return {
            "type": "quasarix",
            "handler": self.handler,
            "addr": self.addr,
        }
