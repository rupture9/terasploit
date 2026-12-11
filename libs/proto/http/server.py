from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from ssl import PROTOCOL_TLS_SERVER, SSLContext
from threading import Thread

from terasploit.ui.printf import info


class HTTPServer:
    """Manage a background HTTP/HTTPS file server."""

    HTTPS_PORTS = (443, 8443)

    def __init__(
        self,
        host="",
        port=8080,
        directory=".",
        certfile=None,
        keyfile=None,
        https=None,
    ):
        """Initialize the HTTP server."""
        self.protocol = "https" if https is True or (https is None and port in self.HTTPS_PORTS) else "http"

        if self.protocol == "https":
            if not certfile or not keyfile:
                raise ValueError("HTTPS requires a certificate and private key.")

            context = SSLContext(PROTOCOL_TLS_SERVER)
            context.load_cert_chain(
                certfile=str(Path(certfile).resolve()),
                keyfile=str(Path(keyfile).resolve()),
            )
        else:
            context = None

        handler = partial(
            SimpleHTTPRequestHandler,
            directory=str(Path(directory).resolve()),
        )

        self.server = ThreadingHTTPServer((host, port), handler)

        if context:
            self.server.socket = context.wrap_socket(
                self.server.socket,
                server_side=True,
            )

        self.thread = None

    @property
    def is_running(self):
        """Return whether the server is running."""
        return self.thread is not None and self.thread.is_alive()

    @property
    def address(self):
        """Return the server bind address."""
        return self.server.server_address

    @property
    def url(self):
        """Return the server URL."""
        host, port = self.address[:2]
        host = host or "0.0.0.0"
        return f"{self.protocol}://{host}:{port}"

    def start(self):
        """Start the server in a background thread."""
        if self.is_running:
            return self

        info(f"Starting HTTP server on {self.address[0]}:{self.address[1]}...")
        self.thread = Thread(
            target=self.server.serve_forever,
            name="http-server",
            daemon=True,
        )
        self.thread.start()
        return self

    def stop(self):
        """Stop the server and release its socket."""
        if not self.thread:
            raise RuntimeError("HTTP server is not running")
        if self.is_running:
            self.server.shutdown()
            self.thread.join()

        self.server.server_close()
        self.thread = None

        info(f"HTTP server on {self.address[0]}:{self.address[1]} stopped.")
