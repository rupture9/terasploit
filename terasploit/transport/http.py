import base64

from libs.proto.http.client import HttpClient, HttpParam


class HTTPTransport:
    """Manage HTTP request-response communication."""

    def __init__(
        self,
        client: HttpClient,
        host: str,
        port: int,
        uri: str = "/",
        post_param: str = "cmd",
        use_ssl: bool = False,
        handler: str = "http",
    ):
        self.client = client
        self.host = host
        self.port = int(port)
        self.uri = uri
        self.post_param = post_param
        self.use_ssl = use_ssl
        self.handler = handler
        self._closed = False

    @classmethod
    def connect(
        cls,
        host: str,
        port: int,
        use_ssl: bool = False,
        ssl_version: str | None = None,
        timeout: int = 20,
        uri: str = "/",
        post_param: str = "cmd",
        handler: str = "http",
        proxies: str | None = None,
    ):
        """Create an HTTP transport using the framework HTTP client."""
        param = HttpParam(
            rhost=(host, int(port)),
            ssl_info=(use_ssl, ssl_version),
            timeout=int(timeout),
            proxies=proxies,
        )
        client = HttpClient(param)
        return cls(
            client=client,
            host=host,
            port=port,
            uri=uri,
            post_param=post_param,
            use_ssl=use_ssl,
            handler=handler,
        )

    def request(
        self,
        method: str = "POST",
        uri: str | None = None,
        data: str | bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: int | None = None,
    ):
        """Send an HTTP request and return its response."""
        if self._closed:
            raise RuntimeError("HTTP transport is closed.")
        if isinstance(data, bytes):
            data = data.decode("latin-1")

        method = method.upper()
        options = {
            "method": method,
            "uri": uri or self.uri,
            "headers": headers or {},
        }
        if method == "POST":
            options["vars_post"] = {self.post_param: "" if data is None else data}
        elif method == "GET" and data is not None:
            options["vars_get"] = {self.post_param: data}

        request = self.client.request_cgi(options)
        return self.client.send_recv(request, timeout=timeout)

    @property
    def addr(self) -> tuple[str, int]:
        """Return the remote HTTP endpoint."""
        return self.host, self.port

    @property
    def is_open(self) -> bool:
        """Return whether the underlying HTTP connection is open."""
        return not self._closed and self.client.conn is not None

    @property
    def metadata(self) -> dict:
        """Return serializable transport metadata."""
        return {
            "type": "http",
            "handler": self.handler,
            "endpoint": {
                "scheme": "https" if self.use_ssl else "http",
                "host": self.host,
                "port": self.port,
            },
            "uri": self.uri,
            "post_param": self.post_param,
        }

    def send_stage(self, data: bytes) -> None:
        """Deliver stage bytes to the stager via the stage POST parameter."""
        if self._closed:
            raise RuntimeError("HTTP transport is closed.")
        encoded = base64.b64encode(data).decode("ascii")
        options = {
            "method": "POST",
            "uri": self.uri,
            "headers": {},
            "vars_post": {"stage": encoded},
        }
        request = self.client.request_cgi(options)
        self.client.send_recv(request)

    def close(self) -> None:
        """Close the HTTP client connection."""
        if self._closed:
            return

        self.client.close()
        self._closed = True
