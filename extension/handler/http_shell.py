import dataclasses
from typing import Any

from libs.proto.http.client import HttpClient, HttpParam
from terasploit.transport.http import HTTPTransport


VERIFY_TIMEOUT: int = 5
HANDLER_TYPE: str = "http"


@dataclasses.dataclass
class _RawConnection:
    conn: Any
    addr: tuple[str, int]


class HttpShellHandler:
    """Connect to a host target through an HTTP webshell endpoint."""

    HANDLER_TYPE = HANDLER_TYPE

    def __init__(
        self,
        rhost,
        rport,
        ssl,
        sslversion,
        timeout,
        proxies,
        uri,
        webshell: str,
        post_param: str,
        exploit_ctx,
        shell_method,
    ) -> None:
        self.rhost = rhost
        self.rport = int(rport)
        self.ssl = ssl
        self.sslversion = sslversion
        self.timeout = timeout
        self.proxies = proxies
        self.uri = uri
        self.webshell = webshell
        self.post_param = post_param

        self._error = None
        self.exploit_ctx = exploit_ctx
        self.shell_method = shell_method

    @classmethod
    def from_datastore(cls, datastore, _timeout, opts):
        """Construct from framework datastore values."""
        opts = opts or {}
        return cls(
            rhost=datastore.get_value("RHOST"),
            rport=datastore.get_value("RPORT"),
            ssl=datastore.get_value("SSL"),
            sslversion=datastore.get_value("SSLVersion") or "TLSv1_2",
            timeout=datastore.get_value("TIMEOUT") or 10.0,
            proxies=datastore.get_value("PROXIES"),
            uri=datastore.get_value("SHELL_URI"),
            webshell=datastore.get_value("WEBSHELL"),
            post_param=datastore.get_value("SHELL_PARAM") or "cmd",
            exploit_ctx=opts.get("exploit_ctx"),
            shell_method=datastore.get_value("SHELL_METHOD"),
        )

    def start(self):
        """No-op because this handler connects to the configured HTTP endpoint."""

    def wait(self, _):
        """Verify the webshell endpoint and return its HTTP transport."""
        http = None
        try:
            params = HttpParam(
                rhost=(self.rhost, self.rport),
                ssl_info=(self.ssl, self.sslversion),
                timeout=self.timeout,
                proxies=self.proxies,
            )

            # Connect to the target
            http = HttpClient(params)
            http.connect(20)

            # Craft the uri
            uri = self.normalize_uri(self.uri if self.uri != "/" else "", self.webshell)

            request = http.request_cgi({"uri": uri, "method": "POST"})
            response = http.send_recv(request, VERIFY_TIMEOUT)
            if response is None:
                self._error = "Attempt to access web shell did not return any response."
                self.exploit_ctx.error(self._error)
                http.close()
                return None
            if response.status_code != 200:
                self._error = f"Accessing web shell error: response - {response.status_code}"
                self.exploit_ctx.error(self._error)
                http.close()
                return None

            return HTTPTransport(
                client=http,
                host=self.rhost,
                port=self.rport,
                uri=uri,
                post_param=self.post_param,
                use_ssl=bool(self.ssl),
                handler=self.HANDLER_TYPE,
            )
        except Exception as exc:
            self._error = str(exc)
            if http is not None:
                http.close()
            self.exploit_ctx.error(f"HTTP handler connection failed: {exc}")
            return None

    def stop(self):
        """No-op because this handler does not own a listening socket."""

    def get_error(self) -> str | None:
        """Return the last connection error, if any."""
        return self._error

    @staticmethod
    def normalize_uri(*parts: str) -> str:
        """Join path parts, collapse duplicate slashes, and ensure a leading slash."""
        joined = "/".join(str(part).strip("/") for part in parts if part)
        joined = "/" + joined if joined else "/"
        return joined
