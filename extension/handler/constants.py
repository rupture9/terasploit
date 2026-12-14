from extension.handler import (
    bind_tcp,
    find_shell,
    http_shell,
    quasarix_reverse,
    reverse_tcp,
)


#: Handler type reverse tcp.
HANDLER_REVERSE = "reverse"

#: Handler type bind tcp.
HANDLER_BIND = "bind"

#: Handler type find shell.
HANDLER_FIND = "find"

#: Handler type http shell.
HANDLER_HTTP = "http"

#: Handler type quasarix shell.
HANDLER_QUASARIX_REVERSE = "quasarix_reverse"


class Handler:
    """Namespace of handler classes for use in payload modules."""

    #: Reverse TCP — target connects back to the framework listener.
    ReverseTCP = reverse_tcp.ReverseTcpHandler

    #: Bind TCP — framework connects out to a listener on the target.
    BindTCP = bind_tcp.BindTcpHandler

    #: Find Shell — exploit produces the socket; framework only verifies it.
    FindShell = find_shell.FindShellHandler

    #: Http Shell - connects to target host via http connection
    HttpShell = http_shell.HttpShellHandler

    #: Quasarix Reverse TCP — target connects back to the framework listener.
    QuasarixReverseTCP = quasarix_reverse.QuasarixReverseHandler

    def __new__(cls):
        raise TypeError(
            f"{cls.__name__} is a namespace and cannot be instantiated. Use Handler.ReverseTCP, Handler.BindTCP, or Handler.FindShell directly."
        )

    def __repr__(self) -> str:
        """Return a generic string representation of the instance."""
        return f"<{type(self).__name__} object at {hex(id(self))}>"
