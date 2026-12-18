class TerasploitError(Exception):
    """Base exception for all Terasploit Framework errors."""

    def __init__(self, message: str):
        # Example: raise TerasploitError("Framework initialization failed")
        super().__init__(message)


class TerasploitShellError(Exception):
    """Raised when a general failure in terasploit shell ocTerasploitErrorcurs."""

    # Example:
    # raise TerasploitShellError("Unable to initialize interactive shell")


class TeraxError(Exception):
    """Base class for all Terax errors."""

    def __init__(self, message: str):
        # Example: raise TeraxError("Payload generation failed")
        super().__init__(message)


class WorkerThreadError(TerasploitError):
    """Raised when an error occurs during the main worker thread's execution."""

    # Example:
    # raise WorkerThreadError("Worker thread terminated unexpectedly")


class DatastoreAccessError(TerasploitError):
    """Raised when a general failure when accessing the datastore occured."""

    # Example:
    # raise DatastoreAccessError("Failed to retrieve module options")


class ModuleInspectionError(TerasploitError):
    """Raised when a module cannot be inspected or its metadata is missing."""

    # Example:
    # raise ModuleInspectionError("Module metadata is missing")


class ModuleInitializationError(TerasploitError):
    """Raised when a module fails to initialize."""

    # Example:
    # raise ModuleInitializationError("Failed to initialize exploit module")


class ShellExecError(TerasploitError):
    """Raised when shell command execution fails."""

    # Example:
    # raise ShellExecError("Unable to execute system command")


class ExploitCleanupError(TerasploitError):
    """Raised when an error occurs during exploit cleanup."""

    # Example:
    # raise ExploitCleanupError("Failed to close target connection")


class ExploitKillHandler(TerasploitError):
    """Raised when an exploit is done but no session is supposed to start."""

    # Example:
    # raise ExploitKillHandler("Exploit completed without creating a session")


class ValidationError(TerasploitError):
    """Raised when validation fails."""

    # Example:
    # raise ValidationError("RHOSTS must contain a valid IP address")


class UrlParseError(TerasploitError):
    """Raised when a URL cannot be parsed."""

    # Example:
    # raise UrlParseError("Invalid target URL: missing scheme")


class EncoderError(TerasploitError):
    """Raised when error occured in encoder's methods."""

    # Example:
    # raise EncoderError("Payload encoding failed")


class ExploitError(TerasploitError):
    """Raised when error occured in exploit's methods."""

    # Example:
    # raise ExploitError("Exploit execution failed")


class TeraxGenerationError(TeraxError):
    """Raised when payload generation fails."""

    # Example:
    # raise TeraxGenerationError("Unsupported payload architecture")


class GraphMLError(TerasploitError):
    """Base error class for all GraphML parsing exceptions."""

    # Example:
    # raise GraphMLError("Unable to process GraphML document")


class ParserError(GraphMLError):
    """Raised when structural or hierarchical XML parsing issues occur."""

    # Example:
    # raise ParserError("Unexpected element nesting in GraphML document")


class HttpClientError(TerasploitError):
    """Transport-level failure."""

    # Example:
    # raise HttpClientError("HTTP connection to target timed out")
