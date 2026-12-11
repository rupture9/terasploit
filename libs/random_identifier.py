import random
import string


_LOWER_ALPHA = string.ascii_lowercase
_ALPHA = string.ascii_letters
_ALPHANUM = string.ascii_letters + string.digits
_ALPHANUM_UNDERSCORE = _ALPHANUM + "_"

DEFAULT_OPTS: dict = {
    "min_length": 3,
    "max_length": 12,
    "char_set": _ALPHANUM_UNDERSCORE,
    "first_char_set": _LOWER_ALPHA,
    "forbidden": [],
    "prefix": "",
}

PYTHON_OPTS: dict = {
    **DEFAULT_OPTS,
    "forbidden": [
        # Keywords and soft keywords (Python 3.9+)
        "False",
        "None",
        "True",
        "and",
        "as",
        "assert",
        "async",
        "await",
        "break",
        "case",
        "class",
        "continue",
        "def",
        "del",
        "elif",
        "else",
        "except",
        "exec",
        "finally",
        "for",
        "from",
        "global",
        "if",
        "import",
        "in",
        "is",
        "lambda",
        "match",
        "nonlocal",
        "not",
        "or",
        "pass",
        "raise",
        "return",
        "try",
        "type",
        "while",
        "with",
        "yield",
        # Builtins
        "abs",
        "aiter",
        "all",
        "anext",
        "any",
        "ascii",
        "bin",
        "bool",
        "breakpoint",
        "bytearray",
        "bytes",
        "callable",
        "chr",
        "classmethod",
        "compile",
        "complex",
        "copyright",
        "credits",
        "delattr",
        "dict",
        "dir",
        "divmod",
        "enumerate",
        "eval",
        "exec",
        "exit",
        "filter",
        "float",
        "format",
        "frozenset",
        "getattr",
        "globals",
        "hasattr",
        "hash",
        "help",
        "hex",
        "id",
        "input",
        "int",
        "isinstance",
        "issubclass",
        "iter",
        "len",
        "license",
        "list",
        "locals",
        "map",
        "max",
        "memoryview",
        "min",
        "next",
        "object",
        "oct",
        "open",
        "ord",
        "pow",
        "print",
        "property",
        "quit",
        "range",
        "repr",
        "reversed",
        "round",
        "set",
        "setattr",
        "slice",
        "sorted",
        "staticmethod",
        "str",
        "sum",
        "super",
        "tuple",
        "vars",
        "zip",
        # Exception types
        "ArithmeticError",
        "AssertionError",
        "AttributeError",
        "BaseException",
        "BaseExceptionGroup",
        "BlockingIOError",
        "BrokenPipeError",
        "BufferError",
        "BytesWarning",
        "ChildProcessError",
        "ConnectionAbortedError",
        "ConnectionError",
        "ConnectionRefusedError",
        "ConnectionResetError",
        "DeprecationWarning",
        "EOFError",
        "Ellipsis",
        "EncodingWarning",
        "EnvironmentError",
        "Exception",
        "ExceptionGroup",
        "FileExistsError",
        "FileNotFoundError",
        "FloatingPointError",
        "FutureWarning",
        "GeneratorExit",
        "IOError",
        "ImportError",
        "ImportWarning",
        "IndentationError",
        "IndexError",
        "InterruptedError",
        "IsADirectoryError",
        "KeyError",
        "KeyboardInterrupt",
        "LookupError",
        "MemoryError",
        "ModuleNotFoundError",
        "NameError",
        "NotADirectoryError",
        "NotImplemented",
        "NotImplementedError",
        "OSError",
        "OverflowError",
        "PendingDeprecationWarning",
        "PermissionError",
        "ProcessLookupError",
        "RecursionError",
        "ReferenceError",
        "ResourceWarning",
        "RuntimeError",
        "RuntimeWarning",
        "StopAsyncIteration",
        "StopIteration",
        "SyntaxError",
        "SyntaxWarning",
        "SystemError",
        "SystemExit",
        "TabError",
        "TimeoutError",
        "TypeError",
        "UnboundLocalError",
        "UnicodeDecodeError",
        "UnicodeEncodeError",
        "UnicodeError",
        "UnicodeTranslateError",
        "UnicodeWarning",
        "UserWarning",
        "ValueError",
        "Warning",
        "ZeroDivisionError",
        # Python 2 compat words Rex includes
        "StandardError",
        "basestring",
        "cmp",
        "coerce",
        "execfile",
        "file",
        "intern",
        "long",
        "raw_input",
        "reduce",
        "reload",
        "unichr",
        "unicode",
        "xrange",
    ],
}

# PHP variable names include the $ prefix, so forbidden entries also carry it.
# first_char_set includes '_' because PHP vars may start with underscore.
PHP_OPTS: dict = {
    **DEFAULT_OPTS,
    "prefix": "$",
    "first_char_set": _ALPHA + "_",
    "forbidden": [
        # Superglobals and magic variables (with $ prefix as they appear)
        "$GLOBALS",
        "$_SERVER",
        "$_GET",
        "$_POST",
        "$_FILES",
        "$_REQUEST",
        "$_SESSION",
        "$_ENV",
        "$_COOKIE",
        "$HTTP_GET_VARS",
        "$HTTP_POST_VARS",
        "$HTTP_COOKIE_VARS",
        "$HTTP_SERVER_VARS",
        "$HTTP_ENV_VARS",
        "$HTTP_SESSION_VARS",
        "$HTTP_POST_FILES",
        "$HTTP_RAW_POST_DATA",
        "$php_errormsg",
        "$http_response_header",
        "$argc",
        "$argv",
        "$this",
    ],
}

# Registry of supported languages — extend here to add new languages.
LANGUAGE_OPTS: dict[str, dict] = {
    "default": DEFAULT_OPTS,
    "python": PYTHON_OPTS,
    "php": PHP_OPTS,
}


class RandomIdentifierGenerator:
    """Produces unique random identifiers that are valid for a target language."""

    class ExhaustedSpaceError(Exception):
        """Raised when the generator cannot produce any more unique identifiers."""

    def __init__(self, language: str = "default", **overrides) -> None:
        if language not in LANGUAGE_OPTS:
            supported = list(LANGUAGE_OPTS.keys())
            raise ValueError(f"Language '{language}' is not supported. Expected one of: {supported}")

        self._opts: dict = {**LANGUAGE_OPTS[language], **overrides}

        min_len = self._opts["min_length"]
        max_len = self._opts["max_length"]
        if min_len < 1 or max_len < 1 or max_len < min_len:
            raise ValueError("Invalid length options.")

        # name → generated value
        self._value_by_name: dict[str, str] = {}
        # generated value → name  (for O(1) uniqueness checks)
        self._name_by_value: dict[str, str] = {}

        # Conservative upper bound on shortest-length permutations.
        # Mirrors Rex's calculation: 26 * (char_set_size ** (min_length - 1))
        first_size = len(self._opts["first_char_set"])
        char_size = len(self._opts["char_set"])
        self._max_permutations: int = first_size * (char_size ** (min_len - 1))

    def generate(self, length: int | None = None) -> str:
        """Generate a single unique random identifier without storing it."""
        if length is not None and length < 1:
            raise ValueError("length must be a positive integer.")
        if len(self._value_by_name) >= self._max_permutations:
            raise RandomIdentifierGenerator.ExhaustedSpaceError("Identifier space exhausted.")

        opts = self._opts
        min_len = opts["min_length"]
        max_len = opts["max_length"]
        prefix = opts["prefix"]
        first_char_set = opts["first_char_set"]
        char_set = opts["char_set"]

        chosen_len = length if length is not None else random.randint(min_len, max_len)

        while True:
            first = random.choice(first_char_set)
            rest = "".join(random.choices(char_set, k=chosen_len - 1))
            ident = prefix + first + rest

            if ident not in self._name_by_value and not self.forbid_id(ident):
                return ident

    def get(self, name: str, length: int | None = None) -> str:
        """Return the identifier for name, generating and storing one if needed."""
        if name in self._value_by_name:
            return self._value_by_name[name]

        value = self.generate(length)
        self._value_by_name[name] = value
        self._name_by_value[value] = name
        return value

    def store(self, name: str, value: str) -> None:
        """Manually register a name→value pair with collision detection."""
        existing_name = self._name_by_value.get(value)

        if existing_name == name:
            # Already registered with the same name — nothing to do.
            return
        if existing_name is not None:
            raise RuntimeError(f"Value '{value}' is already registered under name '{existing_name}'.")

        self._value_by_name[name] = value
        self._name_by_value[value] = name

    def forbid_id(self, ident: str) -> bool:
        """Return True if ident is in the forbidden list (case-insensitive)."""
        lower = ident.lower()
        return any(f.lower() == lower for f in self._opts["forbidden"])

    def to_dict(self) -> dict[str, str]:
        """Return a copy of the current name→value mapping."""
        return dict(self._value_by_name)

    def __getitem__(self, name: str) -> str:
        """Support rig['func'] syntax, mirroring Rex's vars[:func]."""
        return self.get(name)

    def __contains__(self, name: str) -> bool:
        """Support 'name' in rig checks."""
        return name in self._value_by_name

    def __repr__(self) -> str:
        lang = next(
            (k for k, v in LANGUAGE_OPTS.items() if v is self._opts),
            "custom",
        )
        return f"RandomIdentifierGenerator(language={lang!r}, identifiers={len(self._value_by_name)})"
