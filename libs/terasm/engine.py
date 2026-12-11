# engine.py - Internal ctypes bridge to libkeystone.so.
#
# terasm uses an architecture-specific libkeystone.so from its native directory.
# This module is internal infrastructure; import from terasm.assembler or
# terasm.cpu instead.

import contextlib
import inspect
import struct
import sys
from ctypes import (
    CFUNCTYPE,
    POINTER,
    byref,
    c_bool,
    c_char_p,
    c_int,
    c_size_t,
    c_ubyte,
    c_uint,
    c_uint64,
    c_void_p,
    cdll,
)
from os.path import exists, join, split
from platform import machine, system

from libs.terasm.assembler import TerasmError
from libs.terasm.terasm_const import TA_ERR_OK


# Shared library discovery
if not hasattr(sys.modules[__name__], "__file__"):
    # This fallback is only used to locate the bundled native directory.
    __file__ = inspect.getfile(inspect.currentframe())  # pyright: ignore

this_dir = split(__file__)[0]


# Resolve the runtime architecture to one of the bundled native directories.
def detect_native_architecture():
    """Return the architecture directory matching the current Linux process."""
    if system() != "Linux":
        raise ImportError(f"terasm: bundled Keystone libraries are only available for Linux, not {system()}.")

    host_arch = machine().lower()
    process_bits = struct.calcsize("P") * 8

    architecture_aliases = {
        "amd64": "x86_64",
        "x64": "x86_64",
        "x86_64": "x86_64",
        "i386": "i686",
        "i486": "i686",
        "i586": "i686",
        "i686": "i686",
        "x86": "i686",
        "arm64": "aarch64",
        "aarch64": "aarch64",
        "armv7": "armv7l",
        "armv7l": "armv7l",
        "ppc64el": "ppc64le",
        "ppc64le": "ppc64le",
        "s390x": "s390x",
    }

    architecture = architecture_aliases.get(host_arch)
    if architecture is None:
        raise ImportError(
            f"terasm: unsupported Linux host architecture '{host_arch}'. Available architectures: x86_64, i686, aarch64, armv7l, ppc64le, s390x."
        )

    # A 32-bit Python process on a 64-bit kernel must load a 32-bit library.
    if process_bits == 32 and architecture == "x86_64":
        architecture = "i686"
    elif process_bits == 32 and architecture == "aarch64":
        architecture = "armv7l"

    return architecture


NATIVE_ARCH = detect_native_architecture()
LIBRARY_PATH = join(this_dir, "native", NATIVE_ARCH, "libkeystone.so")

if not exists(LIBRARY_PATH):
    raise ImportError(f"terasm: no Keystone library found for Linux {NATIVE_ARCH}. Expected: {LIBRARY_PATH}")

try:
    LIB = cdll.LoadLibrary(LIBRARY_PATH)
except OSError as exc:
    raise ImportError(f"terasm: failed to load the Keystone library for Linux {NATIVE_ARCH} from '{LIBRARY_PATH}': {exc}") from exc


# ctypes function prototypes

_kserr = c_int
_ksengine = c_void_p


def _proto(fname, restype, *argtypes):
    fn = getattr(LIB, fname)
    fn.restype = restype
    fn.argtypes = argtypes


_proto("ks_version", c_uint, POINTER(c_int), POINTER(c_int))
_proto("ks_arch_supported", c_bool, c_int)
_proto("ks_open", _kserr, c_uint, c_uint, POINTER(_ksengine))
_proto("ks_close", _kserr, _ksengine)
_proto("ks_strerror", c_char_p, _kserr)
_proto("ks_errno", _kserr, _ksengine)
_proto("ks_option", _kserr, _ksengine, c_int, c_void_p)
_proto(
    "ks_asm",
    c_int,
    _ksengine,
    c_char_p,
    c_uint64,
    POINTER(POINTER(c_ubyte)),
    POINTER(c_size_t),
    POINTER(c_size_t),
)
_proto("ks_free", None, POINTER(c_ubyte))

# Callback type for the symbol-resolver option
TA_SYM_RESOLVER = CFUNCTYPE(c_bool, c_char_p, POINTER(c_uint64))


# Version query


def lib_version():
    """Return (major, minor, combined) from the loaded libkeystone.so."""
    major = c_int()
    minor = c_int()
    combined = LIB.ks_version(byref(major), byref(minor))
    return (major.value, minor.value, combined)


def arch_supported(arch):
    """Return True if the loaded library was compiled with support for arch."""
    return bool(LIB.ks_arch_supported(arch))


# Low-level handle operations (used by Assembler - not public API)


def open_engine(arch, mode):
    """Open a keystone engine handle for the given arch/mode pair."""
    handle = _ksengine()
    status = LIB.ks_open(arch, mode, byref(handle))
    if status != TA_ERR_OK:
        raise TerasmError(status)
    return handle


def close_engine(handle):
    """Close a keystone engine handle. Silent on error (destructor context)."""
    with contextlib.suppress(Exception):
        LIB.ks_close(handle)


def set_option(handle, opt, value):
    """Apply an engine option. Raises TerasmError on failure."""
    status = LIB.ks_option(handle, opt, value)
    if status != TA_ERR_OK:
        raise TerasmError(status)


def strerror(errno):
    """Return the human-readable string for an error code."""
    msg = LIB.ks_strerror(errno)
    if isinstance(msg, bytes):
        return msg.decode("utf-8")
    return msg


def get_errno(handle):
    """Return the last error code recorded on this engine handle."""
    return LIB.ks_errno(handle)


def assemble_raw(handle, source_bytes, addr):
    """Call ks_asm and return (byte_list, insn_count) on success."""
    encode = POINTER(c_ubyte)()
    encode_size = c_size_t()
    stat_count = c_size_t()

    status = LIB.ks_asm(
        handle,
        source_bytes,
        addr,
        byref(encode),
        byref(encode_size),
        byref(stat_count),
    )

    if status != 0:
        errno = LIB.ks_errno(handle)
        raise TerasmError(errno, stat_count.value)

    if stat_count.value == 0:
        return (None, 0)

    raw = bytes(bytearray(encode[i] for i in range(encode_size.value)))
    LIB.ks_free(encode)
    return (raw, stat_count.value)
