import importlib.util
import os
import platform
import struct
import sys
import threading
from pathlib import Path


def normalize_architecture(machine):
    """Normalize architecture names into their native directory names."""
    machine = machine.lower().strip()

    aliases = {
        "amd64": "x86_64",
        "x64": "x86_64",
        "x86-64": "x86_64",
        "arm64": "aarch64",
        "armv8": "aarch64",
        "armv8l": "aarch64",
        "armv7": "armv7l",
        "armv7l": "armv7l",
        "i386": "i686",
        "i486": "i686",
        "i586": "i686",
        "i686": "i686",
        "x86": "i686",
        "ppc64el": "ppc64le",
    }

    architecture = aliases.get(machine, machine)
    if architecture == "x86_64" and struct.calcsize("P") == 4:
        return "i686"

    return architecture


def load_path_native():
    """Load the native path extension matching the current platform."""
    operating_system = platform.system().lower()
    if operating_system != "linux":
        return None

    architecture = normalize_architecture(platform.machine())
    if not architecture:
        raise RuntimeError("Could not determine the host's architecture")

    extension_path = Path(__file__).parent / "native" / architecture / "path_native.abi3.so"
    if not extension_path.is_file():
        return None

    module_name = f"{__package__}.path_native"
    spec = importlib.util.spec_from_file_location(module_name, extension_path)
    if spec is None or spec.loader is None:
        return None

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except ImportError:
        sys.modules.pop(module_name, None)
        return None

    return module


path_native = load_path_native()


class ModuleIndex:
    """Lazily-refreshed directory scan that maps dotted names to file paths."""

    def __init__(self, base_dir=None):
        if path_native is None:
            architecture = normalize_architecture(platform.machine())
            raise ImportError(
                "No compatible path_native extension found for "
                f"{platform.system()} {architecture} "
                f"and Python {sys.version_info.major}.{sys.version_info.minor}."
            )

        project_root = Path(__file__).resolve().parents[2]

        self.base_dir = os.fspath(base_dir or project_root / "modules")
        self._modules = {}
        self._mtime = 0.0
        self._load_cache = {}
        self._load_cache_lock = threading.RLock()
        self.refresh_module_index(force=True)

    def _scan_module_tree(self):
        """Return the discovered modules and latest directory modification time."""
        if path_native is None:
            raise RuntimeError("Attempted to execute native library's api but library failed to load.")
        return path_native.scan_modules(self.base_dir)

    def _max_mtime(self):
        """Return the latest modification time across the module directories."""
        if path_native is None:
            raise RuntimeError("Attempted to execute native library's api but library failed to load.")
        return path_native.latest_mtime(self.base_dir)

    def refresh_module_index(self, force=False):
        """Rebuild the index if any directory under base_dir has been modified."""
        mtime = self._max_mtime()
        if force or mtime != self._mtime:
            modules, latest_mtime = self._scan_module_tree()

            with self._load_cache_lock:
                self._modules = modules
                self._mtime = latest_mtime
                self._load_cache.clear()

    def list_modules(self):
        """Return a sorted list of all known dotted module names."""
        self.refresh_module_index()
        return sorted(self._modules)

    def search_module_index(self, query, fuzzy=False):
        """Search module names for query and return matching names."""
        self.refresh_module_index()

        query = query.lower()
        words = query.split()

        found = []
        for name in self._modules:
            lower = name.lower()

            matched = all(word in lower for word in words) if fuzzy else query in lower
            if matched:
                found.append(name)

        return sorted(found)

    def resolve_module_path(self, name):
        """Return the absolute file path for name, or None if not indexed."""
        self.refresh_module_index()
        return self._modules.get(name)

    def import_module_object(self, name):
        """Dynamically import and return the Python module object for name."""
        with self._load_cache_lock:
            if name in self._load_cache:
                return self._load_cache[name]

            path = self.resolve_module_path(name)
            if path is None:
                return None

            spec = importlib.util.spec_from_file_location(name, path)
            if spec is None or spec.loader is None:
                return None

            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            try:
                spec.loader.exec_module(module)
            except Exception:
                sys.modules.pop(name, None)
                raise

            self._load_cache[name] = module
            return module

    def snapshot_module_paths(self):
        """Return a snapshot of indexed module names and their source paths."""
        self.refresh_module_index()
        return self._modules.copy()

    def __len__(self):
        """Return the total number of indexed modules."""
        return len(self._modules)

    def __contains__(self, name):
        """Support membership tests for indexed modules."""
        self.refresh_module_index()
        return name in self._modules
