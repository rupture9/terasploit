import hashlib
import platform
import shutil
import stat
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from libs.apk.errors import GradleCacheError


DEFAULT_GRADLE_VERSION = "8.9"
GRADLE_DIST_URL = "https://services.gradle.org/distributions/gradle-{version}-bin.zip"


def project_root():
    """Return the project root: two directories above this file."""
    return Path(__file__).resolve().parents[2]


def default_cache_dir():
    """Return ``<project_root>/data/gradle``, creating it if needed."""
    cache_dir = project_root() / "data" / "gradle"
    cache_dir.mkdir(parents=True, exist_ok=True)
    return cache_dir


def _gradle_executable(install_dir):
    name = "gradle.bat" if platform.system() == "Windows" else "gradle"
    return install_dir / "bin" / name


def is_cached(version=DEFAULT_GRADLE_VERSION, cache_dir=None):
    """Return True if this Gradle version is already extracted in the cache."""
    cache_dir = Path(cache_dir) if cache_dir else default_cache_dir()
    return _gradle_executable(cache_dir / f"gradle-{version}").is_file()


def _download_gradle(url, destination):
    """Download a Gradle distribution archive."""
    try:
        with urllib.request.urlopen(url) as response, destination.open("wb") as stream:
            shutil.copyfileobj(response, stream)
    except OSError as exc:
        raise GradleCacheError(f"failed to download Gradle from {url}: {exc}") from exc


def _verify_gradle(archive, url, expected):
    """Verify a Gradle distribution checksum when provided."""
    if not expected:
        return

    actual = hashlib.sha256(archive.read_bytes()).hexdigest()
    if actual != expected:
        raise GradleCacheError(f"checksum mismatch for {url}: expected {expected}, got {actual}")


def _extract_gradle(archive, extract_dir, install_dir):
    """Extract a Gradle distribution into its installation directory."""
    with zipfile.ZipFile(archive) as distribution:
        distribution.extractall(extract_dir)

    extracted = next(extract_dir.iterdir())

    if install_dir.exists():
        shutil.rmtree(install_dir)

    shutil.move(str(extracted), str(install_dir))


def ensure_gradle(version=DEFAULT_GRADLE_VERSION, cache_dir=None, sha256=None):
    """Return the path to a cached Gradle executable for ``version``."""
    cache_dir = Path(cache_dir) if cache_dir else default_cache_dir()
    cache_dir.mkdir(parents=True, exist_ok=True)

    install_dir = cache_dir / f"gradle-{version}"
    gradle_bin = _gradle_executable(install_dir)
    if gradle_bin.is_file():
        return gradle_bin

    url = GRADLE_DIST_URL.format(version=version)
    with tempfile.TemporaryDirectory(prefix="gradle-dl-") as directory:
        archive = Path(directory) / f"gradle-{version}-bin.zip"

        _download_gradle(url, archive)
        _verify_gradle(archive, url, sha256)
        _extract_gradle(archive, Path(directory) / "extract", install_dir)

    if platform.system() != "Windows":
        gradle_bin.chmod(gradle_bin.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    if not gradle_bin.is_file():
        raise GradleCacheError(f"gradle executable missing after extraction: {gradle_bin}")

    return gradle_bin


def clear_cache(version=None, cache_dir=None):
    """Remove a cached Gradle install (or the whole cache if version is None)."""
    cache_dir = Path(cache_dir) if cache_dir else default_cache_dir()
    target = cache_dir / f"gradle-{version}" if version else cache_dir
    if target.exists():
        shutil.rmtree(target)
