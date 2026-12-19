import os
import platform
import shutil
from pathlib import Path

from libs.apk.errors import AndroidSdkError


class AndroidSdk:
    """Locate the Android SDK and its build tools."""

    def __init__(self, sdk_dir=None, build_tools_version=None, compile_sdk=35):
        self.sdk_dir = Path(sdk_dir or self._guess_sdk_dir())
        if not self.sdk_dir.is_dir():
            raise AndroidSdkError(f"Android SDK not found at {self.sdk_dir}")

        self.compile_sdk = compile_sdk
        self.build_tools_version = build_tools_version or self._latest_build_tools()
        self._bt_dir = self.sdk_dir / "build-tools" / self.build_tools_version
        if not self._bt_dir.is_dir():
            raise AndroidSdkError(f"build-tools {self.build_tools_version} not found under {self.sdk_dir}")

    @staticmethod
    def _guess_sdk_dir():
        """Find the SDK directory from environment variables or defaults."""
        for var in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
            if os.environ.get(var):
                return os.environ[var]
        home = Path.home()
        for candidate in (
            home / "Android" / "Sdk",  # Linux / Android Studio
            home / "android-sdk",  # Linux command-line SDK installation
            home / "Library" / "Android" / "sdk",  # macOS
            home / "AppData" / "Local" / "Android" / "Sdk",  # Windows
        ):
            if candidate.is_dir():
                return str(candidate)
        raise AndroidSdkError("Could not guess the Android SDK location; pass sdk_dir=... explicitly or set ANDROID_SDK_ROOT.")

    def _latest_build_tools(self):
        """Return the newest installed build-tools version."""
        bt_root = self.sdk_dir / "build-tools"
        if not bt_root.is_dir():
            raise AndroidSdkError(f"No build-tools directory under {self.sdk_dir}")
        versions = sorted(
            (p.name for p in bt_root.iterdir() if p.is_dir()),
            key=lambda v: [int(x) if x.isdigit() else 0 for x in v.split(".")],
        )
        if not versions:
            raise AndroidSdkError("No build-tools versions installed in the SDK")
        return versions[-1]

    @staticmethod
    def _exe(name):
        """Return the platform-specific executable filename."""
        return name + ".exe" if platform.system() == "Windows" else name

    def _tool(self, name):
        """Resolve a build-tool executable path."""
        path = self._bt_dir / self._exe(name)
        if not path.exists():
            raise AndroidSdkError(f"{name} not found in {self._bt_dir}")
        return str(path)

    @property
    def aapt2(self):
        """Return the aapt2 executable path."""
        return self._tool("aapt2")

    @property
    def zipalign(self):
        """Return the zipalign executable path."""
        return self._tool("zipalign")

    @property
    def apksigner(self):
        """Return the apksigner executable path."""
        name = "apksigner.bat" if platform.system() == "Windows" else "apksigner"
        path = self._bt_dir / name
        if not path.exists():
            raise AndroidSdkError(f"apksigner not found in {self._bt_dir}")
        return str(path)

    @property
    def d8(self):
        """Return the D8 executable path."""
        name = "d8.bat" if platform.system() == "Windows" else "d8"
        path = self._bt_dir / name
        if not path.exists():
            raise AndroidSdkError(f"d8 not found in {self._bt_dir}")
        return str(path)

    @property
    def platform_jar(self):
        """Return the selected Android platform JAR path."""
        jar = self.sdk_dir / "platforms" / f"android-{self.compile_sdk}" / "android.jar"
        if not jar.exists():
            raise AndroidSdkError(f"android.jar not found: {jar} (install platform android-{self.compile_sdk})")
        return str(jar)

    def javac(self):
        """Find the Java compiler on PATH."""
        found = shutil.which("javac")
        if not found:
            raise AndroidSdkError("javac not found on PATH; install JDK 21 and add it to PATH")
        return found

    def keytool(self):
        """Find the Java keytool executable on PATH."""
        found = shutil.which("keytool")
        if not found:
            raise AndroidSdkError("keytool not found on PATH (ships with the JDK)")
        return found
