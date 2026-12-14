"""Run Android builds through Gradle, with an optional selected JDK and an
optional auto-downloaded, cached Gradle distribution."""

import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

from libs.apk.errors import GradleError
from libs.apk.gradle_cache import ensure_gradle


class GradleProject:
    """Run builds through Gradle with an optional selected JDK."""

    # By api design, we will disable these pylint rules to avoid more complication.
    # pylint: disable=R0913,R0917

    def __init__(
        self,
        project_dir,
        module="app",
        jdk_version=None,
        jdk_path=None,
        gradle_version=None,
        gradle_cache_dir=None,
    ):
        self.project_dir = Path(project_dir).resolve()
        self.gradle_env = self._build_java_environment(jdk_version, jdk_path)
        self.module = str(module).strip().strip(":").replace("/", ":")
        module_parts = self.module.split(":")
        if not self.module or any(part in ("", ".", "..") for part in module_parts):
            raise GradleError(f"invalid Gradle module path: {module!r}")

        wrapper_name = "gradlew.bat" if platform.system() == "Windows" else "gradlew"
        self.wrapper = self.project_dir / wrapper_name
        self.gradle = None
        if not self.wrapper.is_file():
            # An explicit gradle_version is a deliberate choice of version —
            # it wins over whatever happens to be on PATH, which may be a
            # much older system package (e.g. apt's `gradle`) that silently
            # produces confusing Groovy/DSL errors instead of a clear
            # version-mismatch one.
            if gradle_version:
                self.gradle = str(ensure_gradle(gradle_version, cache_dir=gradle_cache_dir))
            else:
                self.gradle = shutil.which("gradle")
                if not self.gradle:
                    raise GradleError(
                        f"Neither {wrapper_name} nor a system 'gradle' executable was found in "
                        f"{self.project_dir} / PATH. Pass gradle_version=... to auto-download and "
                        "cache one (see gradle_cache.py), or bundle a gradlew wrapper."
                    )
        if self.wrapper.is_file() and platform.system() != "Windows":
            os.chmod(self.wrapper, 0o755)

    @staticmethod
    def _build_java_environment(jdk_version=None, jdk_path=None):
        """Create a Gradle environment using the requested JDK."""
        env = os.environ.copy()
        if jdk_path is not None:
            java_home = Path(jdk_path).expanduser().resolve()
            java = java_home / "bin" / ("java.exe" if platform.system() == "Windows" else "java")
            if not java.is_file():
                raise GradleError(f"JDK java executable not found: {java}")
            env["JAVA_HOME"] = str(java_home)
            env["PATH"] = f"{java_home / 'bin'}{os.pathsep}{env.get('PATH', '')}"
        if jdk_version is not None:
            expected = str(jdk_version).strip()
            if not expected.isdigit():
                raise ValueError(f"jdk_version must be a major version number, got {jdk_version!r}")

            java = shutil.which("java", path=env.get("PATH"))
            if not java:
                raise GradleError("Java runtime not found; provide jdk_path or configure PATH")

            result = subprocess.run(
                [java, "-version"],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            version_text = result.stderr or result.stdout
            match = re.search(r'version "?(?:1\.)?(\d+)', version_text)
            if result.returncode != 0 or not match:
                raise GradleError(f"could not determine Java version from {java}: {version_text.strip()}")
            actual = match.group(1)
            if actual != expected:
                configured_path = env.get("JAVA_HOME", "PATH")
                raise GradleError(
                    f"JDK {expected} requested, but Java {actual} is selected from {configured_path}. Set jdk_path to the JDK installation directory."
                )

        return env

    def assemble(self, release=False, extra_args=(), verbose=False):
        """Run the selected Gradle assemble task and return its APK."""
        task = f":{self.module}:assemble{'Release' if release else 'Debug'}"
        executable = str(self.wrapper) if self.wrapper.is_file() else self.gradle
        cmd = [executable, task, "--console=plain", *map(str, extra_args)]
        if verbose:
            result = subprocess.run(cmd, cwd=self.project_dir, env=self.gradle_env, check=False)
            if result.returncode != 0:
                raise GradleError(f"Gradle exited with status {result.returncode}")
        else:
            result = subprocess.run(
                cmd,
                cwd=self.project_dir,
                capture_output=True,
                text=True,
                check=False,
                env=self.gradle_env,
            )
            if result.returncode != 0:
                details = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
                raise GradleError(details or f"Gradle exited with status {result.returncode}")

        variant = "release" if release else "debug"

        module_dir = self.project_dir.joinpath(*self.module.split(":"))
        out_dir = module_dir / "build" / "outputs" / "apk" / variant

        apks = sorted(path for path in out_dir.glob("*.apk") if path.is_file())
        if not apks:
            raise GradleError(f"gradle reported success but no .apk found in {out_dir}")
        return apks[-1]

    def __repr__(self) -> str:
        """Return a generic string representation of the instance."""
        return f"<{type(self).__name__} object at {hex(id(self))}>"
