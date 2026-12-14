import shutil
import tempfile
from pathlib import Path

from libs.apk.gradle import GradleProject
from libs.apk.project_writer import consume_as_bytes
from libs.apk.raw_steps import (
    compile_java,
    compile_resources,
    dex,
    ensure_debug_keystore,
    link_resources,
    merge_into_apk,
    sign_apk,
    zipalign,
)
from libs.apk.sdk import AndroidSdk


class ApkBuilder:
    """Build an APK from an existing Android project directory."""

    # By api design, we will disable these pylint rules to avoid more complication.
    # pylint: disable=R0913,R0917

    def __init__(
        self,
        project_dir,
        package_name=None,
        sdk_dir=None,
        build_tools_version=None,
        compile_sdk=34,
        min_sdk=24,
        target_sdk=34,
        out_dir="dist",
        gradle_module="app",
        gradle_version=None,
        gradle_cache_dir=None,
    ):
        """Configure the project, SDK, SDK versions, and output directory."""
        self.project_dir = Path(project_dir)
        self.package_name = package_name
        self.min_sdk = min_sdk
        self.target_sdk = target_sdk
        self.out_dir = Path(out_dir)
        self.gradle_module = gradle_module
        self.gradle_version = gradle_version
        self.gradle_cache_dir = gradle_cache_dir
        self.sdk = AndroidSdk(sdk_dir, build_tools_version, compile_sdk)

    def build(
        self,
        backend="raw",
        release=False,
        keystore=None,
        store_pass="android",
        key_alias="androiddebugkey",
        key_pass="android",
        verbose=False,
        as_bytes=False,
    ):
        """Build the project with the selected backend."""
        self.out_dir.mkdir(parents=True, exist_ok=True)
        if backend == "gradle":
            return self._build_gradle(release, verbose, as_bytes)
        if backend == "raw":
            return self._build_raw(
                release,
                keystore,
                store_pass,
                key_alias,
                key_pass,
                as_bytes,
            )

        raise ValueError(f"unknown backend: {backend!r} (use 'raw' or 'gradle')")

    def _build_gradle(self, release, verbose=False, as_bytes=False):
        """Build and copy the APK using Gradle."""
        gradle = GradleProject(
            self.project_dir,
            module=self.gradle_module,
            gradle_version=self.gradle_version,
            gradle_cache_dir=self.gradle_cache_dir,
        )

        built_apk = gradle.assemble(release=release, verbose=verbose)
        dest = self.out_dir / built_apk.name

        shutil.copy2(built_apk, dest)
        if as_bytes:
            return consume_as_bytes(dest)
        return dest

    def _build_raw(self, release, keystore, store_pass, key_alias, key_pass, as_bytes=False):
        """Build and sign the APK using Android SDK tools directly."""
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)

            paths = {
                "compiled_res": tmp / "compiled_res",
                "gen": tmp / "gen",
                "classes": tmp / "classes",
                "dex": tmp / "dex",
                "base_apk": tmp / "base.apk",
                "aligned_apk": tmp / "aligned.apk",
                "manifest": self.project_dir / "AndroidManifest.xml",
                "res": self.project_dir / "res",
                "src": self.project_dir / "src",
                "assets": self.project_dir / "assets",
                "libs": self.project_dir / "libs",
            }
            if not paths["manifest"].exists():
                raise FileNotFoundError(f"missing {paths['manifest']}")

            jars = sorted(paths["libs"].glob("*.jar")) if paths["libs"].is_dir() else []

            compile_resources(self.sdk, paths["res"], paths["compiled_res"])
            link_resources(
                self.sdk,
                paths["compiled_res"],
                paths["manifest"],
                paths["base_apk"],
                paths["gen"],
                self.min_sdk,
                self.target_sdk,
                paths["assets"],
            )
            compile_java(self.sdk, [paths["src"], paths["gen"]], paths["classes"], jars)
            dex(self.sdk, paths["classes"], jars, paths["dex"])
            merge_into_apk(paths["base_apk"], paths["dex"])
            zipalign(self.sdk, paths["base_apk"], paths["aligned_apk"])

            ensure_debug_keystore(
                self.sdk,
                Path(keystore) if keystore else Path.home() / ".android" / "debug.keystore",
            )
            sign_apk(
                self.sdk,
                paths["aligned_apk"],
                keystore,
                store_pass,
                key_alias,
                key_pass,
            )

            dest = self.out_dir / f"{self.package_name or 'app'}-{'release' if release else 'debug'}.apk"
            shutil.copy2(paths["aligned_apk"], dest)

            return consume_as_bytes(dest) if as_bytes else dest

    def __repr__(self) -> str:
        """Return a generic string representation of the instance."""
        return f"<{type(self).__name__} object at {hex(id(self))}>"
