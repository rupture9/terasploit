import platform
import shutil
import tempfile
from pathlib import Path

from libs.apk.errors import GradleError
from libs.apk.gradle import GradleProject
from libs.apk.models import GradleWrapperFiles
from libs.apk.project_writer import (
    apk_filename,
    consume_as_bytes,
    safe_child,
    write_asset_files,
    write_java_files,
    write_lib_jars,
    write_resource_files,
)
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


# By api design, we will disable these pylint rules to avoid more complication.
# pylint: disable=R0913,R0917,R0914


def build_raw_project(
    manifest_xml,
    java_files,
    *,
    package_name=None,
    resource_files=(),
    asset_files=(),
    lib_jars=(),
    sdk_dir=None,
    build_tools_version=None,
    compile_sdk=34,
    min_sdk=24,
    target_sdk=34,
    out_dir="dist",
    release=False,
    keystore=None,
    store_pass="android",
    key_alias="androiddebugkey",
    key_pass="android",
    as_bytes=False,
):
    """Build an APK with the raw backend from in-memory file contents only."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="apk-build-") as directory:
        project_dir = Path(directory) / "project"
        project_dir.mkdir(parents=True)

        _prepare_raw_project(
            project_dir,
            manifest_xml,
            java_files,
            resource_files,
            asset_files,
            lib_jars,
        )

        apk = _compile_raw_project(
            AndroidSdk(sdk_dir, build_tools_version, compile_sdk),
            project_dir,
            min_sdk,
            target_sdk,
            bool(asset_files),
        )

        _sign_raw_project(
            AndroidSdk(sdk_dir, build_tools_version, compile_sdk),
            apk,
            keystore,
            store_pass,
            key_alias,
            key_pass,
        )

        dest = out_dir / apk_filename(
            package_name,
            "release" if release else "debug",
        )
        shutil.copy2(apk, dest)

        return consume_as_bytes(dest) if as_bytes else dest


def _prepare_raw_project(
    project_dir,
    manifest_xml,
    java_files,
    resource_files,
    asset_files,
    lib_jars,
):
    """Write in-memory project files to a temporary Android project."""
    (project_dir / "AndroidManifest.xml").write_text(
        manifest_xml,
        encoding="utf-8",
    )
    write_java_files(project_dir / "src", java_files)
    if resource_files:
        write_resource_files(project_dir / "res", resource_files)
    else:
        (project_dir / "res").mkdir(parents=True, exist_ok=True)
    if asset_files:
        write_asset_files(project_dir / "assets", asset_files)
    if lib_jars:
        write_lib_jars(project_dir / "libs", lib_jars)


def _compile_raw_project(sdk, project_dir, min_sdk, target_sdk, has_assets):
    """Compile an Android project into an aligned APK."""
    paths = {name: project_dir / name for name in ("AndroidManifest.xml", "src", "res", "assets", "libs")}
    paths.update(
        {
            name: project_dir.parent / "build" / name
            for name in (
                "compiled_res",
                "gen",
                "classes",
                "dex",
                "base.apk",
                "aligned.apk",
            )
        }
    )

    paths["compiled_res"].parent.mkdir(parents=True, exist_ok=True)
    jars = sorted(paths["libs"].glob("*.jar")) if paths["libs"].is_dir() else []

    compile_resources(sdk, paths["res"], paths["compiled_res"])
    link_resources(
        sdk,
        paths["compiled_res"],
        paths["AndroidManifest.xml"],
        paths["base.apk"],
        paths["gen"],
        min_sdk,
        target_sdk,
        paths["assets"] if has_assets else None,
    )

    compile_java(sdk, [paths["src"], paths["gen"]], paths["classes"], jars)
    dex(sdk, paths["classes"], jars, paths["dex"])
    merge_into_apk(paths["base.apk"], paths["dex"])
    zipalign(sdk, paths["base.apk"], paths["aligned.apk"])

    return paths["aligned.apk"]


def _sign_raw_project(sdk, apk, keystore, store_pass, key_alias, key_pass):
    """Sign an APK using the configured or default debug keystore."""
    ensure_debug_keystore(
        sdk,
        Path(keystore) if keystore else Path.home() / ".android" / "debug.keystore",
    )
    sign_apk(
        sdk,
        apk,
        Path(keystore) if keystore else Path.home() / ".android" / "debug.keystore",
        store_pass,
        key_alias,
        key_pass,
    )


def build_gradle_project(
    manifest_xml,
    java_files,
    gradle_files,
    *,
    package_name=None,
    resource_files=(),
    asset_files=(),
    out_dir="dist",
    release=False,
    gradle_args=(),
    jdk_version=None,
    jdk_path=None,
    gradle_version=None,
    gradle_cache_dir=None,
    verbose=False,
    as_bytes=False,
):
    """Build an in-memory Android project with Gradle and return its APK path."""
    module = _validate_gradle_files(gradle_files)
    out_dir = Path(out_dir).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="apkbuilder-gradle-") as tmp:
        project_dir = Path(tmp) / "project"

        _prepare_gradle_project(
            project_dir,
            module,
            manifest_xml,
            java_files,
            gradle_files,
            resource_files,
            asset_files,
        )

        built_apk = GradleProject(
            project_dir,
            module=module,
            jdk_version=jdk_version,
            jdk_path=jdk_path,
            gradle_version=gradle_version,
            gradle_cache_dir=gradle_cache_dir,
        ).assemble(
            release=release,
            extra_args=gradle_args,
            verbose=verbose,
        )

        return _copy_gradle_artifact(
            built_apk,
            out_dir,
            package_name,
            release,
            as_bytes,
        )


def _validate_gradle_files(gradle_files):
    """Validate Gradle project configuration and return its module path."""
    if not isinstance(gradle_files, GradleWrapperFiles):
        raise TypeError("gradle_files must be a GradleWrapperFiles instance")

    module = str(gradle_files.module).strip().strip(":").replace("/", ":")
    if not module or any(part in ("", ".", "..") for part in module.split(":")):
        raise ValueError(f"invalid Gradle module path: {gradle_files.module!r}")

    wrapper = (
        bool(gradle_files.gradlew),
        bool(gradle_files.gradle_wrapper_properties),
        bool(gradle_files.gradle_wrapper_jar),
    )
    if any(wrapper) and not (all(wrapper) or all(wrapper[:2])):
        raise GradleError(
            "a bundled Gradle wrapper requires gradlew, gradle_wrapper_properties, "
            "and gradle_wrapper_jar; otherwise install system Gradle or pass "
            "gradle_version=..."
        )

    return module


def _prepare_gradle_project(
    project_dir,
    module,
    manifest_xml,
    java_files,
    gradle_files,
    resource_files,
    asset_files,
):
    """Create and populate a temporary Gradle Android project."""
    project_dir.mkdir(parents=True)

    _write_gradle_configuration(project_dir, gradle_files)
    _write_gradle_module(
        project_dir,
        module,
        manifest_xml,
        java_files,
        resource_files,
        asset_files,
        gradle_files,
    )


def _write_gradle_configuration(project_dir, gradle_files):
    """Write root Gradle configuration and optional properties."""
    (project_dir / "settings.gradle").write_text(
        gradle_files.settings_gradle,
        encoding="utf-8",
    )
    (project_dir / "build.gradle").write_text(
        gradle_files.build_gradle,
        encoding="utf-8",
    )

    for name in ("gradle_properties", "local_properties"):
        if value := getattr(gradle_files, name):
            (project_dir / name.replace("_", ".")).write_text(
                value,
                encoding="utf-8",
            )


def _write_gradle_module(
    project_dir,
    module,
    manifest_xml,
    java_files,
    resource_files,
    asset_files,
    gradle_files,
):
    """Write Android module sources, resources, and wrapper files."""
    module_dir = safe_child(project_dir, Path(*module.split(":")))
    main_dir = module_dir / "src" / "main"

    module_dir.mkdir(parents=True, exist_ok=True)
    (module_dir / "build.gradle").write_text(
        gradle_files.app_build_gradle,
        encoding="utf-8",
    )

    main_dir.mkdir(parents=True, exist_ok=True)
    (main_dir / "AndroidManifest.xml").write_text(
        manifest_xml,
        encoding="utf-8",
    )

    write_java_files(main_dir / "java", java_files)
    if resource_files:
        write_resource_files(main_dir / "res", resource_files)
    if asset_files:
        write_asset_files(main_dir / "assets", asset_files)

    _write_gradle_wrapper(project_dir, gradle_files)


def _write_gradle_wrapper(project_dir, gradle_files):
    """Write bundled Gradle wrapper files when supplied."""
    if not (gradle_files.gradlew and gradle_files.gradle_wrapper_properties):
        return

    wrapper_dir = project_dir / "gradle" / "wrapper"
    wrapper_dir.mkdir(parents=True, exist_ok=True)

    (wrapper_dir / "gradle-wrapper.properties").write_text(
        gradle_files.gradle_wrapper_properties,
        encoding="utf-8",
    )
    if gradle_files.gradle_wrapper_jar:
        (wrapper_dir / "gradle-wrapper.jar").write_bytes(
            gradle_files.gradle_wrapper_jar,
        )

    gradlew = project_dir / ("gradlew.bat" if platform.system() == "Windows" else "gradlew")
    gradlew.write_text(gradle_files.gradlew, encoding="utf-8")
    if platform.system() != "Windows":
        gradlew.chmod(0o755)


def _copy_gradle_artifact(built_apk, out_dir, package_name, release, as_bytes):
    """Validate and copy the generated APK to the output directory."""
    if not built_apk.is_file() or built_apk.stat().st_size == 0:
        raise GradleError(f"Gradle produced an empty or missing APK: {built_apk}")

    dest = out_dir / apk_filename(
        package_name,
        "release" if release else "debug",
    )
    shutil.copy2(built_apk, dest)

    return consume_as_bytes(dest) if as_bytes else dest
