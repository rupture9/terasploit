import subprocess
import zipfile
from pathlib import Path

from libs.apk.errors import BuildStepError


# By api design, we will disable these pylint rules to avoid more complication.
# pylint: disable=R0913,R0917


def _run(step, cmd, cwd=None):
    result = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise BuildStepError(step, result)
    return result


def compile_resources(sdk, res_dir, compiled_dir):
    """aapt2 compile: res/**/*.xml, drawables, etc. -> flat intermediate files."""
    Path(compiled_dir).mkdir(parents=True, exist_ok=True)
    _run(
        "aapt2 compile",
        [
            sdk.aapt2,
            "compile",
            "--dir",
            str(res_dir),
            "-o",
            str(compiled_dir),
        ],
    )


def link_resources(sdk, compiled_dir, manifest, out_apk, gen_java_dir, min_sdk, target_sdk, assets_dir=None):
    """aapt2 link: flat resources + manifest -> base APK (no classes, no dex yet) plus the generated R.java under gen_java_dir."""
    Path(gen_java_dir).mkdir(parents=True, exist_ok=True)
    flat_files = [str(p) for p in Path(compiled_dir).glob("*.flat")]
    cmd = [
        sdk.aapt2,
        "link",
        "-I",
        sdk.platform_jar,
        "--manifest",
        str(manifest),
        "-o",
        str(out_apk),
        "--java",
        str(gen_java_dir),
        "--min-sdk-version",
        str(min_sdk),
        "--target-sdk-version",
        str(target_sdk),
        "--auto-add-overlay",
    ]
    if assets_dir and Path(assets_dir).is_dir():
        cmd += ["-A", str(assets_dir)]
    cmd += flat_files
    _run("aapt2 link", cmd)


def compile_java(sdk, src_dirs, classes_out, classpath_jars=()):
    """javac: your .java sources + generated R.java -> .class files."""
    Path(classes_out).mkdir(parents=True, exist_ok=True)
    sources = []
    for src_dir in src_dirs:
        if Path(src_dir).is_dir():
            sources += [str(p) for p in Path(src_dir).rglob("*.java")]
    if not sources:
        return
    classpath = [sdk.platform_jar, *map(str, classpath_jars)]
    cmd = [
        sdk.javac(),
        "--release",
        "17",
        "-d",
        str(classes_out),
        "-classpath",
        ":".join(classpath),
        "-encoding",
        "UTF-8",
        *sources,
    ]
    _run("javac", cmd)


def dex(sdk, classes_dir, lib_jars, dex_out_dir):
    """d8: .class files -> classes.dex (also handles desugaring)."""
    Path(dex_out_dir).mkdir(parents=True, exist_ok=True)
    class_files = [str(p) for p in Path(classes_dir).rglob("*.class")]
    if not class_files:
        return
    cmd = [sdk.d8, "--output", str(dex_out_dir), *class_files, *map(str, lib_jars)]
    _run("d8", cmd)


def merge_into_apk(base_apk, dex_dir):
    """Append classes*.dex into the aapt2-linked base APK, in place — using only the stdlib zipfile module."""
    with zipfile.ZipFile(base_apk, "a", zipfile.ZIP_DEFLATED) as z:
        for dex_file in sorted(Path(dex_dir).glob("*.dex")):
            z.write(dex_file, arcname=dex_file.name)


def zipalign(sdk, in_apk, out_apk):
    """Align an APK using the Android SDK's zipalign tool."""
    _run("zipalign", [sdk.zipalign, "-f", "4", str(in_apk), str(out_apk)])


def ensure_debug_keystore(sdk, keystore_path):
    """Create a debug keystore (androiddebugkey / password 'android') if one doesn't already exist at keystore_path."""
    keystore_path = Path(keystore_path)
    if keystore_path.exists():
        return
    keystore_path.parent.mkdir(parents=True, exist_ok=True)
    _run(
        "keytool",
        [
            sdk.keytool(),
            "-genkeypair",
            "-keystore",
            str(keystore_path),
            "-alias",
            "androiddebugkey",
            "-storepass",
            "android",
            "-keypass",
            "android",
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-validity",
            "10000",
            "-dname",
            "CN=Android Debug,O=Android,C=US",
        ],
    )


def sign_apk(sdk, apk_path, keystore_path, store_pass="android", key_alias="androiddebugkey", key_pass="android"):
    """Sign an APK using the Android SDK's apksigner tool."""
    _run(
        "apksigner",
        [
            sdk.apksigner,
            "sign",
            "--ks",
            str(keystore_path),
            "--ks-pass",
            f"pass:{store_pass}",
            "--ks-key-alias",
            key_alias,
            "--key-pass",
            f"pass:{key_pass}",
            str(apk_path),
        ],
    )
