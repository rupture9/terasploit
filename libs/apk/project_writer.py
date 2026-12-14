from pathlib import Path


def safe_child(root, relative_path):
    """Resolve a relative project path and reject traversal outside root."""
    root = Path(root).resolve()
    relative = Path(str(relative_path).replace("\\", "/"))
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"project path must stay beneath its root: {relative_path!r}")
    destination = (root / relative).resolve()
    if destination != root and root not in destination.parents:
        raise ValueError(f"project path escapes its root: {relative_path!r}")
    return destination


def write_java_files(src_root, java_files):
    """Write java files temporarily."""
    for jf in java_files:
        if Path(jf.filename).name != jf.filename or not jf.filename.endswith(".java"):
            raise ValueError(f"Java filename must be a simple .java filename: {jf.filename!r}")
        d = safe_child(src_root, jf.package_path)
        d.mkdir(parents=True, exist_ok=True)
        (d / jf.filename).write_text(jf.content, encoding="utf-8")


def write_resource_files(res_root, resource_files):
    """Write resource files temporarily."""
    for rf in resource_files:
        p = safe_child(res_root, rf.rel_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(rf.content, encoding="utf-8")


def write_asset_files(assets_root, asset_files):
    """Write asset files temporarily."""
    for af in asset_files:
        p = safe_child(assets_root, af.rel_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(af.content)


def write_lib_jars(libs_root, lib_jars):
    """Write lib jars files temporarily."""
    Path(libs_root).mkdir(parents=True, exist_ok=True)
    for lj in lib_jars:
        if Path(lj.filename).name != lj.filename or not lj.filename.endswith(".jar"):
            raise ValueError(f"library filename must be a simple .jar filename: {lj.filename!r}")
        (Path(libs_root) / lj.filename).write_bytes(lj.content)


def consume_as_bytes(path):
    """Read a file's bytes, delete the file, and return the bytes."""
    path = Path(path)
    data = path.read_bytes()
    path.unlink()
    return data


def apk_filename(package_name, variant):
    """Return a safe APK filename derived from the application identifier."""
    stem = str(package_name or "app").strip()
    if not stem or Path(stem).name != stem or "/" in stem or "\\" in stem:
        raise ValueError(f"package_name must be a filename-safe application identifier: {package_name!r}")
    return f"{stem}-{variant}.apk"
