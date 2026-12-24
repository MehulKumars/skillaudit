"""Build dist/skillaudit.pyz - a single-file, dependency-free executable archive.

    python build_pyz.py
    python dist/skillaudit.pyz <path>

The build is reproducible: the same source gives the same bytes (on the same Python, whose zlib does the
compression), whatever the file times, permissions, checkout folder or line endings are.
"""
import os
import zipfile

ROOT = os.path.dirname(os.path.abspath(__file__))
MAIN = b"import sys\nfrom skillaudit.cli import main\nsys.exit(main())\n"


def package_files(root: str = ROOT) -> list:
    """[(name in the archive, content)] for the whole package, sorted by name."""
    out = [("__main__.py", MAIN)]
    for folder, dirs, files in os.walk(os.path.join(root, "skillaudit")):
        dirs[:] = [d for d in dirs if d != "__pycache__" and not d.startswith(".")]
        for name in files:
            if name.startswith(".") or name.endswith((".pyc", ".pyo", "~")):
                continue
            path = os.path.join(folder, name)
            with open(path, "rb") as fh:
                data = fh.read()
            if name.endswith((".py", ".json", ".md", ".txt")):
                data = data.replace(b"\r\n", b"\n")  # a Windows checkout must not change the build
            out.append((os.path.relpath(path, root).replace(os.sep, "/"), data))
    return sorted(out)


def build(target: str, root: str = ROOT) -> str:
    with open(target, "wb") as fh:
        fh.write(b"#!/usr/bin/env python3\n")
        with zipfile.ZipFile(fh, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for name, data in package_files(root):
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.create_system = 3  # Unix, also when built on Windows
                info.external_attr = 0o100644 << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, data)
    os.chmod(target, 0o755)
    return target


def main() -> str:
    out_dir = os.path.join(ROOT, "dist")
    os.makedirs(out_dir, exist_ok=True)
    target = build(os.path.join(out_dir, "skillaudit.pyz"))
    print("built %s (%d KB)" % (target, os.path.getsize(target) // 1024))
    return target


if __name__ == "__main__":
    main()
