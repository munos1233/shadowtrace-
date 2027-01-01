"""无构建依赖的单模块 PEP 517 示例，隔离环境无需访问包索引。"""

import base64
import hashlib
import tomllib
import zipfile
from pathlib import Path


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    root = Path(__file__).parent
    project = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))["project"]
    name, version = project["name"], project["version"]
    stem = f"{name.replace('-', '_')}-{version}"
    wheel = Path(wheel_directory) / f"{stem}-py3-none-any.whl"
    info = f"{stem}.dist-info"
    files = {
        "st_sqlite_audit.py": (root / "st_sqlite_audit.py").read_bytes(),
        f"{info}/METADATA": (
            f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n"
            f"Requires-Python: {project['requires-python']}\nSummary: {project['description']}\n"
            f"License-Expression: {project['license']}\nLicense-File: LICENSE\n"
        ).encode(),
        f"{info}/licenses/LICENSE": (root / "LICENSE").read_bytes(),
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{info}/entry_points.txt": "".join(
            f"[{group}]\n{key} = {value}\n"
            for group, entries in project["entry-points"].items()
            for key, value in entries.items()
        ).encode(),
    }
    with zipfile.ZipFile(wheel, "w") as archive:
        records = []
        for path, content in files.items():
            archive.writestr(zipfile.ZipInfo(path), content)
            digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=")
            records.append(f"{path},sha256={digest.decode()},{len(content)}\n")
        records.append(f"{info}/RECORD,,\n")
        archive.writestr(zipfile.ZipInfo(f"{info}/RECORD"), "".join(records))
    return wheel.name
