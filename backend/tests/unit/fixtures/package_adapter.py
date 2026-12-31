"""离线构造测试扩展，SDK 单测与生产镜像验收共享同一份外部包源码。"""

import base64
import hashlib
import zipfile
from pathlib import Path


def build_wheel(root: Path, dist: str, version: str, *, entry: str = "register") -> Path:
    stem = f"shadowtrace_adapter_{dist}-{version}"
    wheel = root / f"{stem}-py3-none-any.whl"
    info = f"{stem}.dist-info"
    registration = f"[shadowtrace.adapters.v1]\nportlab = portlab:{entry}\n"
    files = {
        "portlab.py": Path(__file__).with_name("portlab.py").read_bytes(),
        f"{info}/METADATA": (
            f"Metadata-Version: 2.1\nName: shadowtrace-adapter-{dist}\nVersion: {version}\n"
        ).encode(),
        f"{info}/WHEEL": (
            b"Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        ),
        f"{info}/entry_points.txt": registration.encode(),
    }
    with zipfile.ZipFile(wheel, "w") as archive:
        records = []
        for name, data in files.items():
            archive.writestr(name, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
            records.append(f"{name},sha256={digest},{len(data)}\n")
        records.append(f"{info}/RECORD,,\n")
        archive.writestr(f"{info}/RECORD", "".join(records))

    return wheel


if __name__ == "__main__":
    import sys

    build_wheel(Path(sys.argv[1]), "portlab", "1.0.0", entry="register_smoke")
