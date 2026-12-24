"""独立检查 SOC 发行基线，联合发行时另核对探针产物、实帧和已审核清单。"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from check_migration_revisions import check_revisions
from release_baseline import LOCK, digest, inventory

ROOT = Path(__file__).resolve().parents[1]
FRAME_VERSION = "1.1"
RISK_FRAME_COUNT = 26


def check_release_consistency(root: Path = ROOT) -> str:
    files = inventory(root)
    target = check_revisions(root, files)
    if digest(files) != (root / LOCK).read_text(encoding="ascii").strip():
        raise ValueError("SOC 发行基线与当前工作树不一致")
    return target


def frame_digest(path: Path) -> str:
    if not 0 < path.stat().st_size <= 16 * 1024 * 1024:
        raise ValueError("校准帧文件大小异常")
    raw = path.read_bytes()
    rows = [json.loads(line) for line in raw.splitlines()]
    if len(rows) != RISK_FRAME_COUNT or any(
        not isinstance(r, dict)
        or r.get("schemaVersion") != FRAME_VERSION
        or r.get("msgType") != "SECURITY_EVENT"
        or not r.get("eventId")
        for r in rows
    ):
        raise ValueError("校准帧数量或协议版本不匹配")
    tail = rows[22:]
    if (
        any(
            r.get("payload", {}).get("commandLineSignal", {}).get("argumentRole")
            != "query_expression"
            for r in tail
        )
        or sum("execRevision" in r for r in tail) != 2
    ):
        raise ValueError("缺少查询参数修订样本")
    return hashlib.sha256(raw).hexdigest()


def manifest(probe: Path, frames: Path, root: Path = ROOT) -> dict:
    target = check_release_consistency(root)
    with probe.open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            raise ValueError("需要实际的 ELF 探针产物")
        stream.seek(0)
        binary = hashlib.file_digest(stream, "sha256").hexdigest()
    return {
        "soc_sha256": (root / LOCK).read_text().strip(),
        "migration_head": target,
        "probe_sha256": binary,
        "security_event_schema": FRAME_VERSION,
        "risk_frame_count": RISK_FRAME_COUNT,
        "risk_frames_sha256": frame_digest(frames),
    }


def verify_manifest(expected: dict, actual: dict):
    if actual != expected:
        raise ValueError("联合发行清单不匹配")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path)
    parser.add_argument("--frames", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--candidate", action="store_true")
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    if not any(vars(args).values()):
        print("SOC_BASELINE_PASS", check_release_consistency())
        return
    if not (args.probe and args.frames and (args.verify or args.candidate)):
        parser.error("联合发行需要 --probe、--frames 和 --candidate 或 --verify")
    actual = manifest(args.probe, args.frames)
    if args.verify:
        verify_manifest(json.loads(args.verify.read_text()), actual)
        print("SOC_PROBE_MANIFEST_PASS", actual["soc_sha256"])
    else:
        print(json.dumps(actual, indent=2))


if __name__ == "__main__":
    main()
