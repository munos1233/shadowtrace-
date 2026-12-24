import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2].parent
sys.path.insert(0, str(ROOT / "scripts"))
from check_release_consistency import check_release_consistency  # noqa: E402


def test_release_head_drives_image_upgrade():
    target = check_release_consistency(ROOT)
    assert target == (ROOT / "backend/migrations/release-head").read_text().strip()


def test_frame_contract_and_binary_drift(tmp_path):
    import json

    import pytest
    from check_release_consistency import frame_digest, verify_manifest

    frames = tmp_path / "risk.ndjson"

    def write(version, size):
        rows = []
        for i in range(size):
            row = dict(
                eventId=str(i),
                msgType="SECURITY_EVENT",
                schemaVersion=version,
                payload={"commandLineSignal": {"argumentRole": "query_expression"}},
            )
            if i >= 24:
                row["execRevision"] = 2
            rows.append(json.dumps(row))
        frames.write_text("\n".join(rows))

    for bad in (("1.1", 22), ("1.0", 26)):
        write(*bad)
        with pytest.raises(ValueError):
            frame_digest(frames)
    write("1.1", 26)
    expected = {"probe_sha256": "a" * 64, "risk_frames_sha256": frame_digest(frames)}
    verify_manifest(expected, expected.copy())
    for field in expected:
        with pytest.raises(ValueError):
            verify_manifest(expected, {**expected, field: "b" * 64})
