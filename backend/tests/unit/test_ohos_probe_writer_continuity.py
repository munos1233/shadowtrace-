"""将真实 FD 回放的各类关闭写帧交给网关，复查重复补传后的行为投影。"""

import json
import os
from pathlib import Path

import pytest
from sqlalchemy import select
from test_ohos_probe_business_rework3 import harness as harness
from test_ohos_probe_timeline import frame
from test_ohos_probe_timeline import timeline_db as timeline_db

from app.db import models as m


@pytest.mark.asyncio
async def test_close_writer_round_trip(timeline_db, harness):
    path = os.environ.get("EDR_WRITER_FRAMES")
    if not path:
        pytest.skip("使用 tools/test_writer_continuity.sh --soc 生成本机夹具")
    send, _, _ = harness
    samples = {}
    for line in Path(path).read_text().splitlines():
        mode, raw = line.split(" ", 1)
        row = json.loads(raw)
        key = mode, row["payload"]["writerAttribution"]
        samples.setdefault(key, frame(row["eventId"]) | row)
    assert len(samples) == 24
    expected = {msg["eventId"]: reason for (_, reason), msg in samples.items()}
    assert len(expected) == len(samples)
    for msg in samples.values():
        await send(msg)
    await timeline_db.kw["bind"].dispose()
    for msg in reversed(list(samples.values())):
        await send(msg)
    async with timeline_db() as db:
        sources = (await db.scalars(select(m.SourceObject))).all()
        observations = (await db.scalars(select(m.BehaviorObservation))).all()
        assert len(sources) == len(observations) == len(samples)
        assert {s.source_object_id for s in sources} == expected.keys()
        assert not await db.scalar(select(m.SecurityEvent))
        for row in observations:
            reason = expected[row.source_object_id]
            attrs = row.normalized_attributes
            assert attrs["attributes"]["writer_attribution"] == reason
            candidate = reason == "writable_fd_version"
            assert attrs["subject_observation"] == ("fd_candidate" if candidate else "unattributed")
            processes = [ref for ref in row.entity_refs if ref["entity_type"] == "process"]
            assert [ref["role"] for ref in processes] == (["candidate"] if candidate else [])
            if candidate:
                assert attrs["process_start_ticks"] and attrs["process_exec_generation"]
            assert any(
                ref["role"] == "object" and ref["entity_type"] == "file" for ref in row.entity_refs
            )
    print("WRITER_POSTGRES_PASS samples=24 replayed=24 stored=24 subjects=0")
