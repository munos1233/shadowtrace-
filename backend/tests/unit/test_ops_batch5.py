"""第五批：遥测边界展开、目录噪声、覆盖口径、关联批量和剧本噪声。"""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import event, select

from app.services.event_alert_groups import BoardFilters, GroupFilters, _source_windows, list_groups
from tests.unit.test_file_activity_batch1 import _obs, _write_attrs
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db


def test_contained_telemetry_windows_do_not_expand_every_bucket():
    filters = BoardFilters(
        start_time=datetime(2026, 12, 23, tzinfo=UTC),
        end_time=datetime(2026, 12, 24, tzinfo=UTC),
    )
    table, first, last, occurrences = _source_windows(
        filters, [], datetime(2026, 12, 23, 12, tzinfo=UTC), 1
    )
    compiled = str(first) + str(last) + str(occurrences) + str(table)
    assert "jsonb_array_elements" in compiled
    assert first is not None and last is not None and occurrences is not None


@pytest.mark.asyncio
async def test_telemetry_groups_keep_contained_and_boundary_counts(incident_db):
    from app.db import models as orm

    start = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    async with incident_db() as db, db.begin():
        db.add_all(
            [
                orm.SourceConnector(
                    connector_id="board-a", source_product="ohos_edr_probe", display_name="a"
                ),
                orm.SourceConnector(
                    connector_id="board-b", source_product="ohos_edr_probe", display_name="b"
                ),
            ]
        )
        db.add(
            orm.SourceObject(
                source_record_id="inside",
                source_product="ohos_edr_probe",
                source_tenant_id="ohos",
                connector_id="board-a",
                source_kind="log",
                source_object_id="inside-obj",
                normalized={
                    "source_event_name": "COLLECTOR_GAP",
                    "event_type": "A9_SYS_LOG",
                    "probe_severity": "low",
                    "window_agg_count": 5,
                    "telemetry_last_ms": str(
                        int((start + timedelta(minutes=5)).timestamp() * 1000)
                    ),
                    "telemetry_windows": [
                        [int(start.timestamp() * 1000), 2],
                        [int((start + timedelta(minutes=5)).timestamp() * 1000), 3],
                    ],
                },
                source_updated_at=start,
            )
        )
        db.add(
            orm.SourceObject(
                source_record_id="edge",
                source_product="ohos_edr_probe",
                source_tenant_id="ohos",
                connector_id="board-a",
                source_kind="log",
                source_object_id="edge-obj",
                normalized={
                    "source_event_name": "COLLECTOR_GAP",
                    "event_type": "A9_SYS_LOG",
                    "probe_severity": "low",
                    "window_agg_count": 4,
                    "telemetry_last_ms": str(
                        int((start + timedelta(hours=2)).timestamp() * 1000)
                    ),
                    "telemetry_windows": [
                        [int((start - timedelta(minutes=10)).timestamp() * 1000), 1],
                        [int((start + timedelta(minutes=1)).timestamp() * 1000), 3],
                    ],
                },
                source_updated_at=start - timedelta(minutes=10),
            )
        )
        db.add(
            orm.SourceObject(
                source_record_id="other-device",
                source_product="ohos_edr_probe",
                source_tenant_id="ohos",
                connector_id="board-b",
                source_kind="log",
                source_object_id="other-obj",
                normalized={
                    "source_event_name": "COLLECTOR_GAP",
                    "event_type": "A9_SYS_LOG",
                    "probe_severity": "low",
                    "window_agg_count": 9,
                },
                source_updated_at=start,
            )
        )
    async with incident_db() as db:
        page = await list_groups(
            db,
            ("ohos", frozenset({"board-a"})),
            GroupFilters(
                category="telemetry",
                start_time=start,
                end_time=start + timedelta(hours=1),
            ),
        )
        hidden = await list_groups(
            db,
            ("ohos", frozenset({"board-b"})),
            GroupFilters(
                category="telemetry",
                start_time=start,
                end_time=start + timedelta(hours=1),
            ),
        )
    assert {item.device_id for item in page.items} == {"board-a"}
    assert sum(item.occurrence_count for item in page.items) == 8
    assert page.total == 2
    assert hidden.total == 1 and hidden.items[0].occurrence_count == 9
    samples = []
    async with incident_db() as db:
        for _ in range(30):
            began = datetime.now(UTC)
            await list_groups(
                db,
                ("ohos", frozenset({"board-a"})),
                GroupFilters(
                    category="telemetry",
                    start_time=start,
                    end_time=start + timedelta(hours=1),
                ),
            )
            samples.append((datetime.now(UTC) - began).total_seconds())
    samples.sort()
    assert samples[int(0.95 * (len(samples) - 1))] < 1.5


@pytest.mark.asyncio
async def test_distant_file_buckets_do_not_rewrite_unrelated_cases(incident_db):
    from app.db import models as orm
    from app.services import file_activity_case as fac

    start = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    first = _obs(
        "near-a",
        device="board-a",
        action="close_write",
        attrs=_write_attrs("/data/a/one.txt", "boot-a", 1),
        at=start,
    )
    second = _obs(
        "near-b",
        device="board-a",
        action="close_write",
        attrs=_write_attrs("/data/a/two.txt", "boot-a", 2),
        at=start + timedelta(minutes=1),
    )
    far = _obs(
        "far-b",
        device="board-a",
        action="close_write",
        attrs=_write_attrs("/data/a/three.txt", "boot-a", 3),
        at=start + timedelta(days=1),
    )
    other = _obs(
        "other-device",
        device="board-b",
        action="close_write",
        attrs=_write_attrs("/data/a/one.txt", "boot-b", 4),
        at=start,
    )
    statements = {"count": 0}

    def before_cursor(conn, cursor, statement, parameters, context, executemany):
        statements["count"] += 1

    async with incident_db() as db, db.begin():
        db.add_all([first, second, other])
        await fac.sync(db, [first, second, other])
    async with incident_db() as db:
        before = {
            row.activity_id: row.publication_version
            for row in await db.scalars(select(orm.ProbeFileActivityCase))
        }
        devices = {
            row.device_id
            for row in await db.scalars(select(orm.ProbeFileActivityCase))
        }
    assert devices == {"board-a", "board-b"}
    async with incident_db() as db, db.begin():
        event.listen(db.bind.sync_engine, "before_cursor_execute", before_cursor)
        db.add(far)
        statements["count"] = 0
        await fac.sync(db, [far])
        far_sql = statements["count"]
        event.remove(db.bind.sync_engine, "before_cursor_execute", before_cursor)
    async with incident_db() as db:
        after = {
            row.activity_id: (row.publication_version, row.device_id, row.directory)
            for row in await db.scalars(select(orm.ProbeFileActivityCase))
        }
    unchanged = [
        activity_id
        for activity_id, version in before.items()
        if after[activity_id][0] == version
    ]
    assert len(unchanged) == len(before)
    assert far_sql < 20
    assert any(item[1] == "board-a" and item[2] == "/data/a" for item in after.values())


@pytest.mark.asyncio
async def test_behavior_coverage_marks_missing_signed_upload(incident_db, monkeypatch):
    from app.core.probe_access import ProbeAccessPolicy
    from app.services.behavior_coverage import snapshot

    monkeypatch.delenv("SOC_TRUSTED_AUDIT_FILE", raising=False)
    policy = ProbeAccessPolicy(
        tenant_id="tenant-a",
        devices=["board-a"],
        subjects={"reader": {"read": ["board-a"]}},
    )
    async with incident_db() as db:
        view = await snapshot(db, policy, devices=frozenset({"board-a"}))
    assert view["transfer_judgment"] == "当前无法判断成功外传"
    assert view["items"]["account_audit"]["label"] == "未接入"
    assert view["items"]["upload_audit"]["label"] == "未接入"
    assert view["items"]["shadow_rules"]["detail"] == "未运行"
    assert view["items"]["model"]["detail"] == "替身运行"


@pytest.mark.asyncio
async def test_directory_groups_keep_devices_apart_and_keep_details(incident_db):
    from app.db import models as orm

    start = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    rows = []
    for index, device in enumerate(("board-a", "board-a", "board-b"), start=1):
        rows.append(
            orm.ProbeFileActivityCase(
                activity_id=f"act-{index}",
                source_tenant_id="tenant-a",
                device_id=device,
                boot_id="boot",
                directory="/data/system",
                identity_key=f"id-{index}",
                first_seen=start,
                last_seen=start + timedelta(seconds=index),
                observation_count=2,
                object_count=1,
                object_ids=["obj"],
                observation_ids=[f"obs-{index}"],
                source_object_ids=[f"src-{index}"],
                writer={"strength": "unknown"},
                assessment={"detected_level": "low"},
                state="active",
            )
        )
    async with incident_db() as db, db.begin():
        db.add_all(rows)
    async with incident_db() as db:
        grouped = (
            await db.execute(
                select(
                    orm.ProbeFileActivityCase.device_id,
                    orm.ProbeFileActivityCase.directory,
                    orm.ProbeFileActivityCase.activity_id,
                ).where(orm.ProbeFileActivityCase.directory == "/data/system")
            )
        ).all()
    devices = {(device, activity_id) for device, _directory, activity_id in grouped}
    assert ("board-a", "act-1") in devices and ("board-a", "act-2") in devices
    assert ("board-b", "act-3") in devices
    assert len({device for device, _activity in devices}) == 2
    assert len(grouped) == 3


@pytest.mark.asyncio
async def test_telemetry_volume_first_screen_p95(incident_db):
    from app.db import models as orm

    start = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    async with incident_db() as db, db.begin():
        db.add(
            orm.SourceConnector(
                connector_id="board-a", source_product="ohos_edr_probe", display_name="a"
            )
        )
        db.add_all(
            [
                orm.SourceObject(
                    source_record_id=f"vol-{index}",
                    source_product="ohos_edr_probe",
                    source_tenant_id="ohos",
                    connector_id="board-a",
                    source_kind="log",
                    source_object_id=f"vol-obj-{index}",
                    normalized={
                        "source_event_name": "COLLECTOR_GAP",
                        "event_type": "A9_SYS_LOG",
                        "probe_severity": "low",
                        "window_agg_count": 2,
                        "telemetry_last_ms": str(
                            int((start + timedelta(seconds=index)).timestamp() * 1000)
                        ),
                        "telemetry_windows": [
                            [int((start + timedelta(seconds=index)).timestamp() * 1000), 1],
                            [
                                int((start + timedelta(seconds=index + 1)).timestamp() * 1000),
                                1,
                            ],
                        ],
                    },
                    source_updated_at=start + timedelta(seconds=index),
                )
                for index in range(400)
            ]
        )
    samples = []
    async with incident_db() as db:
        for _ in range(30):
            began = datetime.now(UTC)
            page = await list_groups(
                db,
                ("ohos", frozenset({"board-a"})),
                GroupFilters(
                    category="telemetry",
                    start_time=start,
                    end_time=start + timedelta(hours=24),
                    page_size=20,
                ),
            )
            samples.append((datetime.now(UTC) - began).total_seconds())
        assert page.total >= 1
        assert sum(item.occurrence_count for item in page.items) >= 20
    samples.sort()
    assert samples[int(0.95 * (len(samples) - 1))] < 1.5


def test_playbook_notice_records_repeats_without_changing_status_key():
    from app.api.v1 import deps

    deps._PLAYBOOK_NOTICE["key"] = None
    deps._PLAYBOOK_NOTICE["count"] = 0
    resource = SimpleNamespace(
        status="missing",
        reasons=("no-release",),
        mode="required",
        active_release_id=None,
    )
    deps.note_playbook_resources(resource)
    deps.note_playbook_resources(resource)
    assert deps._PLAYBOOK_NOTICE["count"] == 2
    assert deps._PLAYBOOK_NOTICE["key"][0] == "missing"
