"""第一批证据窗口、写者证明、完整桶重算和历史补算。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import models
from app.services import file_activity_case as fac
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db

START = datetime(2026, 12, 23, 12, 32, 0, tzinfo=UTC)
DIR = "/data/local/tmp/soccheck23_YGmzFajn/sample"
ORG = "/data/local/tmp/soccheck23_YGmzFajn/organize"
BOOT_A = "36f4c10e-b90a-4af1-9b36-cab8fa2db138"
BOOT_B = "8584b0b8-9793-4757-a8ac-690df27b49ce"


def _obs(
    oid: str,
    *,
    device: str,
    action: str,
    attrs: dict,
    at: datetime,
    source: str | None = None,
    supersedes: str | None = None,
) -> models.BehaviorObservation:
    digest = f"hash-{oid}"
    return models.BehaviorObservation(
        observation_id=oid,
        source_tenant_id="tenant-a",
        detection_scope_id="scope-a",
        source_product="ohos_probe",
        connector_id=device,
        source_kind="alert",
        source_object_id=source or f"src-{oid}",
        source_revision=1,
        source_ref={"source_object_id": source or f"src-{oid}"},
        observed_at=at,
        ingested_at=at,
        entity_refs=[],
        action=action,
        category="file",
        normalized_attributes=attrs,
        schema_version="1.0",
        projection_schema_version="1.0",
        content_hash=digest,
        observation_hash=digest,
        idempotency_key=oid,
        provenance={"source_record_id": source or f"src-{oid}"},
        supersedes_observation_id=supersedes,
    )


def _write_attrs(path: str, boot: str, index: int, **extra) -> dict:
    nested = {
        "boot_id": boot,
        "file_path": path,
        "fileObjectId": extra.pop("object_id", f"2049:{index}"),
        "directory": path.rsplit("/", 1)[0],
        **extra,
    }
    return {
        "source_event_name": extra.get("source_event_name", "FILE_CLOSE_WRITE"),
        "file_path": path,
        "boot_id": boot,
        "attributes": nested,
    }


def _signal_attrs(
    *,
    directory: str,
    boot: str,
    reason: str,
    severity: str,
    supported: int,
    overlap: int,
    first: datetime,
    last: datetime,
    risk: str,
    sample_missed: int = 0,
    high_ids: list[str] | None = None,
    move_ids: list[str] | None = None,
    pairs: list[dict] | None = None,
    top_reason: str | None = None,
) -> dict:
    nested = {
        "reason": reason,
        "riskBasis": risk,
        "supportedObjects": supported,
        "overlapObjects": overlap,
        "directory": directory,
        "boot_id": boot,
        "firstMs": int(first.timestamp() * 1000),
        "lastMs": int(last.timestamp() * 1000),
        "groupMs": int(last.timestamp() * 1000),
        "sampleMissed": sample_missed,
        "samplePending": 0,
        "missingIdentity": 0,
        "probe_severity": severity,
        "highEntropyIds": high_ids or [],
        "representativeIds": (high_ids or []) + (move_ids or []),
        "objectPairs": pairs or [],
        "evidenceTruncated": False,
    }
    top = {
        "source_event_name": "RANSOMWARE_ACTIVITY",
        "file_path": directory,
        "boot_id": boot,
        "probe_severity": severity,
        "attributes": nested,
    }
    if top_reason is not None:
        top["reason"] = top_reason
    return top


def _plain_record(index: int, at: datetime, **kwargs) -> dict:
    path = f"{DIR}/part{index}.bin"
    attrs = _write_attrs(path, BOOT_A, index, **kwargs)
    return {
        "observation_id": f"obs-{index}",
        "source_object_id": f"src-{index}",
        "tenant": "tenant-a",
        "device": "board-a",
        "boot_id": BOOT_A,
        "kind": "write",
        "path": path,
        "directory": DIR,
        "bucket": fac.bucket_of(at),
        "observed_at": at,
        "object_id": attrs["attributes"]["fileObjectId"],
        "attrs": attrs,
    }


def test_json_encoded_reference_lists_are_accepted():
    attrs = _signal_attrs(
        directory=DIR,
        boot=BOOT_A,
        reason="combined",
        severity="critical",
        supported=3,
        overlap=3,
        first=START,
        last=START + timedelta(seconds=4),
        risk="same_object_combination",
        high_ids=["w1", "w2", "w3"],
        move_ids=["m1", "m2", "m3"],
        pairs=[
            {"writeId": "w1", "moveId": "m1", "writeAfterMove": False},
            {"writeId": "w2", "moveId": "m2", "writeAfterMove": False},
            {"writeId": "w3", "moveId": "m3", "writeAfterMove": False},
        ],
    )
    attrs["attributes"]["highEntropyIds"] = '["w1","w2","w3"]'
    attrs["attributes"]["representativeIds"] = '["w1","m1","w2","m2","w3","m3"]'
    attrs["attributes"]["objectPairs"] = (
        '[{"writeId":"w1","moveId":"m1","writeAfterMove":false},'
        '{"writeId":"w2","moveId":"m2","writeAfterMove":false},'
        '{"writeId":"w3","moveId":"m3","writeAfterMove":false}]'
    )
    rows = []
    for index, source in enumerate(("w1", "m1", "w2", "m2", "w3", "m3"), start=1):
        pair_idx = (index + 1) // 2
        is_move = source.startswith("m")
        write_path = f"{DIR}/part{pair_idx}.bin"
        if is_move:
            move_path = f"{write_path}.enc"
            attrs_row = {
                "source_event_name": "FILE_MOVED_TO",
                "file_path": move_path,
                "boot_id": BOOT_A,
                "attributes": {
                    "boot_id": BOOT_A,
                    "file_path": move_path,
                    "fromPath": write_path,
                    "fileObjectId": f"2049:{pair_idx}",
                    "directory": DIR,
                },
            }
            row = {
                **_plain_record(index, START + timedelta(milliseconds=index)),
                "kind": "rename",
                "path": move_path,
                "attrs": attrs_row,
            }
        else:
            row = _plain_record(index, START + timedelta(milliseconds=index))
            row["path"] = write_path
            row["attrs"]["file_path"] = write_path
            row["attrs"]["attributes"]["file_path"] = write_path
        row["source_object_id"] = source
        row["object_id"] = f"2049:{pair_idx}"
        rows.append(row)
    rows.append(
        {
            **_plain_record(9, START + timedelta(seconds=4)),
            "kind": "ransomware",
            "attrs": attrs,
            "path": DIR,
            "directory": DIR,
            "source_object_id": "sig",
        }
    )
    case = fac.build_case(rows)
    assert case["assessment"]["detected_level"] == "critical"
    assert case["assessment"]["verified_objects"] == 3


def test_nested_empty_default_still_reads_combined_reason():
    attrs = _signal_attrs(
        directory=DIR,
        boot=BOOT_A,
        reason="combined",
        severity="critical",
        supported=3,
        overlap=3,
        first=START,
        last=START + timedelta(seconds=4),
        risk="same_object_combination",
        sample_missed=11,
    )
    assert fac._nested(attrs, "reason", "") == "combined"
    case = fac.build_case(
        [
            {
                **_plain_record(1, START + timedelta(seconds=1)),
                "kind": "ransomware",
                "attrs": attrs,
                "path": DIR,
                "directory": DIR,
                "rule_window": (
                    int(START.timestamp() * 1000),
                    int((START + timedelta(seconds=4)).timestamp() * 1000),
                ),
            }
        ]
    )
    assert case is not None
    assert case["assessment"]["detected_level"] == "critical"
    assert case["assessment"]["supported_objects"] == 3
    assert case["assessment"]["automatic_action_allowed"] is False
    assert case["assessment"]["pending_verification"] is True


def test_same_extension_context_is_kept_and_not_raised_to_critical():
    attrs = _signal_attrs(
        directory=ORG,
        boot=BOOT_A,
        reason="bulk_rename",
        severity="medium",
        supported=0,
        overlap=0,
        first=START,
        last=START + timedelta(seconds=2),
        risk="same_extension",
        sample_missed=15,
    )
    result = fac.ransomware_assessment(attrs)
    assert result["detected_level"] == "medium"
    assert "same_extension" in result["false_positive_contexts"]
    assert result["original_level"] == "medium"


def test_later_ordinary_rename_does_not_override_combined():
    combined = _signal_attrs(
        directory=DIR,
        boot=BOOT_A,
        reason="combined",
        severity="critical",
        supported=3,
        overlap=3,
        first=START,
        last=START + timedelta(seconds=4),
        risk="same_object_combination",
    )
    rename = _signal_attrs(
        directory=DIR,
        boot=BOOT_A,
        reason="bulk_rename",
        severity="medium",
        supported=0,
        overlap=0,
        first=START + timedelta(seconds=5),
        last=START + timedelta(seconds=6),
        risk="same_extension",
    )
    rows = [
        {
            **_plain_record(1, START + timedelta(seconds=2)),
            "kind": "ransomware",
            "attrs": combined,
            "directory": DIR,
            "path": DIR,
        },
        {
            **_plain_record(2, START + timedelta(seconds=6)),
            "kind": "ransomware",
            "attrs": rename,
            "directory": DIR,
            "path": DIR,
            "observation_id": "obs-rename",
        },
    ]
    case = fac.build_case(rows)
    assert case["assessment"]["detected_level"] == "critical"
    assert case["assessment"]["reason"] == "combined"
    assert {item["reason"] for item in case["assessment"]["signals"]} == {"combined", "bulk_rename"}


def test_conflicting_nested_reason_does_not_pick_higher_risk():
    attrs = _signal_attrs(
        directory=DIR,
        boot=BOOT_A,
        reason="bulk_rename",
        severity="medium",
        supported=0,
        overlap=0,
        first=START,
        last=START + timedelta(seconds=2),
        risk="same_extension",
        top_reason="combined",
    )
    result = fac.ransomware_assessment(attrs)
    assert result["risk_basis"] == "field_conflict"
    assert result["detected_level"] == "medium"
    assert "reason" in result["field_conflicts"]


def test_proc_snapshot_is_candidate_not_confirmed_writer():
    row = _plain_record(
        1,
        START,
        pid=77,
        process_start_ticks=100,
        process_exec_generation=1,
        process_observer_id="observer-a",
        subject_observation="proc_snapshot",
        writer_attribution="not_observed",
    )
    result = fac.writer_attribution([row])
    assert result["strength"] == "candidate"
    assert result["candidates"][0]["strength"] == "candidate"


def test_same_object_kernel_write_can_confirm_writer():
    row = _plain_record(
        1,
        START,
        pid=77,
        process_start_ticks=100,
        process_exec_generation=1,
        process_observer_id="observer-a",
        writer_attribution="kernel_event",
        subject_observation="kernel_event",
    )
    result = fac.writer_attribution([row])
    assert result["strength"] == "confirmed"


def test_directory_writer_does_not_extend_to_other_object():
    confirmed = _plain_record(
        1,
        START,
        pid=77,
        process_start_ticks=100,
        process_exec_generation=1,
        process_observer_id="observer-a",
        writer_attribution="direct_process",
        object_id="2049:1",
    )
    other = _plain_record(2, START + timedelta(milliseconds=5), object_id="2049:2")
    result = fac.writer_attribution([confirmed, other])
    assert result["strength"] != "confirmed"
    assessment = fac.ransomware_assessment(
        {
            "reason": "combined",
            "supportedObjects": 3,
            "overlapObjects": 3,
        },
        writer=result,
    )
    assert assessment["detected_level"] == "critical"
    assert assessment["automatic_action_allowed"] is False


def test_source_truncation_is_visible_when_objects_are_few():
    rows = []
    for index in range(65):
        row = _plain_record(index, START + timedelta(milliseconds=index))
        row["object_id"] = "2049:shared"
        row["source_object_id"] = f"src-{index}"
        rows.append(row)
    case = fac.build_case(rows)
    assert case["object_count"] == 1
    assert case["source_object_count"] == 65
    assert len(case["source_object_ids"]) == 65
    assert case["evidence_truncated"] is True


def test_missing_boot_ids_do_not_share_persist_identity():
    first = _plain_record(1, START)
    second = _plain_record(2, START + timedelta(milliseconds=1))
    first["boot_id"] = ""
    second["boot_id"] = ""
    left = fac.build_case([first])
    right = fac.build_case([second])
    assert left["activity_id"] != right["activity_id"]
    assert left["identity_key"] != right["identity_key"]


async def _seed_board_window(db, device: str, boot: str, supported: int, verified: int):
    writes = []
    high_ids = []
    move_ids = []
    pairs = []
    for index in range(verified):
        path = f"{DIR}/part{index}.bin"
        source = f"{device[-4:]}-w{index}"
        high_ids.append(source)
        writes.append(
            _obs(
                f"{device[-4:]}-obs-w{index}",
                device=device,
                action="close_write",
                source=source,
                at=START + timedelta(seconds=16, milliseconds=index),
                attrs=_write_attrs(path, boot, index),
            )
        )
        move_source = f"{device[-4:]}-m{index}"
        move_ids.append(move_source)
        writes.append(
            _obs(
                f"{device[-4:]}-obs-m{index}",
                device=device,
                action="rename",
                source=move_source,
                at=START + timedelta(seconds=17, milliseconds=index),
                attrs={
                    "source_event_name": "FILE_MOVED_TO",
                    "file_path": path + ".enc",
                    "boot_id": boot,
                    "attributes": {
                        "boot_id": boot,
                        "file_path": path + ".enc",
                        "fromPath": path,
                        "fileObjectId": f"2049:{index}",
                        "directory": DIR,
                    },
                },
            )
        )
        pairs.append({"writeId": source, "moveId": move_source, "writeAfterMove": False})
    first = START + timedelta(seconds=16)
    last = START + timedelta(seconds=21)
    signal = _obs(
        f"{device[-4:]}-combined",
        device=device,
        action="ransomware_signal",
        at=last,
        attrs=_signal_attrs(
            directory=DIR,
            boot=boot,
            reason="combined",
            severity="critical",
            supported=supported,
            overlap=supported,
            first=first,
            last=last,
            risk="same_object_combination",
            sample_missed=3,
            high_ids=high_ids,
            move_ids=move_ids,
            pairs=pairs,
        ),
    )
    organize = _obs(
        f"{device[-4:]}-organize",
        device=device,
        action="ransomware_signal",
        at=START + timedelta(seconds=3),
        attrs=_signal_attrs(
            directory=ORG,
            boot=boot,
            reason="bulk_rename",
            severity="medium",
            supported=0,
            overlap=0,
            first=START + timedelta(seconds=1),
            last=START + timedelta(seconds=3),
            risk="same_extension",
            sample_missed=15,
        ),
    )
    db.add_all([*writes, signal, organize])
    return signal, organize


@pytest.mark.asyncio
async def test_f01_nested_combined_samples_align_per_device(incident_db):
    async with incident_db() as db, db.begin():
        await _seed_board_window(db, "OpenHarmony 3.2-0027160edb65", BOOT_A, 3, 3)
        await _seed_board_window(db, "OpenHarmony 3.2-95d80d7b7c0c", BOOT_B, 4, 3)
    async with incident_db() as db, db.begin():
        rows = list(await db.scalars(select(models.BehaviorObservation)))
        await fac.sync(db, rows)
    async with incident_db() as db:
        cases = list(await db.scalars(select(models.ProbeFileActivityCase)))
        combined = [
            row
            for row in cases
            if row.directory == DIR and (row.assessment or {}).get("reason") == "combined"
        ]
        organize = [
            row
            for row in cases
            if row.directory == ORG and (row.assessment or {}).get("reason") == "bulk_rename"
        ]
        assert len(combined) == 2
        assert {row.device_id[-4:] for row in combined} == {"db65", "7c0c"}
        by_dev = {row.device_id[-4:]: row for row in combined}
        assert by_dev["db65"].assessment["detected_level"] == "critical"
        assert by_dev["7c0c"].assessment["detected_level"] == "critical"
        assert by_dev["db65"].assessment["supported_objects"] == 3
        assert by_dev["7c0c"].assessment["supported_objects"] == 4
        assert by_dev["db65"].assessment["verified_objects"] == 3
        assert by_dev["7c0c"].assessment["verified_objects"] == 3
        assert by_dev["db65"].writer["strength"] in {"unknown", "pid_only", "candidate"}
        assert all(row.assessment["detected_level"] == "medium" for row in organize)
        assert all(
            "same_extension" in row.assessment["false_positive_contexts"] for row in organize
        )


@pytest.mark.asyncio
async def test_f02_withdraw_and_restore_combined_signal(incident_db):
    async with incident_db() as db, db.begin():
        signal, _organize = await _seed_board_window(
            db, "OpenHarmony 3.2-0027160edb65", BOOT_A, 3, 3
        )
        await db.flush()
        rows = list(await db.scalars(select(models.BehaviorObservation)))
        await fac.sync(db, rows)
    async with incident_db() as db:
        stored = next(
            row
            for row in await db.scalars(select(models.ProbeFileActivityCase))
            if row.directory == DIR and (row.assessment or {}).get("reason") == "combined"
        )
        assert stored.assessment["detected_level"] == "critical"
        version = stored.publication_version
    correction = _obs(
        "db65-combined-withdrawn",
        device="OpenHarmony 3.2-0027160edb65",
        action="process_exit",
        at=START + timedelta(seconds=22),
        attrs={"source_event_name": "PROC_EXIT"},
        supersedes="db65-combined",
    )
    async with incident_db() as db, db.begin():
        db.add(correction)
        original = await db.get(models.BehaviorObservation, "db65-combined")
        await fac.sync(db, [original, correction])
    async with incident_db() as db:
        stored = await db.scalar(
            select(models.ProbeFileActivityCase).where(
                models.ProbeFileActivityCase.directory == DIR,
                models.ProbeFileActivityCase.assessment["reason"].astext == "combined",
            )
        )
        remaining = list(
            await db.scalars(
                select(models.ProbeFileActivityCase).where(
                    models.ProbeFileActivityCase.directory == DIR,
                    models.ProbeFileActivityCase.state == "active",
                )
            )
        )
        withdrawn = stored is None or stored.state == "withdrawn"
        assert withdrawn or stored.assessment.get("reason") != "combined"
        assert all((row.assessment or {}).get("detected_level") != "critical" for row in remaining)
    restored = _obs(
        "db65-combined-restored",
        device="OpenHarmony 3.2-0027160edb65",
        action="ransomware_signal",
        at=START + timedelta(seconds=21),
        attrs=_signal_attrs(
            directory=DIR,
            boot=BOOT_A,
            reason="combined",
            severity="critical",
            supported=3,
            overlap=3,
            first=START + timedelta(seconds=16),
            last=START + timedelta(seconds=21),
            risk="same_object_combination",
        ),
    )
    async with incident_db() as db, db.begin():
        db.add(restored)
        await fac.sync(db, [restored])
    async with incident_db() as db:
        active = [
            row
            for row in await db.scalars(select(models.ProbeFileActivityCase))
            if row.directory == DIR and row.state == "active"
        ]
        assert any(row.assessment.get("detected_level") == "critical" for row in active)
        assert version >= 1


@pytest.mark.asyncio
async def test_f03_complete_bucket_late_event_and_replay(incident_db):
    base = datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
    path = f"{DIR}/note.txt"
    rows = [
        _obs(
            "t1",
            device="board-a",
            action="close_write",
            at=base + timedelta(seconds=1),
            attrs=_write_attrs(path, BOOT_A, 1),
        ),
        _obs(
            "t8",
            device="board-a",
            action="close_write",
            at=base + timedelta(seconds=8),
            attrs=_write_attrs(path, BOOT_A, 8),
        ),
    ]
    async with incident_db() as db, db.begin():
        db.add_all(rows)
        await fac.sync(db, rows)
    async with incident_db() as db:
        first = await db.scalar(select(models.ProbeFileActivityCase))
        assert first.observation_count == 2
        assert first.publication_version == 1
        activity_id = first.activity_id
    later = _obs(
        "t15",
        device="board-a",
        action="close_write",
        at=base + timedelta(seconds=15),
        attrs=_write_attrs(path, BOOT_A, 15),
    )
    async with incident_db() as db, db.begin():
        db.add(later)
        await fac.sync(db, [later])
    async with incident_db() as db:
        original = await db.get(models.ProbeFileActivityCase, activity_id)
        assert original.observation_count == 2
        assert original.publication_version == 1
        assert original.state == "active"
    late = _obs(
        "t2",
        device="board-a",
        action="close_write",
        at=base + timedelta(seconds=2),
        attrs=_write_attrs(path, BOOT_A, 2),
    )
    async with incident_db() as db, db.begin():
        db.add(late)
        await fac.sync(db, [late])
    async with incident_db() as db:
        original = await db.get(models.ProbeFileActivityCase, activity_id)
        assert original.observation_count == 3
        assert original.publication_version == 2
    async with incident_db() as db, db.begin():
        await fac.sync(db, [late])
    async with incident_db() as db:
        original = await db.get(models.ProbeFileActivityCase, activity_id)
        assert original.publication_version == 2
        rebuilt = await fac.rebuild(db)
        assert rebuilt >= 2
    async with incident_db() as db:
        original = await db.get(models.ProbeFileActivityCase, activity_id)
        assert original.observation_count == 3
        assert original.publication_version == 2


@pytest.mark.asyncio
async def test_missing_boot_persists_two_rows_without_unique_conflict(incident_db):
    rows = []
    for index in (1, 2):
        attrs = _write_attrs(f"{DIR}/x{index}.txt", "", index)
        attrs.pop("boot_id", None)
        attrs["attributes"].pop("boot_id", None)
        rows.append(
            _obs(
                f"noboot-{index}",
                device="board-a",
                action="close_write",
                at=START + timedelta(milliseconds=index),
                attrs=attrs,
            )
        )
    factory = incident_db
    async with factory() as db, db.begin():
        db.add_all(rows)
        await fac.sync(db, rows)
    async with factory() as db:
        stored = list(await db.scalars(select(models.ProbeFileActivityCase)))
        assert len(stored) == 2
        assert stored[0].activity_id != stored[1].activity_id

    engine = factory.kw["bind"]
    quiet = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    async with quiet() as db, db.begin():
        await fac.rebuild(db)
    async with quiet() as db:
        stored = list(
            await db.scalars(
                select(models.ProbeFileActivityCase).where(
                    models.ProbeFileActivityCase.state == "active"
                )
            )
        )
        assert len(stored) == 2


@pytest.mark.asyncio
async def test_backfill_resumes_and_second_pass_is_idempotent(incident_db):
    rows = [
        _obs(
            f"hist-{index}",
            device="board-a",
            action="close_write",
            at=START + timedelta(seconds=index),
            attrs=_write_attrs(f"{DIR}/h{index}.txt", BOOT_A, index),
        )
        for index in range(6)
    ]
    async with incident_db() as db, db.begin():
        db.add_all(rows)
    async with incident_db() as db, db.begin():
        first = await fac.backfill_batch(db, tenant_id="tenant-a", device_id="board-a", limit=2)
        assert first["processed"] == 2
        assert first["done"] is False
    async with incident_db() as db, db.begin():
        second = await fac.backfill_batch(db, tenant_id="tenant-a", device_id="board-a", limit=2)
        assert second["processed"] == 2
    async with incident_db() as db, db.begin():
        third = await fac.backfill_batch(db, tenant_id="tenant-a", device_id="board-a", limit=2)
        assert third["processed"] == 2
        fourth = await fac.backfill_batch(db, tenant_id="tenant-a", device_id="board-a", limit=2)
        assert fourth["processed"] == 0
        assert fourth["done"] is True
    async with incident_db() as db:
        cases = list(
            await db.scalars(
                select(models.ProbeFileActivityCase).where(
                    models.ProbeFileActivityCase.state == "active"
                )
            )
        )
        versions = {row.activity_id: row.publication_version for row in cases}
        assert cases
    async with incident_db() as db, db.begin():
        progress = await db.get(
            models.ProbeFileActivityBackfill, ("tenant-a", "board-a", fac.ALGORITHM_VERSION)
        )
        progress.state = "running"
        progress.cursor_observed_at = None
        progress.cursor_observation_id = None
        progress.processed_count = 0
    async with incident_db() as db, db.begin():
        while True:
            result = await fac.backfill_batch(
                db, tenant_id="tenant-a", device_id="board-a", limit=10
            )
            if result["done"]:
                break
    async with incident_db() as db:
        cases = list(
            await db.scalars(
                select(models.ProbeFileActivityCase).where(
                    models.ProbeFileActivityCase.state == "active"
                )
            )
        )
        assert {row.activity_id: row.publication_version for row in cases} == versions


@pytest.mark.asyncio
async def test_evidence_continuation_returns_truncated_sources(incident_db):
    rows = [
        _obs(
            f"srcpage-{index}",
            device="board-a",
            action="close_write",
            at=START + timedelta(milliseconds=index),
            attrs=_write_attrs(f"{DIR}/same.txt", BOOT_A, 1, object_id="2049:shared"),
        )
        for index in range(65)
    ]
    async with incident_db() as db, db.begin():
        db.add_all(rows)
        await fac.sync(db, rows)
    async with incident_db() as db:
        stored = await db.scalar(select(models.ProbeFileActivityCase))
        view = fac.case_view(stored)
        assert view["source_object_count"] == 65
        assert view["truncation"]["sources"]["truncated"] is True
        page = await fac.evidence_page(db, stored, "sources", page=1, page_size=50)
        rest = await fac.evidence_page(db, stored, "sources", page=2, page_size=50)
        ids = set(page["items"]) | set(rest["items"])
        assert page["total"] == 65
        assert len(ids) == 65


@pytest.mark.asyncio
async def test_f04_pid_reuse_and_cross_object_snapshot_stay_unconfirmed(incident_db):
    first = _write_attrs(
        f"{DIR}/a.txt",
        BOOT_A,
        1,
        pid=77,
        process_start_ticks=100,
        process_exec_generation=1,
        process_observer_id="observer-a",
        writer_attribution="direct_process",
        object_id="2049:1",
    )
    second = _write_attrs(
        f"{DIR}/b.txt",
        BOOT_A,
        2,
        pid=77,
        process_start_ticks=200,
        process_exec_generation=1,
        process_observer_id="observer-a",
        subject_observation="proc_snapshot",
        writer_attribution="not_observed",
        object_id="2049:2",
    )
    signal = _signal_attrs(
        directory=DIR,
        boot=BOOT_A,
        reason="combined",
        severity="critical",
        supported=3,
        overlap=3,
        first=START,
        last=START + timedelta(seconds=2),
        risk="same_object_combination",
    )
    rows = [
        _obs("w-a", device="board-a", action="close_write", at=START, attrs=first),
        _obs(
            "w-b",
            device="board-a",
            action="close_write",
            at=START + timedelta(milliseconds=10),
            attrs=second,
        ),
        _obs(
            "sig",
            device="board-a",
            action="ransomware_signal",
            at=START + timedelta(seconds=2),
            attrs=signal,
        ),
    ]
    async with incident_db() as db, db.begin():
        db.add_all(rows)
        await fac.sync(db, rows)
    async with incident_db() as db:
        stored = [
            row
            for row in await db.scalars(select(models.ProbeFileActivityCase))
            if row.directory == DIR
        ]
        target = next(row for row in stored if row.assessment.get("reason") == "combined")
        assert target.assessment["detected_level"] == "critical"
        assert target.writer["strength"] != "confirmed"
        assert target.assessment["automatic_action_allowed"] is False
