"""签发端、接收端与跨域关联共用的身份回归。只在隔离的 audit_db 运行入库用例。"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta

import pytest

from app.audit_export.contract import Authority, Record
from app.audit_export.identity import ADAPTER_OBSERVATION, PlatformIdentity, SessionBindingV2
from app.audit_export.producer import AuditExporter, ExportConfig, ExportFailure, adapt, parse_event
from app.ingestion.audit_sources import process_key

DEVICE = "station"
IDENTITY = {
    "identity_version": 2,
    "namespace": "linux",
    "local_user_id": "1000",
    "process": {
        "boot_id": "boot-A",
        "process_observer_id": "observer-A",
        "pid": 41,
        "process_start_ticks": 100,
        "process_exec_generation": 3,
    },
}
LEGACY = {
    "boot_id": "bbbbbbbb-1111-1111-1111-222222222222",
    "process_observer_id": "11-12345",
    "ohos_user_id": 100,
    "uid": 20000123,
    "pid": 41,
    "process_start_ticks": 100,
    "process_exec_generation": 3,
}


def _login(binding):
    start = datetime(2026, 12, 17, 12, tzinfo=UTC)
    return {
        "session": {
            "tenant_id": "lab",
            "device": DEVICE,
            "account": "business-user",
            "session_id": "session",
            "session_instance": "instance",
        },
        "event_id": "login",
        "kind": "login",
        "revision": 1,
        "anomalous": False,
        "outcome": "success",
        "completed_at": start.isoformat(),
        "binding": {**binding, "expires_at": (start + timedelta(minutes=10)).isoformat()},
    }


def _parse(raw):
    return parse_event(json.dumps(raw).encode())


def _record(raw):
    return adapt(_parse(raw))


def test_v1_replay_and_namespace_grants():
    grant = dict(
        tenant_id="lab",
        devices=[DEVICE],
        key_hex="d" * 64,
        products=["account_audit"],
        bind_sessions=True,
    )
    legacy = _record(_login(LEGACY))
    explicit = _record(_login({**LEGACY, "identity_version": 1}))
    # 此字节摘要取自本批修改前的签发器，防止新旧实现一起变更却互相验证通过。
    wire = legacy.model_dump_json(exclude_unset=True).encode()
    assert (
        hashlib.sha256(wire).hexdigest()
        == "db156691a5a87d1606d277ddcd401273d6b726e9eac50df1b89631f1832cca61"
    )
    assert explicit.model_dump(mode="json") == legacy.model_dump(mode="json")
    assert legacy.model_dump(mode="json")["binding"] == LEGACY | {
        "expires_at": "2026-12-17T12:10:00Z"
    }
    parts = [DEVICE, LEGACY["boot_id"], "11-12345", 20000123, 41, 100, 3]
    expected = hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()
    assert process_key(DEVICE, legacy.binding.model_dump()) == expected
    modern = _record(_login(IDENTITY))
    assert isinstance(modern.binding, SessionBindingV2)
    assert Record.model_validate_json(modern.model_dump_json(exclude_unset=True)) == modern
    assert modern.account == "business-user" and modern.binding.local_user_id == "1000"
    old = Authority.model_validate(grant)
    new = Authority.model_validate({**grant, "identity_namespaces": ["linux"]})
    both = Authority.model_validate(
        {**grant, "identity_namespaces": ["linux"], "accept_legacy_bindings": True}
    )
    assert old.allows_binding(legacy.binding) and not old.allows_binding(modern.binding)
    assert new.allows_binding(modern.binding) and not new.allows_binding(legacy.binding)
    assert both.allows_binding(legacy.binding) and both.allows_binding(modern.binding)
    assert not new.allows_binding(_record(_login({**IDENTITY, "namespace": "other"})).binding)
    assert old.allows_binding(None) and new.allows_binding(None)
    for patch in (
        {"bind_sessions": False},
        {"bind_sessions": "true"},
        {"products": ["upload_audit"]},
    ):
        with pytest.raises(ValueError):
            Authority.model_validate({**grant, **patch, "identity_namespaces": ["linux"]})
    for patch in (
        {"accept_legacy_bindings": False},
        {"accept_legacy_bindings": "true"},
        {"identity_namespaces": []},
        {"identity_namespaces": ["bad namespace"]},
    ):
        with pytest.raises(ValueError):
            Authority.model_validate(grant | patch)


def test_full_identity_only_and_no_mixed_formats():
    base = _login(IDENTITY)
    process = IDENTITY["process"]
    for invalid in (
        LEGACY | {"uid": 20200123},
        LEGACY | {"identity_version": 2},
        IDENTITY | {"identity_version": True},
        IDENTITY | {"identity_version": 3},
        IDENTITY | {"identity_version": 2.0},
        IDENTITY | {"local_user_id": 1000},
        IDENTITY | {"namespace": ""},
        IDENTITY | {"uid": 123},
        IDENTITY | {"account": "admin"},
        IDENTITY | {"device": "B"},
        IDENTITY | {"process": process | {"pid": True}},
        IDENTITY | {"process": process | {"process_exec_generation": 0}},
        *({k: v for k, v in IDENTITY.items() if k != key} for key in IDENTITY),
        *(
            IDENTITY | {"process": {k: v for k, v in process.items() if k != key}}
            for key in process
        ),
    ):
        with pytest.raises(ValueError):
            _record(_login(invalid))
    for patch in (
        {"session": {**base["session"], "session_instance": None}},
        {"outcome": "denied"},
        {"exception": "vpn"},
        {"binding": base["binding"] | {"expires_at": base["completed_at"]}},
        {"binding": base["binding"] | {"expires_at": "2026-12-17T12:15:01Z"}},
    ):
        with pytest.raises(ValueError):
            _record(base | patch)
    original = PlatformIdentity.model_validate(IDENTITY)
    key = original.process_key(DEVICE)
    assert key == process_key(DEVICE, base["binding"])
    assert key == process_key("adapter", {"device_id": DEVICE, "platform_identity": IDENTITY})
    assert key != original.process_key("other-device")
    for field, value in process.items():
        other = value + 1 if isinstance(value, int) else value + "-changed"
        identity = IDENTITY | {"process": process | {field: other}}
        assert key != PlatformIdentity.model_validate(identity).process_key(DEVICE)
    for field in ("local_user_id", "namespace"):
        assert key != PlatformIdentity.model_validate(IDENTITY | {field: "other"}).process_key(
            DEVICE
        )
    assert process_key(DEVICE, {"platform_identity": IDENTITY}) is None
    assert process_key(DEVICE, {**LEGACY, "platform_identity": {}, "device_id": DEVICE}) is None


@pytest.mark.asyncio
async def test_signed_identity_upgrade_correction_and_withdrawal(audit_db, monkeypatch, tmp_path):
    import httpx
    from fastapi import FastAPI
    from sqlalchemy import select

    from app.api.v1.source_records import _get_session_factory, service_router
    from app.db import models as m
    from app.services import cross_context
    from app.services.behavior_observation_resolver import build_behavior_observation
    from app.services.behavior_observation_service import BehaviorObservationService
    from app.services.correlation_worker import drain_once
    from tests.unit.test_core_release import events

    api = FastAPI()
    api.include_router(service_router, prefix="/api/v1")
    api.dependency_overrides[_get_session_factory] = lambda: audit_db
    config = dict(
        tenant_id="lab",
        devices=[DEVICE],
        key_hex=secrets.token_hex(32),
        products=["account_audit", "business_audit", "upload_audit"],
        bind_sessions=True,
        identity_namespaces=["linux"],
        accept_legacy_bindings=True,
    )
    registry = tmp_path / "authorities.json"
    registry.write_text(json.dumps({"suite": config}))
    monkeypatch.setenv("SOC_TRUSTED_AUDIT_FILE", str(registry))
    login, read, upload = events("binding-upgrade")
    time = datetime.fromisoformat(login["completed_at"])
    expiry = (time + timedelta(seconds=60)).isoformat()
    v1 = login | {"binding": LEGACY | {"expires_at": expiry}}
    v2 = login | {"binding": IDENTITY | {"expires_at": expiry}, "revision": 2}

    async def fact(
        name,
        attrs,
        *,
        source=ADAPTER_OBSERVATION,
        offset=30,
        tenant="lab",
        unverified=False,
        kind="log",
    ):
        at = time + timedelta(seconds=offset)
        raw = m.SourceObject(
            source_record_id=name,
            source_product="sdk",
            source_tenant_id=tenant,
            connector_id="adapter" if source else DEVICE,
            source_kind=kind,
            source_object_id=name,
            source_object_type=source,
            source_updated_at=at,
            ingested_at=at,
            current_state_version=1,
            normalized={"action": "connect", "logged_at": at.isoformat(), **attrs},
        )
        observation = build_behavior_observation(
            row=raw, detection_scope_id="test-scope", scope_binding_unverified=unverified
        )
        async with audit_db() as db, db.begin():
            await BehaviorObservationService(audit_db).persist_in_session(db, observation)
        return observation.observation_id

    async def snapshot(*, retired=False):
        for _ in range(12):
            if not await drain_once(audit_db):
                break
        async with audit_db() as db:
            assert not await db.scalar(
                select(m.CorrelationEntry).where(m.CorrelationEntry.ready_at.is_not(None))
            )
            assert not await db.scalar(select(m.Action))
            if retired:
                assert not await db.scalar(select(m.CrossDomainIncident))
                assert await db.scalar(select(m.IncidentRevision))
                return None
            return (await db.scalars(select(m.CrossDomainIncident))).one()

    def bound(case):
        return {step["source_id"] for step in case.timeline if step["source_class"] == "sdk"}

    async with AuditExporter(
        ExportConfig(**config, issuer="suite", origin="https://test.invalid")
    ) as client:
        await client._client.aclose()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api)) as local:
            client._client = local
            await client.send(_parse(upload))
            initial = await client.send(_parse(v1))
            assert not initial["duplicate"] and (await client.send(_parse(v1)))["duplicate"]
            v1_observed = {
                **LEGACY,
                "device_id": DEVICE,
                "attributes": {"device_id": DEVICE},
                "user_id": 100,
                "subject_observation": "kernel_event",
            }
            legacy = await fact("v1", v1_observed, source=None)
            for idx, change in enumerate(
                (
                    {"attributes": {"device_id": DEVICE, "pid": 42}},
                    {"attributes": {"device_id": DEVICE, "platform_identity": IDENTITY}},
                    {"identity_version": 2},
                    {"ohos_user_id": 101},
                    {"user_id": 101},
                )
            ):
                await fact(f"legacy-weak-{idx}", v1_observed | change, source=None)
            await client.send(_parse(read))
            first = await snapshot()
            assert bound(first) == {legacy}
            with pytest.raises(ExportFailure) as changed:
                await client.send(_parse(v2 | {"revision": 1}))
            assert changed.value.status == 409
            registry.write_text(json.dumps({"suite": config | {"identity_namespaces": ["other"]}}))
            with pytest.raises(ExportFailure) as refused:
                await client.send(_parse(v2))
            assert refused.value.status == 403
            registry.write_text(json.dumps({"suite": config}))
            corrected = await client.send(_parse(v2))
            assert corrected["source_record_id"] == initial["source_record_id"]
            assert (await client.send(_parse(v2)))["duplicate"]
            second = await snapshot()
            assert second.incident_id == first.incident_id and not bound(second)
            with pytest.raises(ExportFailure) as stale:
                await client.send(_parse(v1))
            assert stale.value.status == 409

            attrs = dict(
                device_id=DEVICE,
                platform_identity=IDENTITY,
                subject_observation="kernel_event",
                process_identity_timing="at_event",
            )
            good = await fact("good", attrs)
            snapshot_fact = await fact(
                "snapshot",
                attrs
                | {
                    "subject_observation": "proc_snapshot",
                    "process_identity_timing": "snapshot",
                },
            )
            await fact("expired", attrs, offset=60)
            await fact("before", attrs, offset=-1)
            await fact("unsigned", attrs, source="manual")
            await fact("unverified", attrs, unverified=True)
            await fact("wrong-kind", attrs, kind="alert")
            await fact("wrong-tenant", attrs, tenant="another")
            for idx, change in enumerate(
                (
                    {"subject_observation": "fd_candidate"},
                    {"process_identity_timing": "live_lookup"},
                    {"device_id": "another"},
                    {"user_id": 1000},
                    {"account_session_id": "foreign"},
                    {"attributes": {"pid": 42}},
                    {"platform_identity": IDENTITY | {"namespace": "another"}},
                    {"platform_identity": IDENTITY | {"local_user_id": "1001"}},
                    {
                        "platform_identity": IDENTITY
                        | {"process": IDENTITY["process"] | {"process_exec_generation": 4}}
                    },
                    {
                        "platform_identity": IDENTITY
                        | {"process": IDENTITY["process"] | {"pid": 41.0}}
                    },
                )
            ):
                await fact(f"weak-{idx}", attrs | change)
            third = await snapshot()
            assert third.incident_id == first.incident_id
            assert bound(third) == {good, snapshot_fact}
            assert (
                third.publication_version > second.publication_version > first.publication_version
            )
            async with audit_db() as db:
                for device, expected in ((DEVICE, True), ("adapter", False), ("other", False)):
                    scope = frozenset([device])
                    check = cross_context.readable(
                        m.CrossDomainIncident.observation_ids, "lab", scope
                    )
                    assert (
                        await db.scalar(select(check).select_from(m.CrossDomainIncident))
                        is expected
                    )

            # 双登录只撤掉有绑定的一条。另一条仍独立支撑业务链，但不能继续补入端侧事实。
            independent = login | {
                "event_id": "independent",
                "completed_at": (time + timedelta(seconds=5)).isoformat(),
            }
            await client.send(_parse(independent))
            withdrawal = dict(
                session=login["session"],
                event_id=login["event_id"],
                kind="withdraw",
                completed_at=login["completed_at"],
                revision=3,
                previous_action="anomalous_login",
            )
            await client.send(_parse(withdrawal))
            assert (await client.send(_parse(withdrawal)))["duplicate"]
            remaining = await snapshot()
            assert not bound(remaining)
            assert "sensitive-untrusted-upload-v1" in remaining.sequence_ids
            # 组合规则要求登录、敏感访问和外发。最后一次登录撤销后整案应作废。
            await client.send(
                _parse(
                    withdrawal
                    | {
                        "event_id": independent["event_id"],
                        "completed_at": independent["completed_at"],
                        "revision": 2,
                    }
                )
            )
            await snapshot(retired=True)
