"""外部 SDK 日志、签名业务审计与案件重算共同回放。仅使用 audit_db 隔离库。"""

import json
import secrets
from dataclasses import replace
from datetime import datetime, timedelta
from importlib import import_module
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from app.adapters import factory, sdk
from app.api.v1.source_records import _get_session_factory, service_router
from app.audit_export.producer import AuditExporter, ExportConfig, ExportFailure, parse_event
from app.db import models as m
from app.ingestion.source_ingester import SourceIngester
from app.services.correlation_worker import drain_once
from app.services.cross_domain_case import assemble_cross_domain
from app.services.event_service import EventService
from app.services.incident_review_evidence import evidence_issue, project_incident
from tests.unit.test_adapter_sdk import package as package
from tests.unit.test_adapter_sdk import site
from tests.unit.test_core_release import events
from tests.unit.test_platform_identity import DEVICE, IDENTITY


@pytest.mark.asyncio
@pytest.mark.usefixtures("package")
async def test_sdk_log_signed_binding_correction_and_withdrawal(audit_db, monkeypatch, tmp_path):
    # 只替换样例包声明的流类型。保留发行包版本校验、SDK 分页、游标、投影与关联工作器。
    portlab = import_module("portlab")
    register = portlab.register
    kind = sdk.SourceObjectKind.LOG
    monkeypatch.setattr(
        portlab, "register", lambda scope: replace(register(scope), object_kinds=(kind,))
    )
    settings = site(
        DISPOSITION_MODE="disabled",
        DISPOSITION_ADAPTER_KIND="disabled",
        ALLOW_LIVE_SIDE_EFFECTS=False,
        ALLOW_XDR_WRITEBACK=False,
    )
    adapter = factory.build_source_adapter(settings)
    assert adapter.object_kinds == (kind,)
    source = adapter.plugin.source
    service = EventService(audit_db, AsyncMock(), degraded_flags=MagicMock())
    ingester = SourceIngester(service, audit_db, source_mode="adapter")
    login, read, upload = events("sdk-identity")
    start = datetime.fromisoformat(login["completed_at"])
    at = start + timedelta(seconds=30)
    identity = sdk.PlatformIdentity.model_validate(IDENTITY)
    binding = sdk.SessionBindingV2(
        **identity.model_dump(), expires_at=start + timedelta(seconds=60)
    )
    bound = login | {"binding": binding.model_dump(mode="json")}

    def log(revision, *, name="network-1", fields=None, reference=None):
        # 补传与修订都在签发有效期之后，必须以实际日志发生时间判定归属。
        ref = source.ref.model_copy(
            update={
                "source_kind": kind,
                "source_object_type": sdk.ADAPTER_OBSERVATION,
                "source_object_id": name,
                "source_updated_at": start + timedelta(seconds=80 + revision),
                "source_concurrency_token": f"r{revision}",
                "schema_version": "2",
                **(reference or {}),
            }
        )
        return sdk.SourceLog(
            reference=ref,
            logged_at=at,
            device_source="edr",
            normalized={
                "device_id": DEVICE,
                "platform_identity": identity.model_dump(mode="json"),
                "subject_observation": "kernel_event",
                "process_identity_timing": "at_event",
                "action": "connect",
                **(fields or {}),
            },
        )

    async def poll(item, rejected=None):
        source.item = item
        summary = await ingester.poll(adapter, adapter.object_kinds, batch_size=50)
        if rejected is not None:
            assert summary.errors and summary.errors[0]["detail"]["message"] == rejected, summary
            assert summary.watermark_before == summary.watermark_after
            assert summary.accepted == summary.duplicate == 0
            return
        assert not summary.errors and summary.accepted + summary.duplicate == 1, summary

    async def check(revision, *, linked):
        for _ in range(12):
            if not await drain_once(audit_db):
                break
        async with audit_db() as db:
            assert not await db.scalar(
                select(m.CorrelationEntry).where(m.CorrelationEntry.ready_at.is_not(None))
            )
            assert not await db.scalar(select(m.Action))
            assert not await db.scalar(select(m.DispositionOutbox))
            case = (await db.scalars(select(m.CrossDomainIncident))).one()
            assert "sensitive-untrusted-upload-v1" in case.sequence_ids
            row = (
                await db.scalars(
                    select(m.SourceObject).where(
                        m.SourceObject.source_product == "portlab",
                        m.SourceObject.source_object_id == "network-1",
                    )
                )
            ).one()
            assert row.connector_id == "lab-main" and row.source_tenant_id == "lab"
            assert row.current_state_version == revision
            obs = m.BehaviorObservation
            history = (
                await db.scalars(
                    select(obs)
                    .where(
                        obs.provenance["source_record_id"].astext == row.source_record_id,
                    )
                    .order_by(obs.source_revision)
                )
            ).all()
            assert [o.source_revision for o in history] == list(range(1, revision + 1))
            assert all(
                o.observed_at == at and o.source_object_type == sdk.ADAPTER_OBSERVATION
                for o in history
            )
            assert [o.supersedes_observation_id for o in history] == [None] + [
                o.observation_id for o in history[:-1]
            ]
            primary = {s["source_id"] for s in case.timeline if s["source_class"] == "portlab"}
            assert primary == ({history[-1].observation_id} if linked else set())
            # 端侧签发绑定只影响调查优先级。确认版本后仅向模型投影计分业务步骤。
            assert ("bound_endpoint" in case.risk_reasons) is linked
            assert await evidence_issue(db, case) is None
            assert [step["category"] for step in project_incident(case)["steps"]] == [
                "anomalous_login",
                "sensitive_access",
                "egress",
            ]
            return case.incident_id, case.publication_version

    api = FastAPI()
    api.include_router(service_router, prefix="/api/v1")
    api.dependency_overrides[_get_session_factory] = lambda: audit_db
    grant = dict(
        tenant_id="lab",
        devices=[DEVICE],
        key_hex=secrets.token_hex(32),
        products=["account_audit", "business_audit", "upload_audit"],
        bind_sessions=True,
        identity_namespaces=[identity.namespace],
    )
    registry = tmp_path / "authorities.json"
    monkeypatch.setenv("SOC_TRUSTED_AUDIT_FILE", str(registry))
    registry.write_text(json.dumps({"suite": grant | {"identity_namespaces": ["other"]}}))
    config = ExportConfig(**grant, issuer="suite", origin="https://test.invalid")
    async with AuditExporter(config) as client:
        await client._client.aclose()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api)) as local:
            client._client = local

            async def send(payload):
                return await client.send(parse_event(json.dumps(payload).encode()))

            # 独立登录支撑业务链。没有授权绑定时，设备与进程字段即使完整也只能作背景。
            await send(login | {"event_id": "independent"})
            await send(read)
            await send(upload)
            await poll(log(1))
            with pytest.raises(ExportFailure) as unauthorized:
                await send(bound)
            assert unauthorized.value.status == 403
            case_id, initial = await check(1, linked=False)
            registry.write_text(json.dumps({"suite": grant}))
            assert not (await send(bound))["duplicate"]
            linked = await check(1, linked=True)
            assert linked[0] == case_id and linked[1] > initial
            await poll(log(1))
            assert (await send(bound))["duplicate"]
            assert await check(1, linked=True) == linked

            # 换租户、换来源类型和时间冲突都不能覆盖旧证据或推进游标。
            for bad, reason in (
                (log(2, reference={"source_tenant_id": "foreign"}), "adapter_object_scope"),
                (
                    log(2, reference={"source_object_type": "plain"}),
                    "adapter_observation_type_conflict",
                ),
                (log(2, fields={"logged_at": None}), "adapter_observation_time"),
                (log(2, reference={"schema_version": "1"}), "adapter_observation_version"),
            ):
                await poll(bad, rejected=reason)
            assert await check(1, linked=True) == linked
            await poll(log(2, name="plain", reference={"source_object_type": "plain"}))
            await poll(log(2, name="weak", fields={"subject_observation": "fd_candidate"}))
            assert await check(1, linked=True) == linked

            # 相同 PID 的新执行代次更正会撤回旧主证据。旧页重放不得恢复它。
            changed = identity.model_dump(mode="json")
            changed["process"]["process_exec_generation"] += 1
            await poll(log(2, fields={"platform_identity": changed}))
            removed = await check(2, linked=False)
            assert removed[0] == case_id and removed[1] > linked[1]
            await poll(log(1))
            assert await check(2, linked=False) == removed
            await poll(log(3))
            restored = await check(3, linked=True)
            assert restored[0] == case_id and restored[1] > removed[1]

            # 进程代次完全一致时，后来的明确反证也必须撤销旧证据及加分。
            async def endpoint_state():
                async with audit_db() as db:
                    case = (await db.scalars(select(m.CrossDomainIncident))).one()
                    return case.risk_score, {s["source_object_id"] for s in case.weak_context}

            # 旧版普通日志没有进程绑定，可以作为同设备背景。撤回只移除该行，不抬高案件版本。
            def legacy_log(revision, **changes):
                item = log(
                    revision,
                    name="legacy-frame",
                    reference={"source_object_type": "plain", "schema_version": "1"},
                )
                data = {"device_id": DEVICE, "logged_at": at.isoformat(), "action": "connect"}
                return item.model_copy(update={"normalized": data | changes})

            await poll(legacy_log(1))
            assert await check(3, linked=True) == restored
            assert "legacy-frame" in (await endpoint_state())[1]
            await poll(legacy_log(2, withdrawn=True))
            await poll(legacy_log(1))
            assert await check(3, linked=True) == restored
            assert "legacy-frame" not in (await endpoint_state())[1]

            score, _ = await endpoint_state()
            await poll(log(4, fields={"identity_conflict": True}))
            async with audit_db() as db:
                old = (await db.scalars(select(m.CrossDomainIncident))).one()
                assert await evidence_issue(db, old) == "pending_correlation"
            conflict = await check(4, linked=False)
            assert conflict[0] == case_id and conflict[1] > restored[1]
            weak_score, background = await endpoint_state()
            assert weak_score == score - 4 and "network-1" in background

            # 反证可来自顶层或 attributes。仅标记为普通遥测不应影响已经核验的身份。
            for revision, fields in enumerate(
                (
                    {"attributes": {"attribution_conflict": True}},
                    {"attribution": "weak"},
                    {"attributes": {"evidence_complete": False}},
                    {"evidence_reason": "aggregate_without_attribution"},
                    {"timing": "live_lookup"},
                    {"policy_evidence": {"complete": False}},
                    {"probe_policy_evidence": {"complete": True, "independent_process": False}},
                    {
                        "attributes": {
                            "policy_evidence": {"complete": True, "reason": "exec_attempt_only"}
                        }
                    },
                    {"probe_policy_evidence": {"complete": True, "identity_conflict": True}},
                ),
                start=5,
            ):
                await poll(log(revision, fields=fields))
                assert await check(revision, linked=False) == conflict
                assert "network-1" in (await endpoint_state())[1]
            await poll(
                log(
                    14,
                    fields={
                        "explicit_alert": False,
                        "auto_investigate": False,
                        "policy_evidence": {"complete": True, "independent_process": True},
                    },
                )
            )
            recovered = await check(14, linked=True)
            assert recovered[1] > conflict[1] and (await endpoint_state())[0] == score
            for revision, fields in enumerate(
                (
                    {"withdrawn": True},
                    {"attributes": {"revoked": True}},
                    {"superseded": True},
                ),
                start=15,
            ):
                await poll(log(revision, fields=fields))
                retired = await check(revision, linked=False)
                assert retired[0] == case_id and retired[1] > recovered[1]
                assert "network-1" not in (await endpoint_state())[1]
            await poll(log(3))
            await assemble_cross_domain(audit_db)
            assert await check(17, linked=False) == retired
            assert "legacy-frame" not in (await endpoint_state())[1]
            await poll(log(18))
            restored = await check(18, linked=True)
            assert restored[0] == case_id and restored[1] > retired[1]

            withdrawal = dict(
                session=login["session"],
                event_id=login["event_id"],
                completed_at=login["completed_at"],
                kind="withdraw",
                revision=2,
                previous_action="anomalous_login",
            )
            assert not (await send(withdrawal))["duplicate"]
            assert (await send(withdrawal))["duplicate"]
            withdrawn = await check(18, linked=False)
            assert withdrawn[0] == case_id and withdrawn[1] > restored[1]
