"""从发行包元数据加载独立扩展，经过真实入库事务、HTTP 目录、审批和回执。"""

import os
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from functools import cache
from importlib import metadata
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from sqlalchemy import select

from app.adapters import extension, factory, sdk
from app.agents.verify_agent import VerifyAgent
from app.api.v1 import deps, events
from app.core import config
from app.core.auth import Principal, get_principal
from app.core.errors import ConfigurationError
from app.db import models as m
from app.db.orm.approval import ApprovalRecordORM
from app.ingestion.source_ingester import SourceIngester
from app.main import app
from app.services import approval_engine, disposition_sync_service, event_service
from app.services.action_draft_service import ActionDraftService, DraftRejectedError
from app.services.action_mapper import action_from_orm
from app.services.context_service import EventContextStore
from tests.unit.fixtures.package_adapter import build_wheel


@cache
def _installed_wheel(base, dist, version, entry="register"):
    # 每个 pytest 进程、包和版本实际安装一次。安装目录与仓库源码和用户环境隔离。
    root = Path(tempfile.mkdtemp(dir=base, prefix="adapter-wheel-"))
    wheel = build_wheel(root, dist, version, entry=entry)

    # uv 的虚拟环境可以没有 pip。直接从标准库内置 wheel 启动，不向解释器安装 pip。
    target = root / "site"
    bootstrap = """
import importlib.util, pathlib, runpy, sys
if importlib.util.find_spec("pip") is None:
    import ensurepip
    wheels = pathlib.Path(ensurepip.__file__).with_name("_bundled")
    sys.path.insert(0, str(next(wheels.glob("pip-*.whl"))))
runpy.run_module("pip", run_name="__main__", alter_sys=True)
"""
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            bootstrap,
            "--isolated",
            "--disable-pip-version-check",
            "install",
            "--no-index",
            "--no-deps",
            "--no-cache-dir",
            "--no-compile",
            "--ignore-installed",
            "--target",
            str(target),
            str(wheel),
        ],
        cwd=root,
        env={**os.environ, "PIP_CONFIG_FILE": os.devnull},
        check=True,
    )
    return str(target)


def install(package, dist="portlab", *, version="1.0.0", entry="register"):
    target = _installed_wheel(package.base, dist, version, entry)
    if previous := package.selected.get(dist):
        sys.path.remove(previous)
    package.monkeypatch.syspath_prepend(target)
    package.selected[dist] = target
    extension._load.cache_clear()
    sys.modules.pop("portlab", None)
    assert metadata.version(f"shadowtrace-adapter-{dist}") == version


@pytest.fixture
def package(tmp_path_factory, monkeypatch):
    env = SimpleNamespace(base=tmp_path_factory.getbasetemp(), monkeypatch=monkeypatch, selected={})
    install(env)
    try:
        yield env
    finally:
        extension._load.cache_clear()
        sys.modules.pop("portlab", None)


def site(**overrides):
    options = dict(
        SOURCE_MODE="adapter",
        SOC_ADAPTER_NAME="portlab",
        SOC_ADAPTER_VERSION="1.0.0",
        SOC_ADAPTER_TENANT="lab",
        SOC_ADAPTER_CONNECTOR="lab-main",
        SOC_ADAPTER_OPERATIONS="disable_account",
        SIMULATION_ENABLED=False,
        TOOL_MODE="live",
        DISPOSITION_MODE="live_xdr",
        DISPOSITION_ADAPTER_KIND="adapter",
        ALLOW_LIVE_SIDE_EFFECTS=True,
        ALLOW_XDR_WRITEBACK=True,
        BLOCK_LIVE_ACTION_EXECUTION=False,
        AUTO_RESPONSE_ENABLED=False,
    )
    return config.Settings(_env_file=None, **(options | overrides))


def test_pinned_unique_registration_and_no_fallback(package):
    for changes in (
        {"SOC_ADAPTER_VERSION": "2.0.0"},
        {"SOC_ADAPTER_NAME": "missing"},
        {"SOC_ADAPTER_NAME": "mock_xdr"},
        {"SOC_ADAPTER_NAME": "portlab:register"},
        {"AUTO_RESPONSE_ENABLED": True},
        {"DISPOSITION_ADAPTER_KIND": "mock"},
    ):
        with pytest.raises((ConfigurationError, ValueError)):
            site(**changes)
    install(package, "duplicate")
    with pytest.raises((ConfigurationError, ValueError)):
        site()


def test_effective_caps_drop_without_independent_evidence(package, monkeypatch):
    settings = site()
    plugin = extension.installed(settings)
    ref = plugin.source.ref

    def can():
        return factory.supports_response(settings, ref, "disable_account", "account")

    assert can()
    assert not factory.supports_response(settings, ref, "force_logout", "account")
    assert not factory.supports_response(settings, ref, "disable_account", "host")
    for key in ("source_product", "connector_id", "source_tenant_id", "source_kind"):
        assert not factory.supports_response(
            settings, ref.model_copy(update={key: "other"}), "disable_account", "account"
        )
    for switch in ("ALLOW_LIVE_SIDE_EFFECTS", "ALLOW_XDR_WRITEBACK"):
        assert not factory.adapter_view(site(**{switch: False})).operations()
    readonly = site(
        DISPOSITION_MODE="disabled",
        DISPOSITION_ADAPTER_KIND="disabled",
        ALLOW_LIVE_SIDE_EFFECTS=False,
        ALLOW_XDR_WRITEBACK=False,
    )
    assert factory.adapter_view(readonly).online
    assert not factory.adapter_view(readonly).operations()
    for state in (sdk.CapabilityState.UNSUPPORTED, sdk.CapabilityState.UNKNOWN):
        with monkeypatch.context() as patch:
            caps = plugin.disposition.capabilities()
            caps.operations["submit_entity_action"] = state
            patch.setattr(plugin.disposition, "capabilities", lambda caps=caps: caps)
            assert not can()
    for attr in ("read_entity_effect_completion", "lookup_submission"):
        with monkeypatch.context() as patch:
            patch.setattr(type(plugin.disposition), attr, getattr(sdk.BaseDispositionAdapter, attr))
            assert not can()
    for offset in (-62, 20):
        with monkeypatch.context() as patch:
            patch.setattr(
                type(plugin),
                "health",
                lambda self, offset=offset: sdk.AdapterHealth(
                    datetime.now(UTC) + timedelta(seconds=offset),
                    sdk.ConnectorStatus.ONLINE,
                    sdk.ConnectorStatus.ONLINE,
                ),
            )
            assert not can()
            assert not factory.adapter_view(settings).online


@pytest.mark.asyncio
async def test_rejects_mixed_page_and_foreign_links(package):
    adapter = factory.build_source_adapter(site())
    source = adapter.plugin.source
    foreign = source.ref.model_copy(update={"source_tenant_id": "other"})
    source.item.related_alert_refs = [foreign]
    with pytest.raises(ValueError, match="adapter_object_scope"):
        await adapter.list_objects(adapter.object_kinds)
    source.item.related_alert_refs = []
    source.item.reference.schema_version = "3"
    with pytest.raises(ValueError, match="adapter_page_invalid"):
        await adapter.list_objects(adapter.object_kinds)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("applied", "transition"),
    [
        (False, "restart"),
        (True, "restart"),
        (True, "upgrade"),
        (True, "disabled"),
        (True, "receipt_race"),
        (True, "receipt_refresh"),
    ],
)
async def test_sdk_through_db_api_approval_and_independent_readback(
    package, audit_db, monkeypatch, applied, transition
):
    settings = site()
    plugin = extension.installed(settings)
    plugin.disposition.applied = applied
    analyst = Principal(subject="analyst1", roles=["analyst"], tenant_id="lab")
    approver = Principal(subject="operator2", roles=["approver"], tenant_id="lab")
    original_settings = config.get_settings
    for module in (config, approval_engine, disposition_sync_service, event_service, events):
        if hasattr(module, "get_settings"):
            monkeypatch.setattr(module, "get_settings", lambda: settings)
    store = AsyncMock()
    store.get_full_context.return_value = {}
    store.get.return_value = None
    service = event_service.EventService(audit_db, store, degraded_flags=MagicMock())
    monkeypatch.setitem(app.dependency_overrides, deps.get_event_service, lambda: service)
    monkeypatch.setitem(app.dependency_overrides, deps._get_session_factory, lambda: audit_db)
    monkeypatch.setitem(app.dependency_overrides, get_principal, lambda: analyst)
    monkeypatch.setitem(app.dependency_overrides, original_settings, lambda: settings)
    monkeypatch.setattr(events, "_get_session_factory", lambda: audit_db)
    monkeypatch.setattr(deps, "_get_session_factory", lambda: audit_db)
    ingester = SourceIngester(service, audit_db, source_mode="adapter")
    adapter = factory.build_source_adapter(settings)
    for version in ("1", "2", "1"):
        plugin.source.item.reference.schema_version = version
        summary = await ingester.poll(adapter, plugin.object_kinds, batch_size=50)
        assert not summary.errors and summary.accepted + summary.duplicate == 1, summary
    async with audit_db() as db:
        event = (await db.scalars(select(m.SecurityEvent))).one()
        assert event.creation_source_ref["source_product"] == "portlab"
        assert len((await db.scalars(select(m.SourceObject))).all()) == 1
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/api/v1/connectors")
        assert response.status_code == 200, response.text
        items = response.json()["items"]
        assert [row["connector_id"] for row in items] == ["lab-main"]
        assert items[0]["online"] and not items[0]["simulated"]
        cap = await client.get(f"/api/v1/events/{event.event_id}/investigation-capability")
        assert cap.status_code == 200, cap.text
        assert [row["operation_code"] for row in cap.json()["response_operations"]] == [
            "disable_account"
        ], cap.text
        monkeypatch.setitem(
            app.dependency_overrides,
            get_principal,
            lambda: Principal(subject="x", roles=["analyst"], tenant_id="elsewhere"),
        )
        assert (await client.get("/api/v1/connectors")).json()["items"] == []

    redis = MagicMock()
    redis.ping = AsyncMock(return_value=True)
    redis.get_client.return_value = AsyncMock()

    def worker():
        return disposition_sync_service.DispositionSyncService(
            audit_db,
            context_store=EventContextStore(redis, audit_db),
            adapter_registry=factory.build_disposition_adapter_registry(settings),
        )

    engine = approval_engine.ApprovalEngine(audit_db, disposition_sync=worker())
    drafts = ActionDraftService(audit_db, engine)
    fields = dict(
        event_id=event.event_id,
        device_id="lab-main",
        operation_code="disable_account",
        target_type="account",
        target="acct",
        parameters={},
        principal=analyst,
        reason="confirmed by analyst",
        request_id="manual-request-1",
    )
    preview = await drafts.create_draft(**fields, preview_only=True)
    fields["preview_hash"] = preview["preview"]["preview_hash"]
    with pytest.raises(DraftRejectedError):
        await drafts.create_draft(**(fields | {"target": "other"}))
    result = await drafts.create_draft(**fields)
    assert (await drafts.create_draft(**fields))["idempotent"]
    assert not plugin.disposition.calls
    async with audit_db() as db:
        approval = (await db.scalars(select(ApprovalRecordORM))).one()
    await engine.approve(
        result["action_id"],
        approver,
        "verified",
        "vote-1",
        expected_approval_id=approval.approval_id,
    )
    # 重启后从数据库恢复待发命令。包升级不能沿用上个版本的人审决定。
    async with audit_db() as db:
        queued = (await db.scalars(select(m.DispositionOutbox))).one()
        assert not plugin.disposition.calls
        if transition == "disabled":
            settings = site(
                DISPOSITION_ADAPTER_KIND="disabled",
                DISPOSITION_MODE="disabled",
                ALLOW_LIVE_SIDE_EFFECTS=False,
                ALLOW_XDR_WRITEBACK=False,
            )
            command = disposition_sync_service.DispositionCommand.model_validate(
                queued.command_payload
            )
            for submitting in (False, True):
                assert not await disposition_sync_service._outbox_binding_current(
                    db, queued, command, submitting=submitting
                )
            previous = queued.latest_writeback_status
            await worker().update_writeback_status_from_lookup(
                queued.writeback_id, sdk.WritebackStatus.CONFIRMED
            )
            await db.refresh(queued)
            assert queued.latest_writeback_status == previous and queued.delivery_status == "ready"
            return
    old_plugin = plugin
    if transition == "upgrade":
        install(package, version="1.1.0")
        settings = site(SOC_ADAPTER_VERSION="1.1.0")
    else:
        extension._load.cache_clear()
    plugin = extension.installed(settings)
    assert plugin is not old_plugin
    plugin.disposition.applied = applied
    plugin.source.item = old_plugin.source.item.model_copy(deep=True)
    plugin.source.ref = plugin.source.item.reference
    replay = await ingester.poll(
        factory.build_source_adapter(settings), plugin.object_kinds, batch_size=50
    )
    assert not replay.errors and replay.duplicate == 1
    if transition in {"receipt_race", "receipt_refresh"}:
        read = plugin.disposition.read_entity_effect_completion

        async def concurrent_read(command, receipt):
            effect = await read(command, receipt)
            if plugin.disposition.reads != 1:
                return effect
            # 等待供应商读回期间，另一事务归档了同一命令的新受理回执。
            async with audit_db.begin() as db:
                first = (await db.scalars(select(m.DispositionReceipt))).one()
                db.add(
                    m.DispositionReceipt(
                        writeback_id=first.writeback_id,
                        sequence=first.sequence + 1,
                        disposition_id=first.disposition_id,
                        action_id=first.action_id,
                        source_record_id=first.source_record_id,
                        status=first.status,
                        raw_result=(
                            {"provider_writeback_id": "remote-2"}
                            if transition == "receipt_race"
                            else first.raw_result
                        ),
                    )
                )
            return effect

        monkeypatch.setattr(plugin.disposition, "read_entity_effect_completion", concurrent_read)
    await worker().process_ready_outboxes()
    await worker().process_ready_outboxes()
    async with audit_db() as db:
        action = await db.get(m.Action, result["action_id"])
        assert not old_plugin.disposition.calls
        assert (await db.scalars(select(m.SecurityEvent.event_id))).one() == event.event_id
        if transition == "upgrade":
            assert not plugin.disposition.calls and action.status != "success"
            blocked = (await db.scalars(select(m.DispositionOutbox))).one()
            assert blocked.delivery_status == "dead_letter"
            return
        assert plugin.disposition.calls == 1 and plugin.disposition.reads >= 1, vars(action)
        if transition == "receipt_race":
            assert action.status == "executing"
            # 第二次读回前发现受理编号与原任务冲突，不能对另一个编号继续确认。
            assert plugin.disposition.reads == 1
            job = await db.get(m.ActionExecutionJob, action.execution_job_id)
            assert job.status == "running" and not job.raw_result.get("effect_completion")
            return
        if transition == "receipt_refresh":
            assert plugin.disposition.reads == 2
        assert (action.status == "success") == applied, vars(action)
        assert (await db.get(m.SecurityEvent, event.event_id)).closed_at is None
        persisted = action_from_orm(action)
    verifier = VerifyAgent(session_factory=audit_db)
    actions, jobs, outboxes = await verifier._load_execution_state(
        event.event_id, SimpleNamespace(actions=[persisted])
    )
    results, _, _, _ = await verifier._verify_phase1_effects(
        event_id=event.event_id, actions=actions, jobs_map=jobs, outbox_map=outboxes
    )
    assert len(results) == 1 and (results[0].effect_status.value == "verified") == applied, results


def test_unconfigured_http_cannot_issue_or_simulate_actions():
    settings = config.Settings(
        _env_file=None,
        SOURCE_MODE="trusted_audit",
        DISPOSITION_MODE="live_xdr",
        DISPOSITION_ADAPTER_KIND="http",
        DISPOSITION_BASE_URL="",
        SIMULATION_ENABLED=False,
        TOOL_MODE="live",
    )
    component = factory.disposition_adapter_component(settings)
    assert component["status"] == "degraded"
    assert component["capability"]["ENTITY_RESPONSE"] == "UNKNOWN"
    view = factory.adapter_view(settings)
    assert not view.manifest.online and not view.simulated and not view.operations()


@pytest.mark.asyncio
async def test_poll_status_and_watermarks_are_scoped(package, audit_db, monkeypatch):
    settings = site()
    adapter = factory.build_source_adapter(settings)
    async with audit_db() as db, db.begin():
        for connector in ("lab-main", "another"):
            db.add(
                m.SourceConnector(
                    connector_id=connector,
                    source_product="portlab",
                    display_name="other site",
                    status="online",
                    connector_metadata={
                        "ingestion_adapter": "portlab",
                        "source_tenant_id": "foreign",
                    },
                )
            )
    ingester = SourceIngester(AsyncMock(), audit_db, source_mode="adapter")
    summary = await ingester.poll(adapter, adapter.object_kinds, batch_size=10)
    assert summary.degraded and summary.errors[0]["stage"] == "connector_discovery"
    monkeypatch.setattr(
        adapter.plugin.source, "health_check", AsyncMock(return_value=sdk.ConnectorStatus.OFFLINE)
    )
    assert (await ingester.poll(adapter, adapter.object_kinds, batch_size=10)).degraded
    async with audit_db() as db:
        assert not await db.scalar(select(m.SourceCheckpoint))
        rows = (
            await db.scalars(
                select(m.SourceConnector).where(m.SourceConnector.source_product == "portlab")
            )
        ).all()
        assert len(rows) == 2
        assert all(
            row.status == "online" and "last_ingestion_error" not in row.connector_metadata
            for row in rows
        )
