"""离线安装第二个 SDK v1 扩展，验证真实 SQLite 查询及生产只读调查。"""

import hashlib
import json
import os
import runpy
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from importlib import metadata
from pathlib import Path

import pytest
from sqlalchemy import select

from app.adapters import extension, factory, sdk
from app.adapters.evidence import available_queries
from app.agents.evidence_agent import EvidenceAgent
from app.agents.rules.response_plan_quality_gate import evidence_blocks_high_impact_actions
from app.core.auth import Principal
from app.db import models as m
from app.ingestion.source_ingester import SourceIngester
from app.models.agent_io import EvidenceAgentInput, TriageResult
from app.services.investigation_capability import published_capability
from app.services.tool_call_grant_service import ToolCallGrantService
from app.tools.executor import ToolExecutor
from app.tools.fixed_evidence import LiveEvidenceQueries
from app.tools.registry import ToolRegistry
from tests.unit.test_auto_admission import _services
from tests.unit.test_core_deployment import _settings

ROOT = Path(__file__).resolve().parents[3] / "examples/sqlite_audit"
SITE = {
    "SOC_SOURCE_MODE": "adapter",
    "SOC_ADAPTER_NAME": "sqlite_audit",
    "SOC_ADAPTER_VERSION": "1.0.0",
    "SOC_ADAPTER_TENANT": "lab",
    "SOC_ADAPTER_CONNECTOR": "audit-main",
    "SOC_INGESTION_SCHEDULER_ENABLED": "true",
}
TOOLS = ["query_account_login", "query_file_access"]


@pytest.fixture(scope="module")
def installed_site(tmp_path_factory):
    root = tmp_path_factory.mktemp("sqlite-archive")
    source = shutil.copytree(ROOT, root / "src")
    # 直接经 PEP 517 装到独立目录。uv 环境缺少 pip 时使用标准库附带的副本。
    bootstrap = """
import importlib.util, pathlib, runpy, sys
if importlib.util.find_spec('pip') is None:
    import ensurepip
    base = pathlib.Path(ensurepip.__file__).with_name('_bundled')
    sys.path.insert(0, str(next(base.glob('pip-*.whl'))))
runpy.run_module('pip', run_name='__main__', alter_sys=True)
"""
    target = root / "site"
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
            str(source),
        ],
        cwd=root,
        env={"PATH": os.environ["PATH"], "PIP_CONFIG_FILE": os.devnull, "TMPDIR": str(root)},
        check=True,
    )
    return target


@pytest.fixture
def snapshot(tmp_path, installed_site, monkeypatch):
    target = installed_site
    monkeypatch.syspath_prepend(str(target))
    assert metadata.version("shadowtrace-adapter-sqlite-audit") == SITE["SOC_ADAPTER_VERSION"]
    create = runpy.run_path(str(ROOT / "demo_snapshot.py"))["create_snapshot"]
    path = create(tmp_path)
    extension._load.cache_clear()
    try:
        settings = _settings(
            site=SITE,
            ST_SQLITE_AUDIT_PATH=str(path),
            SOC_DEVICE_GRANTS=json.dumps({"lab": {"analyst": ["audit-main"]}}),
            LLM_MODEL_PRICES=json.dumps(
                {
                    "site-model": {
                        "price_version": "local",
                        "prompt_per_1k": 0.1,
                        "completion_per_1k": 0.1,
                    }
                }
            ),
        )
        assert settings.is_production() and not settings.allow_live_side_effects
        assert settings.source_read_only and settings.block_live_action_execution
        plugin = extension.installed(settings)
        assert plugin.disposition is None and not factory.adapter_view(settings).operations()
        assert Path(sys.modules["st_sqlite_audit"].__file__).parent == target
        yield settings, plugin, path
    finally:
        extension._load.cache_clear()
        sys.modules.pop("st_sqlite_audit", None)


@pytest.mark.asyncio
async def test_sdk_snapshot_paging_scope_and_read_only(snapshot):
    settings, plugin, path = snapshot
    source = factory.build_source_adapter(settings)
    incident = sdk.SourceObjectKind.INCIDENT
    assert await source.health_check() is sdk.ConnectorStatus.ONLINE
    item = await source.get_object(incident, "case-1")
    at = item.reference.source_updated_at
    request = sdk.EvidenceQueryRequest(
        plugin.scope,
        incident,
        "case-1",
        TOOLS[0],
        {"account": "acct"},
        at - timedelta(minutes=1),
        at,
        1,
        None,
    )
    login = plugin.evidence_queries[0].query
    with pytest.raises(ValueError):
        await login(replace(request, scope=replace(plugin.scope, source_tenant_id="other")))
    with pytest.raises(ValueError):
        await login(replace(request, scope=replace(plugin.scope, connector_id="outside")))
    assert not (await login(replace(request, entity={"account": "other"}))).records
    assert not (await login(replace(request, source_object_id="unknown"))).records
    assert not (await login(replace(request, start_at=at))).records
    page = await login(request)
    assert page.complete and page.records[0].fields["src_ip"] == "192.0.2.5"
    with closing(sqlite3.connect(path)) as publisher, publisher:
        publisher.execute(
            "INSERT INTO incident SELECT 2,tenant,connector,'case-2',account,updated_us,"
            "severity FROM incident WHERE seq=1"
        )
        publisher.execute(
            "INSERT INTO observation SELECT tenant,connector,incident_id,account,tool,'login-2',"
            "logged_us,fact,outcome FROM observation WHERE record_id='login-1'"
        )
    page = await login(request)
    assert not page.complete and len(page.records) == 1
    first = await source.list_objects([incident], limit=1)
    second = await source.list_objects([incident], cursor=first.next_cursor, limit=1)
    assert first.has_more and not second.has_more
    assert [r.reference.source_object_id for r in first.items + second.items] == [
        "case-1",
        "case-2",
    ]
    with closing(sqlite3.connect(path)) as publisher, publisher:
        publisher.execute("UPDATE feed SET generation=?", ("0" * 32,))
    with pytest.raises(sdk.CursorExpiredError):
        await source.list_objects([incident], cursor=first.next_cursor, limit=1)

    path.rename(path.with_suffix(".gone"))
    assert await source.health_check() is sdk.ConnectorStatus.OFFLINE
    assert not available_queries(plugin)
    with pytest.raises(ValueError):
        await login(request)
    assert not path.exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["ok", "busy", "stale", "missing"])
async def test_readonly_site_grants_evidence_and_failures(snapshot, audit_db, monkeypatch, fault):
    settings, plugin, path = snapshot
    # 同主键、同账号在另一范围的记录和本范围另一个账号的记录均不可借用。
    with closing(sqlite3.connect(path)) as publisher, publisher:
        for tenant, connector, account, label in [
            ("other", "audit-main", "acct", "other-org"),
            ("lab", "other", "acct", "other-connector"),
            ("lab", "audit-main", "another", "other-account"),
        ]:
            if account == "acct":
                publisher.execute(
                    "INSERT INTO incident SELECT NULL, "
                    "?,?,incident_id,account,updated_us,severity FROM incident WHERE seq=1",
                    (tenant, connector),
                )
            publisher.execute(
                "INSERT INTO observation SELECT ?,?,incident_id,?,tool,?,logged_us,fact,outcome "
                "FROM observation WHERE record_id='login-1'",
                (tenant, connector, account, label),
            )
        if fault == "stale":
            for table, column in [
                ("feed", "synced_us"),
                ("incident", "updated_us"),
                ("observation", "logged_us"),
            ]:
                publisher.execute(f"UPDATE {table} SET {column}={column}-7200000000")
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    ctx = _services(audit_db, settings, monkeypatch)
    adapter = factory.build_source_adapter(settings)
    poller = SourceIngester(ctx.events, audit_db, source_mode="adapter", settings=settings)
    for _ in range(2):
        summary = await poller.poll(adapter, plugin.object_kinds, batch_size=1)
        assert summary.accepted + summary.duplicate == 1 and not summary.errors, summary
    actor = Principal(subject="analyst", tenant_id="lab", roles=["analyst"])
    async with audit_db() as db:
        row = (await db.scalars(select(m.SecurityEvent))).one()
        preview = await published_capability(db, row, actor, settings)
        assert preview.available_queries == preview.required_queries == TOOLS, preview
        assert preview.can_analyze and not preview.can_propose_response
        assert preview.evidence_mode == "active" and preview.analysis_mode == "analysis_only"
        for change in [
            dict(tenant_id="other"),
            dict(subject="unlisted"),
            dict(device_ids=frozenset()),
        ]:
            denied = await published_capability(db, row, actor.model_copy(update=change), settings)
            assert not denied.available_queries and not denied.can_analyze
    agent = EvidenceAgent(
        tool_executor=LiveEvidenceQueries(
            ToolExecutor(registry=ToolRegistry()),
            ctx.events,
            ToolCallGrantService(audit_db),
            settings,
        ),
        event_service=ctx.events,
        session_factory=audit_db,
        default_time_range={
            "start": (datetime.now(UTC) - timedelta(hours=3)).isoformat(),
            "end": datetime.now(UTC).isoformat(),
        },
    )
    params = EvidenceAgentInput(
        event_id=row.event_id,
        alert_text="acct",
        required_tools=TOOLS,
        triage_result=TriageResult(
            event_type="account_anomaly",
            severity="high",
            need_investigation=True,
            entities={"accounts": [{"entity_id": "acct", "username": "acct"}]},
        ),
    )
    if fault == "missing":
        path = path.rename(path.with_suffix(".gone"))
        unavailable = await poller.poll(adapter, plugin.object_kinds, batch_size=1)
        assert unavailable.pending and unavailable.degraded and unavailable.errors
        assert not available_queries(plugin)
    with closing(sqlite3.connect(path)) as publisher:
        if fault == "busy":
            assert await adapter.health_check() is sdk.ConnectorStatus.ONLINE
            publisher.execute("BEGIN EXCLUSIVE")
        output = await agent._run(params)
    assert evidence_blocks_high_impact_actions(evidence_output=output) == (fault != "ok")
    async with audit_db() as db:
        refs = [item.source_ref for item in await db.scalars(select(m.Evidence))]
        attempts = list(await db.scalars(select(m.ToolCallAttemptORM)))
        assert not await db.scalar(select(m.Action))
        assert len(attempts) == (0 if fault == "missing" else 2)
        if fault in {"ok", "stale"}:
            assert {ref["source_object_id"] for ref in refs} == {"login-1", "file-1"}
            assert all(
                (ref["source_tenant_id"], ref["connector_id"], ref["parent_source_object_id"])
                == ("lab", "audit-main", "case-1")
                for ref in refs
            )
            assert all(a.status == "success" and a.projection_hash for a in attempts)
            if fault == "stale":
                assert {g.reason for g in output.gaps} == {"query_incomplete"}
            else:
                assert not output.gaps
        else:
            assert output.gaps and not refs
            if fault == "busy":
                assert {a.status for a in attempts} == {"timeout"}
                assert {g.reason for g in output.gaps} == {"query_timeout"}
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before
