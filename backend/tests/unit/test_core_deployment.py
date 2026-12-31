"""Check the real Compose defaults against production settings and scheduled queues."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
import yaml

from app.agents.rules.default_response_rules import get_rule_actions
from app.core import celery_app
from app.core.config import Settings
from app.core.errors import ConfigurationError
from app.data_generators.scenarios import SCENARIO_BUILDERS, build_scenario
from app.models.enums import EventType
from app.services.playbook_release_resolver import validate_playbook_bundle
from app.tools.specs import baseline_tool_index

INFRA = Path(__file__).resolve().parents[3] / "infra"
# QA 目录仅包含测试和部署文件。镜像回归必须读取镜像内的实际剧本。
PLAYBOOKS = INFRA.parent / "data/knowledge/playbooks.json"
if INFRA.parent == Path("/qa"):
    PLAYBOOKS = Path("/app/data/knowledge/playbooks.json")
PROD = yaml.safe_load((INFRA / "docker-compose.production.yml").read_text())
SERVICES = PROD["services"]
PROXY = (INFRA / "nginx.core.production.conf.template").read_text()


def _defaults(value: str, site: dict[str, str] | None = None) -> str:
    return re.sub(
        r"\$\{(\w+):-([^}]*)\}",
        lambda match: (site or {}).get(match[1]) or match[2],
        value,
    )


def _settings(*, site: dict[str, str] | None = None, **overrides: str) -> Settings:
    runtime = dict(
        line.split("=", 1)
        for line in (INFRA / "runtime.production.env.example").read_text().splitlines()
        if line and not line.startswith("#")
    )
    env = {key: _defaults(value, site) for key, value in SERVICES["backend"]["environment"].items()}
    env.update(
        DATABASE_URL="postgresql+asyncpg://soc:test@postgres:5432/soc",
        SOCKETIO_CORS_ALLOWED_ORIGINS="https://soc.example.test",
    )
    runtime.update(LLM_API_KEY="placeholder", EMBEDDING_API_KEY="placeholder")
    with patch.dict(os.environ, {**runtime, **env, **overrides}, clear=True):
        return Settings(_env_file=None)


def test_core_production_settings_and_actual_worker_queues(monkeypatch):
    settings = _settings()
    assert settings.is_production()
    assert settings.source_mode == "trusted_audit"
    assert not settings.adapter_name and not settings.adapter_operations
    assert not settings.ingestion_scheduler_enabled
    assert settings.source_read_only
    assert settings.tool_mode == "live"
    assert settings.disposition_mode == settings.disposition_adapter_kind == "disabled"
    assert settings.block_live_action_execution and not settings.allow_live_side_effects
    trusted = _defaults(SERVICES["frontend"]["networks"]["proxy"]["ipv4_address"])
    assert settings.trusted_proxy_allowlist_hosts() == {trusted}

    monkeypatch.setattr(celery_app, "get_settings", lambda: settings)
    schedule = celery_app._build_beat_schedule()
    assert "shadowtrace-poll-sources" not in schedule
    assert "shadowtrace-behavior-observation-retry-pending" in schedule
    assert "shadowtrace-dispatch-investigation-intents" in schedule
    queues = {job["options"]["queue"] for job in schedule.values()}
    cmd = SERVICES["worker"]["command"]
    assert {"investigation", "ingestion"} <= queues <= set(cmd[cmd.index("-Q") + 1].split(","))


def test_production_sdk_site_config_preserves_manual_gates_and_schedules_poll(monkeypatch):
    from app.adapters.factory import source_mode_is_supported
    from app.adapters.sdk import BaseDispositionAdapter

    site = {
        "SOC_SOURCE_MODE": "adapter",
        "SOC_ADAPTER_NAME": "portlab",
        "SOC_ADAPTER_VERSION": "1.0.0",
        "SOC_ADAPTER_TENANT": "org-a",
        "SOC_ADAPTER_CONNECTOR": "portlab-main",
        "SOC_INGESTION_SCHEDULER_ENABLED": "true",
    }
    # 此处只测站点变量到实际生产配置和 Beat 的传递。发行包发现另有独立接入测试。
    writer = Mock(spec=BaseDispositionAdapter)
    writer.name = site["SOC_ADAPTER_NAME"]
    with patch("app.adapters.extension.installed") as installed:
        installed.return_value.disposition = writer
        settings = _settings(site=site)
        installed.assert_called_once_with(settings)
        assert source_mode_is_supported(settings)
        assert settings.adapter_name == "portlab" and settings.adapter_version == "1.0.0"
        assert settings.adapter_tenant == "org-a" and settings.adapter_connector == "portlab-main"
        assert settings.source_read_only and not settings.adapter_operations
        assert settings.disposition_adapter_kind == settings.disposition_mode == "disabled"
        assert settings.block_live_action_execution and not settings.allow_xdr_writeback
        monkeypatch.setattr(celery_app, "get_settings", lambda: settings)
        schedule = celery_app._build_beat_schedule()
        assert schedule["shadowtrace-poll-sources"] == {
            "task": "shadowtrace.poll_sources",
            "schedule": 60.0,
            "options": {"queue": "ingestion"},
        }
        assert "shadowtrace-process-disposition-outboxes" in schedule
        site.update(
            SOC_DISPOSITION_MODE="live_xdr",
            SOC_DISPOSITION_ADAPTER_KIND="adapter",
            SOC_ALLOW_LIVE_SIDE_EFFECTS="true",
            SOC_ALLOW_XDR_WRITEBACK="true",
            SOC_BLOCK_LIVE_ACTION_EXECUTION="false",
        )
        with pytest.raises(ConfigurationError):
            _settings(site=site)
        site["SOC_ADAPTER_OPERATIONS"] = "disable_account"
        writing = _settings(site=site)
        assert writing.adapter_operations == "disable_account"
        assert writing.source_read_only and not writing.simulation_enabled
        assert not writing.auto_response_enabled and not writing.block_live_action_execution
        assert writing.allow_xdr_writeback and writing.allow_live_side_effects
        for override in (
            {"AUTO_RESPONSE_ENABLED": "true"},
            {"SOURCE_READ_ONLY": "false"},
            {"SOURCE_MODE": "trusted_audit"},
            {"DISPOSITION_ADAPTER_KIND": "http"},
        ):
            with pytest.raises(ConfigurationError):
                _settings(site=site, **override)


@pytest.mark.parametrize(
    "override",
    [
        {"SOURCE_MODE": "live"},
        {"SOURCE_MODE": "adapter"},
        {"DISPOSITION_MODE": "live"},
        {"DISPOSITION_MODE": "live_xdr", "DISPOSITION_ADAPTER_KIND": "http"},
        {"ALLOW_LIVE_SIDE_EFFECTS": "true"},
        {"DEV_AUTH_TOKENS": "not-empty"},
        {"TRUSTED_PROXY_ALLOWLIST": "*"},
        {"SIMULATION_ENABLED": "true"},
    ],
)
def test_unsafe_overrides_are_rejected(override):
    with pytest.raises(ConfigurationError):
        _settings(**override)


def test_production_services_use_one_backend_release_and_one_migration():
    for name in ["migrate", "backend", "worker", "beat", "frontend"]:
        service = SERVICES[name]
        image = "frontend" if name == "frontend" else "backend"
        assert service["image"].startswith(f"shadowtrace-core-{image}:" + "${SOC_IMAGE_TAG:?")
        assert "build" not in service and service["pull_policy"] == "never"
        if name != "frontend":
            assert service["environment"] == SERVICES["backend"]["environment"]
            assert service["environment"]["SKIP_DB_MIGRATE"] == "true"
    assert SERVICES["migrate"]["command"] == [
        "python",
        "-m",
        "app.db.release_migration",
        "--upgrade",
    ]
    assert (
        SERVICES["backend"]["depends_on"]["migrate"]["condition"]
        == "service_completed_successfully"
    )
    assert SERVICES["worker"]["depends_on"]["backend"]["condition"] == "service_healthy"
    assert SERVICES["beat"]["depends_on"]["worker"]["condition"] == "service_healthy"


def test_proxy_boundary_and_read_only_audit_registration():
    assert "mock-xdr" not in SERVICES
    assert {key for key, service in SERVICES.items() if service.get("ports")} == {"frontend"}
    assert all(port.startswith("127.0.0.1:") for port in SERVICES["frontend"]["ports"])
    assert PROD["networks"]["data"]["internal"]
    for key in ("postgres", "redis"):
        assert SERVICES[key]["networks"] == ["data"]
    assert "--no-proxy-headers" in SERVICES["backend"]["command"]
    assert "proxy_ssl_verify on;" in PROXY
    assert "auth_request /_identity;" in PROXY
    assert r"^/(api/|socket[.]io/)" in PROXY
    for field in ["Subject", "Roles", "Tenant-Id", "Display-Name"]:
        name = field.lower().replace("-", "_")
        assert f"$upstream_http_x_auth_{name};" in PROXY
        assert f"$http_x_auth_{name}" not in PROXY
    assert 'proxy_set_header Authorization "";' in PROXY
    assert 'proxy_set_header Cookie "";' in PROXY
    assert "location = /api/v1/ingestion/trusted-audit" in PROXY
    audit = yaml.safe_load((INFRA / "docker-compose.audit.yml").read_text())["services"]
    assert set(audit) == {"backend"}
    mount = audit["backend"]["volumes"][0]
    assert mount["read_only"] and not mount["bind"]["create_host_path"]
    assert (
        audit["backend"]["environment"]["SOC_TRUSTED_AUDIT_FILE"]
        == mount["target"] + "/issuers.json"
    )


def test_demo_has_independent_mock_xdr():
    local = yaml.safe_load((INFRA / "docker-compose.yml").read_text())["services"]
    assert "app.mock_xdr.api:app" in local["mock-xdr"]["command"]
    assert local["mock-xdr"]["environment"]["SKIP_DB_MIGRATE"] == "true"
    assert local["backend"]["depends_on"]["mock-xdr"]["condition"] == "service_healthy"
    assert local["backend"]["environment"]["DISPOSITION_BASE_URL"] == "http://mock-xdr:8100"


def test_packaged_playbooks_cover_core_events_with_registered_response_steps():
    data = json.loads(PLAYBOOKS.read_text())
    bundle = validate_playbook_bundle(data)
    assert bundle.ok, bundle.errors
    assert {book.event_type for book in bundle.playbooks} == set(EventType)
    tools = baseline_tool_index()
    for book in bundle.playbooks:
        expected = get_rule_actions(book.event_type, book.min_severity)
        assert [(s.step_order, s.tool_name) for s in book.steps] == [
            (s.step_order, s.tool_name) for s in expected
        ]
        for step in book.steps:
            meta = tools[step.tool_name]
            assert meta.action_level == step.action_level
            assert step.required_capabilities == meta.required_capabilities
            assert step.precondition and step.expected_outcome


@pytest.mark.parametrize(
    "field, value",
    [
        ("event_type", "A2_FILE"),
        ("tool_name", "ADD_APP_RUNNING_CONTROL_RULE"),
        ("action_level", "l0"),
    ],
)
def test_invalid_preload_cannot_start_a_release(field, value):
    data = json.loads(PLAYBOOKS.read_text())
    book = data["playbooks"][0]
    target = book if field == "event_type" else book["steps"][0]
    target[field] = value
    result = validate_playbook_bundle(data)
    assert not result.ok and result.errors


def test_runtime_defaults_cannot_invent_a_writable_provider(monkeypatch):
    from app.adapters.factory import response_manifest
    from app.services import approval_engine

    settings = _settings()
    monkeypatch.setattr(approval_engine, "get_settings", lambda: settings)
    engine = approval_engine.ApprovalEngine(None)
    assert not engine._manifest.online
    assert not engine._manifest.allowed_operations
    assert engine._manifest == response_manifest(settings)
    simulated = settings.model_copy(
        update={
            "app_env": "development",
            "simulation_enabled": True,
            "source_mode": "mock_xdr",
            "disposition_mode": "mock_xdr",
            "disposition_adapter_kind": "mock",
            "tool_mode": "mock",
            "block_live_action_execution": False,
        }
    )
    assert response_manifest(simulated).online
    assert not response_manifest(
        simulated.model_copy(update={"source_mode": "trusted_audit"})
    ).online


def test_demo_principals_match_the_generated_scenario_tenant():
    local = yaml.safe_load((INFRA / "docker-compose.yml").read_text())["services"]
    registry = json.loads(local["backend"]["environment"]["DEV_AUTH_TOKENS"])
    assert {"bootstrap-token", "e2e-token"} <= registry.keys()
    assert "admin" in registry["bootstrap-token"]["roles"]
    assert "admin" not in registry["e2e-token"]["roles"]
    args = local["frontend"]["build"]["args"]
    operator = registry["e2e-token"]
    assert args["VITE_DEV_AUTH_TOKEN"] == "${VITE_DEV_AUTH_TOKEN:-e2e-token}"
    assert args["VITE_AUTH_SUBJECT"] == "${VITE_AUTH_SUBJECT:-" + operator["subject"] + "}"
    assert args["VITE_APPROVER_DISPLAY"] == (
        "${VITE_APPROVER_DISPLAY:-" + operator["display_name"] + "}"
    )
    tenants = {build_scenario(key, seed=42).source_tenant_id for key in SCENARIO_BUILDERS}
    assert len(tenants) == 1 and all(tenants)
    assert {entry["tenant_id"] for entry in registry.values()} == tenants
