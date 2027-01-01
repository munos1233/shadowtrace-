"""使用真实安装的外部包核验 SDK 主动补证和授权边界，不访问外部平台。"""

import asyncio
import json
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from functools import partial
from unittest.mock import AsyncMock, Mock

import pytest

from app.adapters import evidence, extension, sdk
from app.agents.evidence_agent import EvidenceAgent, _uncovered_entities
from app.agents.evidence_parser import EvidenceParser
from app.core.errors import ConfigurationError, GuardrailViolationError
from app.models.agent_io import TriageResult
from app.models.entities import DomainEntity
from app.models.tool_meta import ToolResult
from app.services.evidence_projection import (
    EvidenceQueryData,
    EvidenceQueryScope,
    bind_evidence_query_scope,
)
from app.services.safe_tool_projection import SafeToolProjectionService
from app.tools.fixed_evidence import DemoEvidenceQueries, LiveEvidenceQueries
from app.tools.query._common import query_tool_meta
from app.tools.registry import ToolRegistry
from tests.unit import test_adapter_sdk as wheels

package = wheels.package
LOGIN, FILE = "query_account_login", "query_file_access"
WINDOW = {"start": "2025-12-31T23:00:00Z", "end": "2026-01-01T01:00:00Z"}
PARAMS = {"account": "acct", "time_range": WINDOW}
SCOPE = EvidenceQueryScope(
    source_connector_id="lab-main",
    event_id="ev-1",
    publication="case-1:v1:first",
    source_kind="incident",
    source_product="portlab",
    source_tenant_id="lab",
    connector_ids=frozenset({"lab-main"}),
    source_object_id="case-1",
)


def _network_triage():
    return TriageResult(
        event_type="host_compromise",
        severity="high",
        need_investigation=True,
        entities={
            "hosts": [{"entity_id": "host", "hostname": "host-01", "ip": "10.0.0.1"}],
            "ips": [{"entity_id": "peer", "address": "203.0.113.9", "scope": "external"}],
        },
    )


def test_live_network_pair_is_one_read_and_demo_keeps_its_filter():
    triage = _network_triage()
    agent = EvidenceAgent(tool_executor=Mock(spec=LiveEvidenceQueries))
    demo = EvidenceAgent(tool_executor=Mock(spec=DemoEvidenceQueries))
    tool = "query_network_flow"
    expected = {"time_range": WINDOW, "src_ip": "10.0.0.1", "dst_ip": "203.0.113.9"}
    for _ in range(2):
        assert agent._build_params(tool, triage.entities, WINDOW) == expected
        assert _uncovered_entities(triage, [tool]) == []
        assert demo._build_params(tool, triage.entities, WINDOW) == {
            "time_range": WINDOW,
            "src_ip": "10.0.0.1",
        }
        # 来源有时同时在 hosts 和 ips 重复给出同一地址。
        triage.entities.ips.append(
            triage.entities.ips[0].model_copy(
                update={"entity_id": "src", "scope": "internal", "address": "10.0.0.1"}
            )
        )
    triage.entities.ips.append(
        triage.entities.ips[0].model_copy(update={"entity_id": "peer2", "address": "203.0.113.10"})
    )
    assert _uncovered_entities(triage, [tool]) == [tool]
    assert agent._build_params(tool, triage.entities, WINDOW) == expected


def test_live_network_unrelated_destination_rejected_even_if_source_matches():
    agent = EvidenceAgent(tool_executor=Mock(spec=LiveEvidenceQueries))
    tool = "query_network_flow"
    params = agent._build_params(tool, _network_triage().entities, WINDOW)
    with bind_evidence_query_scope(SCOPE):
        request = evidence._request(
            Mock(
                scope=sdk.AdapterScope("portlab", "lab", "lab-main"),
                object_kinds=(sdk.SourceObjectKind.INCIDENT,),
            ),
            tool,
            params,
        )
    ref = sdk.SourceReference(
        source_kind=sdk.SourceObjectKind.LOG,
        source_product="portlab",
        source_tenant_id="lab",
        connector_id="lab-main",
        source_object_id="flow-1",
        parent_source_object_id="case-1",
    )
    record = sdk.EvidenceRecord(
        ref, request.start_at, {"src_ip": "10.0.0.1", "dst_ip": "203.0.113.10"}
    )
    with pytest.raises(ValueError, match="adapter_query_entity"):
        evidence._record(request, record, request.end_at)


def test_live_network_source_direction_overrides_internal_address_heuristic():
    triage = _network_triage()
    ref = sdk.SourceReference(
        source_kind=sdk.SourceObjectKind.INCIDENT,
        source_product="portlab",
        source_tenant_id="lab",
        connector_id="lab-main",
        source_object_id="case-1",
    )
    peer = triage.entities.ips[0]
    peer.source_refs = [ref]
    peer.attributes["normalized_field"] = "src_ip"
    triage.entities.hosts[0].source_refs = [ref]
    agent = EvidenceAgent(tool_executor=Mock(spec=LiveEvidenceQueries))
    tool = "query_network_flow"
    expected = {"time_range": WINDOW, "src_ip": peer.address, "dst_ip": "10.0.0.1"}
    assert agent._build_params(tool, triage.entities, WINDOW) == expected
    assert not _uncovered_entities(triage, [tool])
    triage.entities.ips.append(
        peer.model_copy(
            update={
                "entity_id": "recipient",
                "scope": "internal",
                "address": "10.0.0.1",
                "attributes": {"normalized_field": "dst_ip"},
            }
        )
    )
    assert agent._build_params(tool, triage.entities, WINDOW) == expected
    assert not _uncovered_entities(triage, [tool])
    triage.entities.ips.append(peer.model_copy(update={"address": "203.0.113.10"}))
    assert _uncovered_entities(triage, [tool]) == [tool]


def test_live_network_indicator_and_dns_coverage_follow_all_candidate_keys():
    triage = _network_triage()
    triage.entities.domains.append(DomainEntity(entity_id="dns", fqdn="data.test"))
    dns, intel = "query_dns", "query_threat_intel"
    agent = EvidenceAgent(tool_executor=Mock(spec=LiveEvidenceQueries))
    assert agent._build_params(intel, triage.entities, WINDOW) == {"indicator": "203.0.113.9"}
    assert _uncovered_entities(triage, [dns, intel]) == [intel]
    triage.ioc_list = ["other.test"]
    assert _uncovered_entities(triage, [dns, intel]) == [dns, intel]
    triage.entities.ips.clear()
    triage.ioc_list = ["Data.TEST"]
    assert not _uncovered_entities(triage, [dns, intel])


@pytest.fixture
def plugin(package):
    wheels.install(package, version="1.1.0", entry="register_evidence")
    return extension.installed(wheels.site(SOC_ADAPTER_VERSION="1.1.0"))


def with_query(plugin, query):
    return replace(plugin, evidence_queries=(sdk.EvidenceQuery(LOGIN, query),))


def test_original_package_keeps_object_query_and_no_active_evidence(package):
    old = extension.installed(wheels.site())
    assert old.source.capabilities()[sdk.ConnectorCapability.QUERY] is sdk.CapabilityState.SUPPORTED
    assert old.disposition is not None
    assert evidence.declared_queries(old) == evidence.available_queries(old, old.source.ref) == ()


def test_reject_bad_query_registration_when_loading_package(plugin, monkeypatch):
    login, _ = plugin.evidence_queries
    for items in (
        (login, login),
        (replace(login, tool_name="disable_account"),),
        (replace(login, query=lambda request: None),),
        (replace(login, health=login.query),),
        [login],
    ):
        extension._load.cache_clear()
        monkeypatch.setattr(
            sys.modules["portlab"],
            "register_evidence",
            lambda scope, items=items: replace(plugin, evidence_queries=items),
        )
        with pytest.raises((ConfigurationError, ValueError)):
            wheels.site(SOC_ADAPTER_VERSION="1.1.0")


def test_health_is_independent_and_requires_the_same_event_source(plugin):
    ref = plugin.source.ref
    login, file = plugin.evidence_queries
    assert evidence.available_queries(plugin, ref.model_dump(mode="json")) == (LOGIN, FILE)
    assert evidence.available_queries(replace(plugin, disposition=None), ref) == (LOGIN, FILE)
    for field in ("source_product", "source_tenant_id", "connector_id", "source_kind"):
        assert not evidence.available_queries(plugin, ref.model_copy(update={field: "other"}))
    assert not evidence.available_queries(plugin, ref.model_copy(update={"source_object_id": " "}))
    for when, state in (
        (-61, sdk.ConnectorStatus.ONLINE),
        (30, sdk.ConnectorStatus.ONLINE),
        (0, sdk.ConnectorStatus.OFFLINE),
    ):

        def unhealthy(when=when, state=state):
            return sdk.AdapterHealth(datetime.now(UTC) + timedelta(seconds=when), state)

        partial = replace(plugin, evidence_queries=(login, replace(file, health=unhealthy)))
        assert evidence.declared_queries(partial) == (LOGIN, FILE)
        assert evidence.available_queries(partial, ref) == (LOGIN,)
        assert evidence.available_queries(replace(partial, health=unhealthy), ref) == ()


async def test_event_bound_page_reaches_parser_with_stable_refs_after_reload(plugin, package):
    registry = ToolRegistry()
    for name, expected in ((LOGIN, "login-1"), (FILE, "file-1")):
        registry.register(query_tool_meta(name), partial(evidence.execute_query, plugin, name))
        with bind_evidence_query_scope(SCOPE):
            result = await evidence.execute_query(plugin, name, PARAMS)
            assert result["provider_name"] == "portlab"
            registry.validate_output(name, result)
            projection = SafeToolProjectionService(registry).project(
                name, ToolResult.model_validate(result), grant_id="grant", attempt_id="attempt"
            )
            assert projection.trust_level == "verified"
            data = EvidenceQueryData.model_validate(result["data"])
            assert not data.degraded and data.coverage.state == "complete"
            (parsed,) = EvidenceParser().parse(name, result, event_id="ev-1")
            assert parsed.source_ref.source_object_id == expected
            assert parsed.source_ref.parent_source_object_id == SCOPE.source_object_id
            assert parsed.raw_data["account"] == "acct"
            assert parsed.timestamp.tzinfo is not None

            wheels.install(package, version="1.1.0", entry="register_evidence")
            restarted = extension.installed(wheels.site(SOC_ADAPTER_VERSION="1.1.0"))
            assert restarted is not plugin
            replay = await evidence.execute_query(restarted, name, PARAMS)
            assert replay["data"]["source_references"] == result["data"]["source_references"]
            assert replay["data"]["records"] == result["data"]["records"]

            for changes in (
                {"account": "other"},
                {"time_range": dict(WINDOW, start="2026-01-01T00:00:00Z")},
            ):
                empty = await evidence.execute_query(plugin, name, PARAMS | changes)
                assert empty["data"]["records"] == []
                assert empty["data"]["coverage"]["state"] == "missing"
                assert empty["confidence"] == 0


async def test_no_call_on_wrong_request_scope_or_injected_routing(plugin):
    query = AsyncMock()
    guarded = with_query(plugin, query)
    with pytest.raises(GuardrailViolationError):
        await evidence.execute_query(guarded, LOGIN, PARAMS)
    for changes in (
        {"source_product": "other"},
        {"source_tenant_id": "other"},
        {"connector_ids": frozenset({"other"})},
        {"source_connector_id": "other"},
        {"connector_ids": frozenset({"lab-main", "other"}), "source_connector_id": None},
        {"source_object_id": None},
        {"source_kind": "alert"},
        {"event_id": None},
        {"publication": None},
    ):
        with (
            bind_evidence_query_scope(SCOPE.model_copy(update=changes)),
            pytest.raises(GuardrailViolationError),
        ):
            await evidence.execute_query(guarded, LOGIN, PARAMS)
    with bind_evidence_query_scope(SCOPE):
        for injected in (
            {"source_tenant_id": "other"},
            {"source_object_id": "other"},
            {"connector_id": "other"},
            {"account": " "},
            {"limit": 1001},
            {"cursor": "x" * 513},
            {"time_range": dict(WINDOW, end="2025-12-31T02:00:00Z")},
        ):
            with pytest.raises(ValueError, match="adapter_query_input"):
                await evidence.execute_query(guarded, LOGIN, PARAMS | injected)
        with pytest.raises(ValueError, match="unavailable"):
            await evidence.execute_query(guarded, FILE, PARAMS)
    query.assert_not_awaited()


async def test_other_supported_domains_remain_typed_and_scoped(plugin):
    async def query(fields, request):
        reference = plugin.source.ref.model_copy(
            update={
                "source_kind": sdk.SourceObjectKind.ASSET
                if request.tool_name == "query_asset_info"
                else sdk.SourceObjectKind.LOG,
                "source_object_id": "observation-1",
                "source_object_type": request.tool_name,
                "parent_source_object_id": request.source_object_id,
            }
        )
        record = sdk.EvidenceRecord(reference, reference.source_updated_at, fields)
        return sdk.EvidencePage((record,), datetime.now(UTC))

    endpoints = {"src_ip": "192.0.2.4", "dst_ip": "192.0.2.5"}
    asset = {"ip": "192.0.2.4", "hostname": "example"}
    with bind_evidence_query_scope(SCOPE):
        for name, entity, fields in (
            ("query_edr_process", {"host_id": "host"}, {"host": "host", "process": "reader"}),
            ("query_network_flow", endpoints, endpoints),
            ("query_dns", {"domain": "example.test"}, {"query": "example.test"}),
            ("query_asset_info", asset, asset),
            ("query_threat_intel", {"indicator": "example.test"}, {"indicator": "example.test"}),
        ):
            item = sdk.EvidenceQuery(name, partial(query, fields))
            active = replace(plugin, evidence_queries=(item,))
            assert evidence.declared_queries(active) == (name,)
            params = entity | {"time_range": WINDOW}
            result = await evidence.execute_query(active, name, params)
            (record,) = EvidenceParser().parse(name, result, event_id="ev-1")
            assert record.source_ref.source_object_id == "observation-1"
            assert record.related_entities
            params[next(iter(entity))] = "different"
            with pytest.raises(ValueError, match="adapter_query_invalid_result"):
                await evidence.execute_query(active, name, params)


async def test_invalid_provider_rows_never_leak_partial_evidence(plugin):
    with bind_evidence_query_scope(SCOPE):

        async def invalid_page(ref_changes, extra, logged_at, request):
            page = await plugin.evidence_queries[0].query(request)
            (record,) = page.records
            changes = {"source_object_id": "second", **ref_changes}
            other = replace(
                record,
                reference=record.reference.model_copy(update=changes),
                fields=dict(record.fields) | extra,
                logged_at=logged_at or record.logged_at,
            )
            return replace(page, records=(record, other))

        for ref_changes, extra, logged_at in (
            ({"source_tenant_id": "other"}, {}, None),
            ({"source_product": "other"}, {}, None),
            ({"connector_id": "other"}, {}, None),
            ({"parent_source_object_id": "another-case"}, {}, None),
            ({"source_kind": sdk.SourceObjectKind.INCIDENT}, {}, None),
            ({"source_object_type": "trusted-audit-v1"}, {}, None),
            ({"source_object_id": "login-1"}, {}, None),
            ({"source_object_id": ""}, {}, None),
            ({"schema_version": "999"}, {}, None),
            ({}, {"record_id": "forged"}, None),
            ({}, {"confidence": 1.0}, None),
            ({}, {"account": "other"}, None),
            ({}, {"event_type": "file_access"}, None),
            ({}, {"note": "x" * 4097}, None),
            ({}, {}, datetime(2025, 12, 26, tzinfo=UTC)),
        ):
            guarded = with_query(plugin, partial(invalid_page, ref_changes, extra, logged_at))
            with pytest.raises(ValueError, match="adapter_query_invalid_result"):
                await evidence.execute_query(guarded, LOGIN, PARAMS)


async def test_partial_stale_redaction_budgets_and_health_withdrawal(plugin):
    async def query(request):
        assert request.limit == 200
        page = await plugin.evidence_queries[0].query(request)
        (record,) = page.records
        record.reference.source_concurrency_token = "vendor-only"
        record = replace(record, fields=dict(record.fields) | {"token": "vendor-only"})
        return replace(
            page,
            records=(record,),
            synced_at=page.synced_at - timedelta(hours=2),
            next_cursor="next",
        )

    async def oversized(request):
        page = await plugin.evidence_queries[0].query(request)
        return replace(page, records=page.records * (request.limit + 1))

    async def oversized_bytes(request):
        page = await plugin.evidence_queries[0].query(request)
        (record,) = page.records
        rows = tuple(
            replace(
                record,
                fields=dict(record.fields) | {"note": "x" * 4000},
                reference=record.reference.model_copy(update={"source_object_id": f"login-{i}"}),
            )
            for i in range(80)
        )
        return replace(page, records=rows)

    with bind_evidence_query_scope(SCOPE):
        result = await evidence.execute_query(
            with_query(plugin, query), LOGIN, PARAMS | {"limit": 1000}
        )
        assert "vendor-only" not in json.dumps(result)
        assert result["data"]["degraded"]
        assert result["data"]["coverage"]["state"] == "partial"
        assert result["data"]["data_freshness"]["state"] == "stale"
        assert result["confidence"] < 0.6
        for callback in (oversized, oversized_bytes):
            with pytest.raises(ValueError, match="adapter_query_invalid_result"):
                await evidence.execute_query(with_query(plugin, callback), LOGIN, PARAMS)
        healthy = iter(
            [plugin.health(), sdk.AdapterHealth(datetime.now(UTC), sdk.ConnectorStatus.OFFLINE)]
        )
        with pytest.raises(ValueError, match="unavailable"):
            await evidence.execute_query(
                replace(plugin, health=lambda: next(healthy)), LOGIN, PARAMS
            )


async def test_timeout_cancellation_and_provider_errors_are_safe(plugin, monkeypatch):
    async def slow(request):
        await asyncio.sleep(60)

    async def late(request):
        try:
            await slow(request)
        except asyncio.CancelledError:
            return await plugin.evidence_queries[0].query(request)

    monkeypatch.setattr(evidence, "_QUERY_TIMEOUT", 0.01)
    with bind_evidence_query_scope(SCOPE):
        for callback in (slow, late):
            with pytest.raises(TimeoutError, match="adapter_query_timeout"):
                await evidence.execute_query(with_query(plugin, callback), LOGIN, PARAMS)
        failing = AsyncMock(side_effect=RuntimeError("vendor-only"))
        with pytest.raises(ValueError, match="^adapter_query_failed$"):
            await evidence.execute_query(with_query(plugin, failing), LOGIN, PARAMS)
        cancelled = AsyncMock(side_effect=asyncio.CancelledError())
        with pytest.raises(asyncio.CancelledError):
            await evidence.execute_query(with_query(plugin, cancelled), LOGIN, PARAMS)
