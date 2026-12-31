"""同一调查保留完整上下文，机器方案只能选择明确归因的对象。"""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.agents.prompts.response_prompt import ResponsePlanLLMResponse
from app.agents.response_agent import ResponseAgent, build_mock_capability_manifest
from app.models.agent_io import ResponseAgentInput, RiskAssessment, TriageResult
from app.models.entities import AccountEntity, EntitySet
from app.models.source import SourceReference
from app.services.action_draft_service import _target_linked
from app.services.entity_validator import validate_entity_set
from app.services.event_service import locator_from_reference, stable_source_record_id
from app.services.response_targets import response_entities
from app.services.source_entity_enricher import enrich_entities_from_source


def _sample():
    path = Path(__file__).resolve().parents[3] / "data/mock/insider_data_exfiltration.scenario.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    sources = [
        (SourceReference.model_validate(item["reference"]), item["normalized"])
        for category in ("incidents", "alerts", "assets")
        for item in data[category]
    ]
    primary = sources[0][0]
    # 与浏览器种子相同，每一条遥测均显式关联到同一案件。
    for item in data["telemetry_timeline"]:
        kind = "asset" if item["channel"] == "asset" else "log"
        ref = SourceReference.model_validate(
            {
                **primary.model_dump(),
                "source_kind": kind,
                "source_object_type": item["channel"],
                "source_object_id": item["record_id"],
            }
        )
        sources.append((ref, item))
    entities = validate_entity_set(
        enrich_entities_from_source(sources).entity_set, provenance="source"
    ).entity_set
    return SimpleNamespace(
        entities=entities,
        creation_source_ref=sources[1][0],
        disposition_source_ref=locator_from_reference(primary),
        source_reference_snapshots=[ref for ref, _ in sources],
    )


_CONTEXT = (
    ("disable_account", "account", "ops-bot"),
    ("disable_account", "account", "system"),
    ("isolate_host", "host", "PC-FIN-077"),
    ("isolate_host", "host", "PC-FIN-099"),
    ("block_ip", "ip", "192.0.2.53"),
)


@pytest.mark.parametrize("model", [False, True])
async def test_only_approved_subjects_survive_rules_model_and_coverage(model):
    event = _sample()
    evidence = event.entities.model_copy(deep=True)
    assert {"ops-bot", "system"} <= {a.username for a in evidence.accounts}
    assert {"PC-FIN-077", "PC-FIN-099"} <= {h.hostname for h in evidence.hosts}
    assert "192.0.2.53" in {ip.address for ip in evidence.ips}
    triage = TriageResult(
        entities=evidence,
        event_type="data_exfiltration",
        severity="critical",
        need_investigation=True,
    )
    memory = AsyncMock()
    memory.read.side_effect = lambda event_id, key: (
        triage.model_dump(mode="json") if key == "triage_result" else None
    )
    client = AsyncMock() if model else None
    if client:
        client.chat.return_value = SimpleNamespace(
            parsed=ResponsePlanLLMResponse.model_validate(
                {
                    "actions": [
                        {"tool_name": tool, "target_type": kind, "target": target}
                        for tool, kind, target in _CONTEXT
                    ]
                }
            )
        )
    agent = ResponseAgent(
        event_service=SimpleNamespace(get_event=AsyncMock(return_value=event)),
        working_memory=memory,
        capability_manifest=build_mock_capability_manifest(),
        llm_client=client,
    )
    plan = await agent._run(
        ResponseAgentInput(
            event_id="fixture",
            risk_assessment=RiskAssessment(
                risk_score=92, confidence=0.95, severity="critical", scoring_mode="rule_only"
            ),
        )
    )
    if client:
        client.chat.assert_awaited_once()
    subjects = {
        (action.tool_name, action.target)
        for action in plan.actions
        if action.target_type in {"host", "account", "ip"}
    }
    assert subjects == {
        ("disable_account", "zhangsan"),
        ("isolate_host", "PC-FIN-023"),
        ("block_ip", "203.0.113.88"),
    }
    assert all(
        action.disposition_source_ref == event.disposition_source_ref
        for action in plan.actions
        if action.target_type in {"host", "account", "ip"}
    )
    assert event.entities == evidence


def test_manual_target_needs_explicit_basis_for_context_and_foreign_sources():
    event = _sample()
    primary = event.source_reference_snapshots[0]
    row = SimpleNamespace(
        entities=event.entities.model_dump(mode="json"),
        creation_source_ref=event.creation_source_ref.model_dump(mode="json"),
        source_reference_snapshots=[
            ref.model_dump(mode="json") for ref in event.source_reference_snapshots
        ],
        current_primary_source_record_id=stable_source_record_id(
            identity="|".join(primary.identity)
        ),
        disposition_source_ref=event.disposition_source_ref.model_dump(mode="json"),
        primary_conflict=False,
        raw_alert_snapshot={},
    )
    for _, kind, target in _CONTEXT:
        assert not _target_linked(row, kind, target)
    assert _target_linked(row, "account", "zhangsan")
    assert _target_linked(row, "ip", "203.0.113.88")
    assert _target_linked(row, "domain", "unknown-upload-example.com")
    row.entities["accounts"][0]["source_refs"][0]["source_tenant_id"] = "foreign"
    assert not _target_linked(row, "account", "zhangsan")


def test_legacy_standalone_sample_and_alert_asset_collision():
    sample = EntitySet(accounts=[AccountEntity(entity_id="a", username="alice")])
    assert response_entities(sample) == sample
    event = _sample()
    primary, alert = event.source_reference_snapshots[:2]
    asset = next(ref for ref in event.source_reference_snapshots if ref.source_kind == "asset")
    fields = {"hostname": "DB-002", "account": "alice", "src_ip": "203.0.113.5"}
    entities = enrich_entities_from_source([(asset, fields), (alert, fields)]).entity_set
    targets = response_entities(
        entities, locator=locator_from_reference(primary), snapshots=[primary, asset, alert]
    )
    assert targets.accounts[0].source_refs == targets.hosts[0].source_refs == [alert]
    assert entities.ips and not targets.ips
    assert (
        response_entities(
            entities, locator=locator_from_reference(primary), snapshots=[primary, asset]
        )
        == EntitySet()
    )
