"""IOC 候选、命令前像和读回投影的无数据库回归。"""

from types import SimpleNamespace

import pytest

from app.adapters.ohos_probe.action_params import ground_probe_proposal, probe_action_targets
from app.adapters.ohos_probe.adapter import _command_body
from app.adapters.ohos_probe.command import (
    IOC_UPDATE_OPERATION,
    ProbeCommandValidationError,
    ioc_rollback_document,
    merge_ioc_document,
)
from app.adapters.ohos_probe.ioc_state import builtin_categories, merge_baseline
from app.adapters.ohos_probe.receipt_view import completed_ioc_readback
from app.models.entities import DomainEntity, EntitySet, FileEntity, IPEntity
from app.services.rollback_service import _rollback_parameters


def test_generated_ioc_add_and_explicit_replace():
    entities = EntitySet(
        ips=[IPEntity(entity_id="b", address="192.0.2.2", attributes={"remote_port": 443})],
        domains=[DomainEntity(entity_id="domain", fqdn="b.invalid")],
        files=[
            FileEntity(entity_id="path", path="/sample"),
            FileEntity(entity_id="hash", hash="a" * 64),
        ],
    )
    rows = probe_action_targets(IOC_UPDATE_OPERATION, entities)
    assert len(rows) == 4
    base = {
        "version": "v1",
        "ipBlacklist": {"192.0.2.1": "A"},
        "portBlacklist": {"80": "A"},
        "domainBlacklist": [{"domain": "a.invalid", "ruleId": "A"}],
        "pathBlacklist": [{"path": "/old", "ruleId": "A"}],
        "sha256Blacklist": {"b" * 64: "A"},
    }
    for kind, name, params in rows:
        target = f"{kind}:{name}"
        _, delta = _command_body(IOC_UPDATE_OPERATION, params, target, generated_version="cmd-1")
        assert delta["op"] == "add" and delta["version"] == "cmd-1"
        merged, previous = merge_baseline(base, delta, builtin=False)
        for key in (base.keys() & delta.keys()) - {"version"}:
            assert len(merged[key]) == 2
            assert previous[key] == base[key]
        assert merge_ioc_document(merged, previous) == base
    for params in ({}, {"iocUpdate": {"ipBlacklist": {"192.0.2.2": "B"}}}):
        _, delta = _command_body(
            IOC_UPDATE_OPERATION, params, "ip:192.0.2.2", generated_version="cmd-2"
        )
        assert set(merge_ioc_document(base, delta)["ipBlacklist"]) == {"192.0.2.1", "192.0.2.2"}
        (grounded,) = ground_probe_proposal(
            IOC_UPDATE_OPERATION, "ip", "192.0.2.2", params, entities
        )
        assert grounded[2]["iocUpdate"]["op"] == "add"
    _, replace = _command_body(
        IOC_UPDATE_OPERATION, {"iocUpdate": {"op": "replace", "ipBlacklist": {}}}, "ip:192.0.2.2"
    )
    assert merge_ioc_document(base, replace)["ipBlacklist"] == {}


def test_invalid_explicit_update_never_falls_back_to_automatic_add():
    entities = EntitySet(ips=[IPEntity(entity_id="ip", address="192.0.2.2")])
    for doc in (None, [], {}, {"op": "remove"}, {"op": "", "ipBlacklist": {}}):
        params = {"parameters": {"iocUpdate": doc}}
        with pytest.raises(ProbeCommandValidationError):
            _command_body(IOC_UPDATE_OPERATION, params, "ip:192.0.2.2")
        assert not ground_probe_proposal(IOC_UPDATE_OPERATION, "ip", "192.0.2.2", params, entities)
    remove = {"op": "remove", "ipBlacklist": {"192.0.2.2": "B"}}
    for params in (remove, {"parameters": remove}, {"iocUpdate": remove}):
        (row,) = ground_probe_proposal(IOC_UPDATE_OPERATION, "ip", "192.0.2.2", params, entities)
        assert row[2]["iocUpdate"]["op"] == "remove"


def test_factory_and_unknown_categories_are_not_interchangeable():
    delta = {"version": "new", "op": "add", "pathBlacklist": [{"path": "/demo", "ruleId": "D"}]}
    merged, previous = merge_baseline({}, delta, builtin=True)
    assert merged["pathBlacklist"] == builtin_categories()["pathBlacklist"] + delta["pathBlacklist"]
    assert previous is None and "cmdlineKeywords" not in merged
    for prior in ({}, {"pathBlacklist": None}, {"pathBlacklist": {}}):
        with pytest.raises(ProbeCommandValidationError, match="ioc_baseline_unverified"):
            merge_baseline({"version": "legacy", **prior}, delta, builtin=False)
    with pytest.raises(ProbeCommandValidationError, match="ioc_increment_requires_value"):
        merge_baseline({}, {**delta, "pathBlacklist": None}, builtin=True)
    _, previous = merge_baseline({"version": "v1"}, delta, builtin=True)
    assert previous["pathBlacklist"] == builtin_categories()["pathBlacklist"]


def test_rollback_requires_complete_known_preimage():
    applied = {"version": "v2", "ipBlacklist": {"192.0.2.1": "A"}, "domainBlacklist": []}
    action = SimpleNamespace(tool_name=IOC_UPDATE_OPERATION, parameters={"iocUpdate": applied})
    assert _rollback_parameters(action) is None
    for previous in (
        None,
        {},
        {"version": "v1"},
        {"version": "v1", "ipBlacklist": {}},
        {"version": "v1", "ipBlacklist": None, "domainBlacklist": []},
        {"version": "v1", "ipBlacklist": [], "domainBlacklist": []},
    ):
        action.parameters["previousIocUpdate"] = previous
        assert ioc_rollback_document(previous, applied) is None
        assert _rollback_parameters(action) is None
    action.parameters["previousIocUpdate"] = {
        "version": "rb",
        "ipBlacklist": {},
        "domainBlacklist": [],
    }
    assert _rollback_parameters(action)["iocUpdate"] == {
        "version": "rb",
        "op": "replace",
        "ipBlacklist": {},
        "domainBlacklist": [],
    }
    applied["scope"] = [{}]
    assert _rollback_parameters(action) is None


def test_readback_supplement_preserves_real_conflicts():
    step = dict(
        op=IOC_UPDATE_OPERATION, success=True, readback_verified=True, targetDigest="a" * 64
    )
    latest = dict(
        command_id="c",
        device_id="d",
        event_id="e",
        execution_status="confirmed",
        orphan=False,
        verified=True,
        all_succeeded=True,
        results=[step],
    )
    older = dict(
        latest,
        execution_status="unknown",
        verified=False,
        verification_reason="ioc_readback_missing",
    )
    assert completed_ioc_readback(latest, older)
    assert not completed_ioc_readback(older, latest)
    assert not completed_ioc_readback(dict(latest, event_id=None), dict(older, event_id=None))
    for patch in (
        dict(orphan=True),
        dict(event_id="other"),
        dict(execution_status="failed"),
        dict(results=[dict(step, targetDigest="b" * 64)]),
        dict(results=[step, step]),
        dict(verification_reason="target_mismatch"),
    ):
        assert not completed_ioc_readback(latest, {**older, **patch})
