"""B3 传输计量。签发、闭合契约、投影、规则与评分的纯内存回放。"""

from datetime import UTC, datetime, timedelta
from itertools import permutations

import pytest
from pydantic import ValidationError

from app.audit_export.contract import Record
from app.audit_export.producer import Upload, adapt
from app.detection.operators.base import OperatorExecutionContext
from app.detection.operators.event_sequence import EventSequenceOperator, selected_sequences
from app.detection.sequences.evidence import StepRef
from app.detection.sequences.releases import (
    ACCOUNT_EXFIL_SEQUENCE_V1,
    ANOMALOUS_UNTRUSTED,
    DEVICE_REVIEWS,
    LARGE_UPLOAD,
    READ_SECONDS,
    SENSITIVE_UPLOAD_SEQUENCE_V1,
    UNKNOWN_TRANSFER,
    eligible_rows,
)
from app.detection.sequences.risk import score_chain
from app.detection.sequences.volume import UploadIndex, expand, large, metered, redundant_upload_ids
from app.ingestion.audit_sources import audit_entity_refs, project_audit_source
from app.models.behavior_observation import BehaviorObservation
from app.services.cross_domain_case import _rule

START = datetime(2026, 12, 1, tzinfo=UTC)
RULE = ANOMALOUS_UNTRUSTED[0]


def _event(
    key,
    offset,
    *,
    size=550_000,
    task="task-a",
    instance="session-1",
    transfer="upload-private",
    destination="target",
    trust="untrusted",
    mode=None,
    part=None,
):
    common = dict(
        session=dict(
            account="account1",
            device="station",
            tenant_id="lab",
            session_id="ops",
            session_instance=instance,
        ),
        transfer_id=transfer,
        destination=destination,
        volume_kind=mode,
        part_id=part,
        sha256="a" * 64,
    )
    return Upload.model_validate(
        dict(
            **common,
            kind="upload",
            event_id=key,
            completed_at=START + timedelta(seconds=offset),
            revision=1,
            task_id=task,
            destination_trust=trust,
            sent_bytes=size,
            receipt=dict(**common, committed_bytes=size, outcome="success"),
        )
    )


def _upload(key, offset, *, issuer="sender", realm="shared", legacy=False, **options):
    record = adapt(_event(key, offset, **options))
    data = record.model_dump(mode="json", exclude_unset=True, exclude_none=True)
    if legacy:
        # 旧签发端未发送 transfer_ref 和 volume_kind，历史不能凭空还原传输号。
        data.pop("volume_kind")
        data.pop("transfer_ref")
    wire = Record.model_validate(data)
    attrs = project_audit_source(
        wire.product,
        dict(
            **data,
            direction="upload",
            trusted_device=wire.device,
            audit_issuer=issuer,
            audit_realm=realm,
        ),
        verified=True,
    )
    return StepRef(key, wire.occurred_at, attrs["action"], attrs["category"], 1, attrs)


def _prefix(upload):
    context = {
        k: upload.normalized_attributes[k]
        for k in (
            "account_id",
            "session_id",
            "audit_realm",
            "audit_issuer",
            "session_instance",
            "task_alias",
            "trusted_device_fingerprint",
            "result",
        )
        if k in upload.normalized_attributes
    }
    return [
        StepRef("login", START, "anomalous_login", "identity", 1, context),
        StepRef(
            "read",
            START + timedelta(seconds=20),
            "sensitive_access",
            "data_access",
            1,
            dict(**context, object_class="restricted", quantity=1500),
        ),
    ]


def _select(rows, rule=RULE):
    return [chain for chain, _ in selected_sequences(list(eligible_rows(rule, rows)), rule)]


def _observation(point):
    product = {
        "identity": "account_audit",
        "data_access": "business_audit",
    }.get(point.category, "upload_audit")
    return BehaviorObservation(
        observation_id=point.observation_id,
        source_tenant_id="lab",
        detection_scope_id="lab",
        source_ref=dict(
            source_product=product,
            connector_id="fixture",
            source_kind="log",
            source_object_id=point.observation_id,
            source_revision=point.source_revision,
        ),
        observed_at=point.observed_at,
        ingested_at=point.observed_at,
        entity_refs=audit_entity_refs({**point.normalized_attributes, "action": point.action}),
        action=point.action,
        category=point.category,
        normalized_attributes=point.normalized_attributes,
        content_hash="0" * 64,
        observation_hash="0" * 64,
        idempotency_key=point.observation_id,
        provenance=dict(source_record_id=point.observation_id),
    )


def _runs(*uploads):
    idx = UploadIndex(metered(uploads))
    read = _prefix(uploads[0])[-1]
    return [
        expand(idx.point(row, run))
        for _, row, run in idx.after(read, read.normalized_attributes.get("task_alias"))
        if run is not None
    ]


def test_receiver_snapshot_is_stable_and_requires_matching_receipt():
    event = _event("a", 40)
    record = adapt(event)
    assert record.volume_kind == "snapshot"
    assert record.transfer_ref == adapt(_event("b", 41, mode="snapshot")).transfer_ref
    assert record.transfer_ref and event.transfer_id not in record.model_dump_json()
    assert event.sha256 not in record.model_dump_json()
    event.receipt.sha256 = "b" * 64
    assert adapt(event).result == "failure"
    event.receipt = None
    missing = adapt(event)
    assert missing.result == "unknown" and missing.upload_bytes is None
    with pytest.raises(ValidationError):
        adapt(_event("part-without-mode", 40, part="1"))
    with pytest.raises(ValidationError):
        adapt(_event("delta-without-part", 40, mode="delta"))


@pytest.mark.parametrize("mode", [None, "snapshot", "delta"])
def test_repeat_receipt_has_one_effect_even_across_issuers_and_all_arrival_orders(mode):
    part = "p1" if mode == "delta" else None
    first = _upload("first", 40, mode=mode, part=part)
    second = _upload("dup", 41, mode=mode, part=part, issuer="receiver")
    assert metered([first, second]) == [first]
    assert redundant_upload_ids([first, second]) == {"dup"}
    for order in permutations([*_prefix(first), first, second]):
        (chain,) = _select(order)
        assert chain[-1].observation_id == "first"
        score, level, reasons, _ = score_chain(chain, RULE, trusted=True)
        assert (score, level) == (85, "high")
        assert "large_upload" not in reasons


def test_deltas_count_once_with_traceable_refs_and_no_snapshot_or_retry_overlap():
    first = _upload("p1", 40, mode="delta", part="1")
    repeat = _upload("d1", 41, mode="delta", part="1", issuer="receiver")
    snapshot = _upload("total", 42)
    retry = _upload("retry", 43, mode="retry", part="1")
    last = _upload("p2", 44, mode="delta", part="2", issuer="receiver")
    assert retry.action == "egress_review"
    assert not _runs(first, repeat, snapshot, retry)
    (point,) = _runs(first, repeat, snapshot, retry, last)
    window = point.normalized_attributes["upload_window"]
    assert window["reported_bytes"] == 1_100_000 and window["estimated"] is False
    assert window["refs"] == [{"observation_id": key, "source_revision": 1} for key in ("p1", "p2")]
    for order in permutations([first, repeat, snapshot, retry, last]):
        chains = _select([*_prefix(first), *order])
        assert max(score_chain(c, RULE, trusted=True)[0] for c in chains) == 92
    conflict = _upload("conflict", 46, mode="delta", part="1", size=10)
    assert metered([first, repeat, last, conflict]) == [last]


@pytest.mark.parametrize(
    "scope",
    [
        dict(task="task-b"),
        dict(transfer="independent"),
        dict(destination="elsewhere"),
        dict(realm="independent"),
        dict(realm=None),
    ],
)
def test_independent_scope_is_neither_deduplicated_nor_added(scope):
    first = _upload("first", 40, mode="delta", part="1")
    other = _upload("other", 41, mode="delta", part="1", **scope)
    last = _upload("last", 42, mode="delta", part="2", **scope)
    assert metered([first, other]) == [first, other]
    assert not redundant_upload_ids([first, other])
    assert not _runs(first, last)


def test_background_only_contains_proven_repeats_and_reverses_on_conflict():
    def snap(i, size):
        return _upload(str(i), 40 + i, size=size)

    snapshots = [snap(1, 10), snap(2, 10), snap(3, 20), snap(4, 20)]
    assert redundant_upload_ids(snapshots) == {"2", "4"}
    assert not redundant_upload_ids([*snapshots, snap(5, 10)])
    assert not redundant_upload_ids([*snapshots, _upload("new", 45, size=20, trust="new")])
    deltas = [
        _upload(str(i), 40 + i, mode="delta", part=part)
        for i, part in enumerate(("1", "2", "1", "2"))
    ]
    assert redundant_upload_ids(deltas) == {"2", "3"}
    other_size = _upload("conflict", 45, mode="delta", part="1", size=12)
    assert redundant_upload_ids([*deltas, other_size]) == {"3"}


def test_background_keeps_incomplete_identity_legacy_exceptions_and_distinct_modes():
    first = _upload("first", 40)
    second = _upload("second", 41)
    for key in (
        "audit_issuer",
        "account_id",
        "session_id",
        "session_instance",
        "trusted_device_fingerprint",
        "task_alias",
        "destination_alias",
        "transfer_alias",
    ):
        attrs = first.normalized_attributes.copy()
        del attrs[key]
        assert not redundant_upload_ids(
            [point._replace(normalized_attributes=attrs) for point in (first, second)]
        )
    for extra in (
        {"exception_declared": "software_upgrade"},
        {"exception_reason": "task_mismatch"},
        {"audit_exception": "authorized_backup"},
        {"withdrawn": True},
        {"result": "partial"},
    ):
        corrected = _upload("correction", 42)._replace(
            normalized_attributes={**first.normalized_attributes, **extra}
        )
        assert not redundant_upload_ids([first, second, corrected])
    assert not redundant_upload_ids(
        [
            first,
            _upload("delta", 41, mode="delta", part="1"),
            _upload("legacy", 42, legacy=True),
            _upload("old", 43, legacy=True),
        ]
    )


def test_meter_before_trust_filter_and_do_not_move_receipt_time():
    first = _upload("early", 10, trust="trusted")
    for rule, trust in ((RULE, "untrusted"), (SENSITIVE_UPLOAD_SEQUENCE_V1, "new")):
        relabeled = _upload("late", 40, trust=trust, mode="snapshot")
        assert not _select([*_prefix(first), relabeled, first], rule)
        increased = _upload("larger", 41, trust=trust, size=600_000)
        assert _select([*_prefix(first), first, relabeled, increased], rule)
        assert not _runs(first, relabeled, increased)


def test_paged_shadow_rechecks_cross_source_snapshot_before_trust_filter():
    first = _upload("early", 10, trust="trusted")
    rule = _rule(RULE, "lab")

    def page(points):
        return OperatorExecutionContext(
            source_tenant_id="lab",
            cutoff_at=START + timedelta(seconds=60),
            observations=[_observation(point) for point in points],
            snapshots=[],
        )

    for size in (550_000, 600_000):
        engine = EventSequenceOperator()
        last = _upload("last", 40, issuer="receiver", size=size)
        assert not engine.evaluate(rule, page([*_prefix(first), last]), more_pages=True)
        result = engine.evaluate(rule, page([first]))
        assert [match.observation_ids for match in result] == (
            [] if size == 550_000 else [["login", "read", "last"]]
        )


@pytest.mark.parametrize("rule", DEVICE_REVIEWS)
def test_new_device_rules_recheck_destination_after_snapshot_metering(rule):
    first = _upload("first", 40, trust="trusted")
    login, read = _prefix(first)
    prefix = [
        login._replace(
            action="login",
            normalized_attributes={**login.normalized_attributes, "new_device": True},
        ),
        read._replace(action=rule.sequence_steps[1]["action"]),
    ]
    assert not _select([*prefix, first], rule)
    assert not _select([*prefix, first, _upload("dup", 41, trust="new")], rule)
    assert _select([*prefix, first, _upload("more", 41, trust="new", size=550001)], rule)


def test_confirmed_size_still_opens_unknown_destination_rule():
    direct = _upload("direct", 40, legacy=True, size=LARGE_UPLOAD, trust="unknown")
    first = _upload("first", 40, mode="delta", part="1", trust="unknown")
    last = _upload("last", 41, mode="delta", part="2", trust="unknown")
    for uploads in ([direct], [first, last]):
        (chain,) = _select([*_prefix(uploads[0]), *uploads], UNKNOWN_TRANSFER)
        assert large(chain[-1].normalized_attributes)
        assert "large_upload" in score_chain(chain, UNKNOWN_TRANSFER, trusted=True)[2]


@pytest.mark.parametrize(
    "scope", [dict(legacy=True), dict(mode="delta", task=None), dict(mode="delta", instance=None)]
)
def test_estimated_windows_cannot_score_or_open_a_large_transfer_rule(scope):
    def pair(trust):
        return [
            _upload(
                str(i), 40 + i, part=None if scope.get("legacy") else str(i), trust=trust, **scope
            )
            for i in (1, 2)
        ]

    (estimated,) = _runs(*pair("untrusted"))
    score, level, reasons, baseline = score_chain(
        [*_prefix(estimated), estimated], RULE, trusted=True
    )
    assert (score, level) == (85, "high")
    assert baseline["review_only"] and "estimated_upload" in reasons
    assert "large_upload" not in reasons
    first, second = pair("unknown")
    assert not _select([*_prefix(first), first, second], UNKNOWN_TRANSFER)


def test_estimates_cannot_remove_tiny_discount_or_promote_a_minimal_tail():
    first = _upload("p1", 40, legacy=True, trust="trusted", size=LARGE_UPLOAD - 2)
    last = _upload("p2", 41, legacy=True, trust="trusted", size=2)
    (point,) = _runs(first, last)
    result = score_chain([_prefix(point)[0], point], ACCOUNT_EXFIL_SEQUENCE_V1, trusted=True)
    assert result[:2] == (26, "low") and "trusted_minimal_transfer" in result[2]
    for legacy in (True, False):
        options = dict(legacy=True) if legacy else dict(mode="delta", part="1")
        start = _upload("start", 40, size=LARGE_UPLOAD - 1, **options)
        if not legacy:
            options["part"] = "2"
        for span in (READ_SECONDS, READ_SECONDS + 1):
            tail = _upload("end", 40 + span, size=1, **options)
            assert tail.action == "egress_review"
            (fragment,) = eligible_rows(RULE, [_observation(tail)])
            assert fragment.normalized_attributes["fragment_only"]
            assert bool(_runs(start, fragment)) == (not legacy and span == READ_SECONDS)
