"""独立短序列穷举、乱序和同会话多任务压测。仅使用影子步骤引用。"""

from datetime import UTC, datetime, timedelta
from itertools import permutations, product
from random import Random

import pytest

from app.detection.operators.event_sequence import selected_sequences
from app.detection.sequences import selection, transfers, volume
from app.detection.sequences.evidence import StepRef
from app.detection.sequences.privileges import assessed
from app.detection.sequences.releases import (
    ACCOUNT_EXFIL_SEQUENCE_V1,
    ANOMALOUS_PRIVILEGE,
    ANOMALOUS_UNTRUSTED,
    CUMULATIVE_TRANSFER,
    GEO_SENSITIVE_SEQUENCE_V2,
    LARGE_UPLOAD,
    ORDINARY_TRANSFER,
    UNKNOWN_TRANSFER,
    UNTRUSTED_TRANSFER,
)
from app.detection.sequences.risk import score_chain

BASE = datetime(2026, 12, 1, tzinfo=UTC)
SENSITIVE = ANOMALOUS_UNTRUSTED[0]


def _row(ref, second, action, scope=None, **changes):
    attrs = {
        "audit_issuer": "fixture",
        "session_instance": "session",
        "trusted_device_fingerprint": "one",
        "result": "success",
    }
    if scope:
        attrs["task_alias"] = scope
    if action in ("sensitive_access", "bulk_read"):
        category = "data_access"
        attrs.update(object_class="sensitive", quantity=850, resource_alias="report")
    elif action == "egress":
        category = "data_exfiltration"
        attrs.update(destination_trust="untrusted", upload_bytes=100_000_000)
    else:
        category = "identity"
    attrs.update(changes)
    return StepRef(ref, BASE + timedelta(seconds=second), action, category, 1, attrs)


def _score(path, release, prior=()):
    return score_chain(path, release, trusted=True, prior=prior)[0]


def _best(paths, release, prior=()):
    return max((_score(p, release, prior) for p in paths), default=None)


def _choices(rows, release, window=None):
    return [path for path, _ in selected_sequences(rows, release, window)]


def test_trusted_small_penalty_is_local_to_one_transfer():
    login = _row("login", 0, "anomalous_login")
    normal = _row("ordinary", 41, "egress", destination_trust="trusted", upload_bytes=1_000_000)
    tiny = _row("tiny", 40, "egress", destination_trust="trusted", upload_bytes=10)
    two_objects = _row(
        "two", 42, "egress", destination_trust="trusted", upload_bytes=10, object_count=2
    )
    rule = ACCOUNT_EXFIL_SEQUENCE_V1
    assert _best(_choices([login, normal], rule), rule) == 48
    for other in (normal, two_objects):
        for stream in permutations([login, other, tiny]):
            selected = _choices(list(stream), rule)
            assert _best(selected, rule) == 48
            assert any(chain[-1] == other for chain in selected)
    # 撤回独立的非微量上传后仍按真实剩余传输降分。
    assert _best(_choices([login, tiny], rule), rule) == 26


def test_late_logins_and_uploads_do_not_replace_an_eligible_task():
    login = _row("a", 1, "anomalous_login", "A")
    read = _row("read", 20, "sensitive_access")
    upload = _row("ua", 40, "egress", "A")
    c = _row("c", 0, "anomalous_login", "C")
    b = _row("b", 2, "anomalous_login", "B")
    again = _row("a2", 3, "anomalous_login", "A")
    unrelated = _row("ud", 30, "egress", "D")
    original = [login, read, upload]
    for extra in ([], [c, b], [c, b, again]):
        assert _best(_choices(original + extra, SENSITIVE), SENSITIVE) == 77
    for stream in permutations(original + [c, b, unrelated]):
        paths = _choices(list(stream), SENSITIVE)
        assert paths == [original]
    assert not _choices([c, b, read, upload], SENSITIVE)
    assert not _choices([login, _row("rb", 20, "sensitive_access", "B"), upload], SENSITIVE)
    # 星号也可以是源系统的一条普通任务标识。
    assert not _choices([login, read, _row("u", 40, "egress", "*")], SENSITIVE)


def test_shared_unscoped_read_cannot_move_trigger_refs_between_tasks():
    rows = [
        _row("b", 1, "anomalous_login", "B"),
        _row("a", 2, "anomalous_login", "A"),
        _row("read", 20, "sensitive_access"),
        _row("ub", 30, "egress", "B", upload_bytes=512),
        _row("ua", 40, "egress", "A"),
    ]
    selected = list(selected_sequences(rows, SENSITIVE))
    assert {volume.task(path[0]) for path, _ in selected} == {"A", "B"}
    for path, trigger in selected:
        assert volume.compatible([*path, *trigger])


def _brute_force(rows, release, window):
    """独立枚举所有动作组合。这里不复用生产索引、兼容性判断或前驱选取。"""
    options = [
        [
            r
            for r in rows
            if r.action in step["action"].split("|") and r.category == step["category"]
        ]
        for step in release.sequence_steps
    ]
    for path in product(*options):
        tasks = {r.normalized_attributes.get("task_alias") for r in path} - {None}
        if len(tasks) > 1:
            continue
        if (path[-1].observed_at - path[0].observed_at).total_seconds() > window:
            continue
        if all(
            0
            < (right.observed_at - left.observed_at).total_seconds()
            <= release.max_step_gap_seconds
            for left, right in zip(path, path[1:], strict=False)
        ):
            yield assessed(list(path))


@pytest.mark.parametrize(
    "rule",
    [
        GEO_SENSITIVE_SEQUENCE_V2,
        ACCOUNT_EXFIL_SEQUENCE_V1,
        SENSITIVE,
        ANOMALOUS_PRIVILEGE,
    ],
    ids=lambda r: r.sequence_id,
)
def test_short_sessions_match_exhaustive_search(rule):
    rng = Random(8821)
    positive = 0
    for _ in range(180):
        rows = []
        for index, step in enumerate(rule.sequence_steps):
            for variant in range(3):
                action = rng.choice(step["action"].split("|"))
                at = rng.randint(index - 1, index + 2) * 36_000
                scope = rng.choice((None, "A", "B"))
                attrs = {}
                if action == "egress":
                    attrs.update(
                        upload_bytes=rng.choice((2, 1024, 1025, LARGE_UPLOAD)),
                        destination_trust="untrusted"
                        if rule == SENSITIVE
                        else rng.choice(("new", "trusted", "untrusted", "unknown")),
                        destination_new=rng.choice((True, False)),
                        object_count=rng.choice((1, 2)),
                    )
                elif action in ("sensitive_access", "bulk_read"):
                    attrs.update(
                        quantity=rng.choice((1, 500, 999, 1000, 9000)),
                        object_class=rng.choice(("sensitive", "restricted")),
                    )
                rows.append(_row(f"{index}-{variant}", at, action, scope, **attrs))
        window = rng.choice((rule.max_window_seconds, 72_000))
        oracle = list(_brute_force(rows, rule, window))
        positive += int(bool(oracle))
        rng.shuffle(rows)
        actual = _choices(rows, rule, window)
        # 实际链还附带反证核查明细。用来源引用核对可达性，另比对每份基线的最高分。
        expected_refs = {tuple(r.observation_id for r in path) for path in oracle}
        assert all(tuple(r.observation_id for r in path) in expected_refs for path in actual)
        for prior in ((), (200, 210, 220), (1200, 1300, 1400)):
            assert _best(actual, rule, prior) == _best(oracle, rule, prior)
    assert positive >= 10


@pytest.mark.parametrize(
    "rule",
    [UNTRUSTED_TRANSFER, ORDINARY_TRANSFER, CUMULATIVE_TRANSFER],
    ids=lambda r: r.sequence_id,
)
def test_transfer_prefilters_by_login_and_latest_viable_first_read(rule):
    ordinary = rule == ORDINARY_TRANSFER
    login = _row("l", 1, "login" if ordinary else "anomalous_login", "A")
    trust = "new" if ordinary else "untrusted"
    read = _row("r", 20, "bulk_read", quantity=1000, object_class="restricted")
    uploads = [
        _row("decoy", 31, "egress", "D", destination_trust=trust),
        _row("good", 40, "egress", "A", destination_trust=trust),
    ]
    distractor = _row("ld", 21, "anomalous_login", "D")
    reads = [read]
    if rule == CUMULATIVE_TRANSFER:
        reads = [
            _row("r1", 20, "bulk_read", quantity=450, object_class="restricted"),
            _row("r2", 25, "bulk_read", quantity=550, object_class="restricted"),
        ]
    if ordinary:
        # 另一个任务的强登录不能屏蔽本任务的普通登录。
        distractor = _row("ld", 2, "anomalous_login", "D")
    results = _choices([login, distractor, *reads, *uploads], rule)
    assert len(results) == 1
    assert results[0][0] == login and results[0][-1] == uploads[1]
    if rule == CUMULATIVE_TRANSFER:
        proof = results[0][1].normalized_attributes["read_window"]
        assert proof["reported_quantity"] == 1000 and proof["read_count"] == 2


def test_long_interleaved_tasks_never_scan_all_tasks_per_read(monkeypatch):
    count = 4000
    rows = [
        *(_row(f"l{i}", i, "anomalous_login", str(i)) for i in range(count)),
        *(
            _row(f"r{i}", count + i, "sensitive_access", quantity=1000, object_class="restricted")
            for i in range(count)
        ),
        *(_row(f"u{i}", count * 2 + i, "egress", str(count - 1 - i)) for i in range(count)),
    ]
    original = volume.task
    calls = 0

    def counted(row):
        nonlocal calls
        calls += 1
        return original(row)

    for module in (selection, transfers, volume):
        monkeypatch.setattr(module, "task", counted)
    paths = list(selection._paths(rows, SENSITIVE, SENSITIVE.max_window_seconds))
    assert len(paths) == count
    assert all(original(p[0]) == original(p[-1]) for p in paths)
    assert _choices(rows, UNTRUSTED_TRANSFER)
    assert calls < 50 * count


@pytest.mark.parametrize(
    "rule,trust",
    [
        (ORDINARY_TRANSFER, "new"),
        (UNKNOWN_TRANSFER, "unknown"),
        (UNTRUSTED_TRANSFER, "untrusted"),
    ],
    ids=lambda r: r.sequence_id if hasattr(r, "sequence_id") else r,
)
def test_transfer_short_sessions_match_exhaustive_search(rule, trust):
    rng = Random(21781)
    for _ in range(190):
        rows = [
            *[
                _row(
                    f"l{i}",
                    rng.randrange(1, 5),
                    rng.choice(["anomalous_login", "login", "login"]),
                    rng.choice([None, "A", "B"]),
                    new_device=bool(rng.randrange(2)),
                )
                for i in range(4)
            ],
            *[
                _row(
                    f"r{i}",
                    rng.randrange(2, 7),
                    "bulk_read",
                    rng.choice([None, "A", "B"]),
                    quantity=rng.choice([1250, 2000, 6300]),
                    object_class="restricted",
                )
                for i in range(4)
            ],
            *[
                _row(
                    f"u{i}",
                    rng.randrange(3, 10),
                    "egress",
                    rng.choice([None, "A", "B"]),
                    destination_trust=trust,
                    upload_bytes=rng.choice([LARGE_UPLOAD, 4000]),
                )
                for i in range(4)
            ],
        ]
        span = 6
        oracle = []
        for path in _brute_force(rows, rule, span):
            _, read, upload = path
            if (
                rule != UNTRUSTED_TRANSFER
                and upload.normalized_attributes["upload_bytes"] < LARGE_UPLOAD
            ):
                continue
            scope = volume.task(read) or volume.task(upload)
            if rule == ORDINARY_TRANSFER and any(
                (not volume.task(login) or not scope or volume.task(login) == scope)
                and (login.action == "anomalous_login" or login.normalized_attributes["new_device"])
                and login.observed_at < read.observed_at
                and (upload.observed_at - login.observed_at).total_seconds() <= span
                for login in rows[:4]
            ):
                continue
            oracle.append(path)
        actual = _choices(rows, rule, span)
        assert all(path in oracle for path in actual)
        for prior in [(), (1000, 1001, 1002)]:
            assert _best(oracle, rule, prior) == _best(actual, rule, prior)
