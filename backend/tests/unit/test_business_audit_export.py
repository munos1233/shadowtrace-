"""发行方仅发送已提交的业务事实。单测不依赖 SOC 的注册表或外部服务。"""

import hashlib
import json

import httpx
import pytest

from app.audit_export.producer import (
    AuditExporter,
    ExportConfig,
    ExportFailure,
    adapt,
    load_config,
    parse_event,
)

BASE = dict(
    session={"tenant_id": "ohos", "account": "u1", "device": "board", "session_id": "s1"},
    event_id="txn-1",
    completed_at="2026-12-17T09:30:00+08:00",
    revision=1,
)
DIGEST = hashlib.sha256(b"abc").hexdigest()
UPLOAD = dict(
    **BASE,
    kind="upload",
    transfer_id="t1",
    destination="sink",
    destination_trust="new",
    sent_bytes=3,
    sha256=DIGEST,
)
RECEIPT = dict(
    session=BASE["session"],
    transfer_id="t1",
    destination="sink",
    committed_bytes=3,
    sha256=DIGEST,
    outcome="success",
)
CONFIG = dict(
    issuer="erp",
    tenant_id="ohos",
    devices=["board"],
    products=["upload_audit"],
    origin="https://gateway.test",
    key_hex="ab" * 32,
)


def event(row):
    return parse_event(json.dumps(row).encode())


def test_export_receipt_semantics():
    unknown = adapt(event(UPLOAD))
    assert unknown.result == "unknown" and unknown.upload_bytes is None
    for patch, result in [
        ({}, "success"),
        ({"committed_bytes": 2}, "failure"),
        ({"sha256": "a" * 64}, "failure"),
        ({"outcome": "denied"}, "denied"),
        ({"outcome": "partial"}, "partial"),
    ]:
        row = adapt(event({**UPLOAD, "receipt": {**RECEIPT, **patch}}))
        assert row.result == result
        wire = row.model_dump_json(exclude_unset=True)
        assert DIGEST not in wire and "transfer_id" not in wire
    for key in ("destination", "transfer_id"):
        with pytest.raises(ValueError):
            adapt(event({**UPLOAD, "receipt": {**RECEIPT, key: "unrelated"}}))
    for key in BASE["session"]:
        wrong = {**BASE["session"], key: "unrelated"}
        with pytest.raises(ValueError):
            adapt(event({**UPLOAD, "receipt": {**RECEIPT, "session": wrong}}))
    withdrawn = adapt(
        event({**BASE, "kind": "withdraw", "revision": 2, "previous_action": "egress"})
    )
    assert withdrawn.withdrawn and withdrawn.product == "upload_audit" and withdrawn.version == 2
    with pytest.raises(ValueError):
        adapt(event({**BASE, "kind": "withdraw", "previous_action": "egress"}))


def test_export_login_and_read():
    login = dict(**BASE, kind="login", outcome="success", anomalous=True)
    with pytest.raises(ValueError):
        adapt(event(login))
    normal = adapt(event({**login, "anomalous": False}))
    assert normal.action == "login" and normal.binding is None
    binding = dict(
        boot_id="bbbbbbbb-1111-1111-1111-222222222222",
        process_observer_id="11-12345",
        ohos_user_id=100,
        uid=20000123,
        pid=101,
        process_start_ticks=50,
        process_exec_generation=2,
        expires_at="2026-12-17T09:33:00+08:00",
    )
    bound = {**login, "coarse_location": "region-west", "binding": binding}
    assert adapt(event(bound)).binding.process_exec_generation == 2
    for patch in (
        {"uid": 20200123},
        {"process_exec_generation": 0},
        {"expires_at": BASE["completed_at"]},
    ):
        with pytest.raises(ValueError):
            adapt(event({**bound, "binding": {**binding, **patch}}))
    with pytest.raises(ValueError):
        adapt(event({**bound, "outcome": "denied"}))
    read = dict(
        **BASE,
        kind="read",
        outcome="success",
        resource_id="payroll",
        classification="sensitive",
        returned_rows=30,
        exception="authorized_backup",
    )
    row = adapt(event(read))
    assert row.quantity == 30 and row.exception == "authorized_backup"
    from app.ingestion.audit_sources import project_audit_source
    from app.ingestion.trusted_audit import _normalized

    for outcome in ("denied", "success"):
        empty = adapt(event({**read, "returned_rows": 0, "outcome": outcome, "exception": None}))
        normalized = _normalized("erp", empty)
        assert normalized["quantity"] == 0
        assert "action" not in project_audit_source(empty.product, normalized, verified=True)
    change = adapt(
        event({**BASE, "kind": "privilege", "privilege": "operator", "outcome": "success"})
    )
    assert change.action == "privilege_change"
    for patch in (
        {"returned_rows": True},
        {"raw": "secret"},
        {"binding": binding},
        {"kind": "unlock"},
    ):
        with pytest.raises(ValueError):
            adapt(event({**read, **patch}))
    with pytest.raises(ValueError):
        parse_event(b'{"kind":"read","kind":"upload"}')
    with pytest.raises(ValueError):
        parse_event(b" " * 16385)


def test_export_config(tmp_path):
    path = tmp_path / "issuer.json"
    path.write_text(json.dumps(CONFIG))
    path.chmod(0o644)
    with pytest.raises(ValueError):
        load_config(path)
    path.chmod(0o600)
    config = load_config(path)
    assert CONFIG["key_hex"] not in repr(config)
    link = tmp_path / "symlink"
    link.symlink_to(path)
    with pytest.raises(OSError):
        load_config(link)
    for bad in (
        "http://soc.test",
        "https://user@other",
        "https://soc.test/path",
        "https://soc.test?",
    ):
        with pytest.raises(ValueError):
            AuditExporter(ExportConfig(**{**CONFIG, "origin": bad}))


@pytest.mark.asyncio
async def test_export_rejects_uncommitted_ack(monkeypatch):
    sent = []

    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield sent.pop()

    async def respond(self, request, **kwargs):
        assert request.url == "https://gateway.test/api/v1/ingestion/trusted-audit"
        return httpx.Response(202, stream=Stream(), request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", respond)
    async with AuditExporter(ExportConfig(**CONFIG)) as exporter:
        for payload in (
            b"{}",
            b"x" * 1025,
            b'{"version":1,"duplicate":true,"source_record_id":"other"}',
        ):
            sent.append(payload)
            with pytest.raises(ExportFailure) as failed:
                await exporter.send(event(UPLOAD))
            assert failed.value.retryable
        for patch in (
            {"session": {**BASE["session"], "device": "foreign"}},
            {"exception": "authorized_backup"},
        ):
            with pytest.raises(ExportFailure) as denied:
                await exporter.send(event({**UPLOAD, **patch}))
            assert denied.value.status == 403
