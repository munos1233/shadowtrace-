"""RK3568 只读验收。预检仅通过 HDC 读状态，业务核查按租户、设备和事件核实证据。"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import os
import ssl
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.adapters.ohos_probe.receipt_consensus import command_consensus
from app.core.probe_access import PROBE_PRODUCTS
from app.db import models as orm
from app.models.decision_record import DecisionRecord
from app.services.decision_record_service import _record_hash, _record_hash_payload

Info = dict[str, Any]
ADD = "ADD_APP_RUNNING_CONTROL_RULE"
DELETE = "DELETE_APP_RUNNING_CONTROL_RULE"
READ = "COLLECT_EVIDENCE"
ROLES = {"weak": READ, "strong": ADD, "rollback": ADD, "breaker": ADD}


def scenario_checks(data: Info) -> Info:
    """汇总从 API 以及数据库计算的判据。禁止用外部提交的布尔值判定通过。"""
    checks = {
        "online_capabilities": ("online", "capabilities"),
        "weak_readonly_evidence": ("readonly", "evidence"),
        "strong_auto_reversible": ("auto", "receipt"),
        "late_counterevidence_rollback": ("counterevidence", "rollback"),
        "fleet_breaker_manual": ("breaker", "manual"),
    }
    cases = data.get("cases", {})
    result: Info = {"status": "passed", "cases": {}}
    for name, keys in checks.items():
        row = cases.get(name, {}) if isinstance(cases, dict) else {}
        ok = isinstance(row, dict) and all(row.get(k) is True for k in keys)
        result["cases"][name] = {"passed": ok, "evidence": row}
        if not ok:
            result["status"] = "failed"
    return result


def targets(data: Info, devices: list[str]) -> dict[str, tuple[str, str]]:
    if not isinstance(data, dict) or set(data) != set(ROLES):
        raise ValueError("four event references required")
    result = {}
    for role, item in data.items():
        if (
            not isinstance(item, dict)
            or set(item) != {"device", "event_id"}
            or item["device"] not in devices
            or not isinstance(item["event_id"], str)
            or not item["event_id"].strip()
        ):
            raise ValueError("invalid event reference")
        result[role] = (item["device"], item["event_id"])
    if result["breaker"][0] == result["strong"][0]:
        raise ValueError("fleet trip requires a different device")
    return result


def board_status(lines: list[str], before: float, after: float) -> Info:
    if len(lines) != 4 or not lines[0].isdigit():
        return {"status": "failed", "error": "unexpected_board_response"}
    offset = round(int(lines[0]) + 0.5 - (before + after) / 2, 2)
    pids = [int(pid) for pid in lines[2].split() if pid.isdigit()]
    ok = (
        lines[1] == "Enforcing"
        and len(pids) == 1
        and lines[3] == "present"
        and abs(offset) + (after - before) / 2 + 0.5 <= 10
    )
    return {
        "status": "passed" if ok else "failed",
        "selinux": lines[1],
        "probe_pid": pids,
        "ca_present": lines[3] == "present",
        "clock_offset_s": offset,
        "round_trip_s": round(after - before, 3),
    }


def run_read(*args: str) -> str:
    return subprocess.run(
        args, capture_output=True, text=True, timeout=12, check=True
    ).stdout.strip()


def preflight() -> Info:
    devices = [
        d.strip()
        for d in run_read("hdc", "list", "targets").splitlines()
        if d.strip() and not d.startswith("[")
    ]
    boards = []
    for serial in devices:
        start = time.time()
        # 固定只读命令，设备标识从不进入 shell 字符串。
        try:
            value = run_read(
                "hdc",
                "-t",
                serial,
                "shell",
                "date +%s; getenforce; pidof edr_probe_service || pidof edr_probe || echo absent; "
                "if test -s /data/service/el1/public/edr_probe_tls/ca.pem; then echo present; else echo absent; fi",
            )
            status = board_status(value.splitlines(), start, time.time())
        except subprocess.SubprocessError:
            status = {"status": "failed", "error": "hdc_read_failed"}
        boards.append({"target_suffix": serial[-8:], **status})
    return {
        "status": "passed" if boards and all(b["status"] == "passed" for b in boards) else "failed",
        "boards": boards,
    }


def registry_ok(path: Path, devices: list[str]) -> bool:
    raw = json.loads(path.read_text())
    entries = raw.get("devices", raw)
    return (
        bool(devices)
        and all(isinstance(entries.get(d), str) and entries[d].strip() for d in devices)
        and len({entries[d].strip() for d in devices}) == len(devices)
    )


async def online(args: argparse.Namespace) -> Info:
    if not registry_ok(args.device_registry, args.device):
        raise ValueError("registry mismatch")
    ctx = ssl.create_default_context(cafile=args.ca_cert)
    if args.client_cert:
        ctx.load_cert_chain(args.client_cert, args.client_key)
    async with asyncio.timeout(args.timeout):
        reader, writer = await asyncio.open_connection(
            args.gateway,
            args.port,
            ssl=ctx,
            server_hostname=args.server_hostname or args.gateway,
            ssl_shutdown_timeout=2,
        )
        try:
            if json.loads(await reader.readline()) != {
                "msgType": "TLS_READY",
                "mutual": int(bool(args.client_cert)),
            }:
                raise ValueError("gateway TLS mode mismatch")
        finally:
            writer.close()
            await writer.wait_closed()
    api = httpx.URL(args.api_base)
    if api.scheme != "https" and not (api.scheme == "http" and api.host in ("127.0.0.1", "::1")):
        raise ValueError("use HTTPS or loopback")
    results: Info = {}
    async with httpx.AsyncClient(
        base_url=args.api_base.rstrip("/") + "/api/v1/",
        timeout=args.timeout,
        trust_env=False,
        headers={"Authorization": "Bearer " + os.environ["SOC_AUTH_TOKEN"]},
    ) as client:
        items = (await client.get("connectors")).raise_for_status().json()["items"]
        for did in args.device:
            identity = [
                i
                for i in items
                if i.get("connector_id") == did and i["source_product"] == "ohos_probe"
            ]
            if len(identity) != 1:
                raise ValueError("device unavailable")
            item = identity[0]
            last = dt.datetime.fromisoformat(item["last_sync_at"]).timestamp()
            body = (
                (await client.get("connectors/" + quote(did, safe="") + "/operations"))
                .raise_for_status()
                .json()
            )
            # 只读账号会额外得到 probe_approval_required，不能把它解释成设备缺失能力。
            ready = {
                op["op"]
                for op in body["operations"]
                if op["available"] or op["reason"] == "probe_approval_required"
            }
            results[did] = {
                "online": item["status"] in ("online", "degraded")
                and -10 <= time.time() - last <= 120,
                "health": item["status"],
                "capabilities": body["device_id"] == did and {ADD, DELETE, READ} <= ready,
            }
    return {
        "online": all(v["online"] for v in results.values()),
        "capabilities": all(v["capabilities"] for v in results.values()),
        "devices": results,
    }


def require(ok: Any, condition: str) -> None:
    if not ok:
        raise ValueError(condition)


async def decision(db: AsyncSession, a: Any, tenant: str, did: str, manual: bool) -> Info:
    p = orm.ApprovalRecordORM
    latest = (
        await db.scalars(
            select(p)
            .where(p.action_id == a.action_id, p.event_id == a.event_id)
            .order_by(p.approval_cycle.desc())
            .limit(1)
        )
    ).one()
    code = "require_approval" if manual else "auto_approve"
    d = orm.DecisionRecord
    record = (
        await db.scalars(
            select(d).where(
                d.event_id == a.event_id,
                d.idempotency_key == "autonomy:" + latest.approval_id,
            )
        )
    ).one()
    model = DecisionRecord.model_validate(record, from_attributes=True)
    facts = dict(record.selected)
    require(_record_hash(_record_hash_payload(model)) == record.record_hash, "decision hash")
    require(
        latest.decision == code
        and facts.get("decision") == code
        and facts.get("action_id") == a.action_id
        and facts.get("operation") == a.tool_name
        and facts.get("tenant") == tenant
        and facts.get("device") == did
        and record.rule_version
        and record.rule_version == facts.get("policy")
        and record.reason_codes
        and record.reason_codes[0] == (latest.detail or {}).get("rule_applied"),
        "decision scope",
    )
    return facts


async def command(db: AsyncSession, a: Any, did: str) -> str:
    box = orm.DispositionOutbox
    out = (
        await db.scalars(
            select(box).where(
                box.event_id == a.event_id,
                box.action_id == a.action_id,
                box.probe_command_id.is_not(None),
            )
        )
    ).one()
    require(
        out.probe_device_id == did
        and out.latest_writeback_status == "confirmed"
        and out.probe_dispatch_state == "settled"
        and a.effect_verification_status == "readback_verified"
        and a.auto_execute,
        "outbox or readback",
    )
    r = orm.DispositionReceipt
    last = (
        await db.scalars(
            select(r)
            .where(r.writeback_id == out.writeback_id, r.action_id == a.action_id)
            .order_by(r.sequence.desc())
            .limit(1)
        )
    ).one()
    require(
        last.status == "confirmed" and last.disposition_id == out.disposition_id,
        "writeback receipt",
    )
    if not out.probe_command_id:
        raise ValueError("missing command")
    vote = await command_consensus(db, did, out.probe_command_id, a.event_id)
    if not vote or vote.conflict:
        raise ValueError("receipt conflict")
    entry = vote.receipt
    steps = entry.get("results", [])
    require(
        entry.get("verified") is True
        and not entry.get("orphan")
        and entry.get("all_succeeded") is True
        and len(steps) == 1
        and steps[0]["op"] == a.tool_name
        and steps[0]["success"] is True,
        "failed or wrong receipt",
    )
    return str(out.probe_command_id)


async def check_event(
    db: AsyncSession,
    tenant: str,
    did: str,
    eid: str,
    role: str,
    *,
    require_model: bool = True,
) -> Info:
    event = await db.get(orm.SecurityEvent, eid)
    if not event:
        raise ValueError("missing event")
    require(
        event.creation_source_ref.get("source_tenant_id") == tenant
        and event.creation_source_ref.get("connector_id") == did
        and event.creation_source_ref.get("source_product") in PROBE_PRODUCTS,
        "event scope",
    )
    a = (
        await db.scalars(
            select(orm.Action).where(
                orm.Action.event_id == eid, orm.Action.tool_name == ROLES[role]
            )
        )
    ).one()
    decision_info = await decision(db, a, tenant, did, role == "breaker")
    evidence = {
        "event_id": eid,
        "device": did,
        "action_id": a.action_id,
        "state": a.status,
    }
    params = {"aid": a.action_id, "eid": eid, "did": did, "tenant": tenant}

    async def exists(query: str, **extra: Any) -> bool:
        return bool(await db.scalar(text("select exists(" + query + ")"), {**params, **extra}))

    if role == "breaker":
        require(
            a.status == "waiting_approval"
            and not await exists(
                "select 1 from disposition_outbox where action_id=:aid and probe_command_id is not null"
            ),
            "manual hold",
        )
        require(
            await exists(
                """select 1 from fleet_audit where tenant=:tenant and generation=:gen and kind='trip'
            and detail='fleet_impact'""",
                gen=decision_info["generation"],
            )
            and await exists("""select 1 from approval_record
            where action_id=:aid and event_id=:eid and detail->>'rule_applied'='fleet_impact'"""),
            "trip audit",
        )
        return {
            **evidence,
            "breaker": True,
            "manual": True,
            "generation": decision_info["generation"],
        }
    cid = await command(db, a, did)
    if role == "weak":
        engine = decision_info["ai"]["engine"]
        if require_model:
            require(
                await exists(
                    """select 1 from probe_readonly_review where event_id=:eid and device_id=:did
                    and source_tenant_id=:tenant and status='adopted' and attempt_count>0
                    and assessment->>'engine'='model' and assessment->>'request'='COLLECT_EVIDENCE'
                    and assessment->>'valid'='true' and assessment->'sources'->>'conflict'='0'"""
                ),
                "missing adopted model request",
            )
        require(
            a.status == "success" and (not require_model or engine == "model"),
            "model investigation required",
        )
        require(
            await exists(
                """select 1 from behavior_observation b join autonomy_work w on w.data->>'fact'=b.observation_id
            where b.connector_id=:did and b.source_tenant_id=:tenant and b.source_object_id=:cid and b.action='probe_readback'
            and b.normalized_attributes->>'event_id'=:eid and b.normalized_attributes->>'verified'='true'
            and b.normalized_attributes->>'partial'='false' and length(b.normalized_attributes->>'sha256')=64
            and w.event_id=:eid and w.key='reassess:'||:aid and w.state in ('manual','escalated','refuted')
            and not (w.data ? 'error')""",
                cid=cid,
            ),
            "missing readback fact or reassessment",
        )
        return {**evidence, "engine": engine, "readonly": True, "evidence": True}
    require(
        await exists("""select 1 from event_audit_log l join autonomy_work w on w.event_id=l.event_id
        where l.event_id=:eid and l.to_status='closed' and l.operator like 'probe-policy:%'
        and l.reason=w.key and w.key='verify:'||:aid and w.state='closed'"""),
        "closure audit",
    )
    if role == "strong":
        require(
            a.status in ("success", "rolled_back")
            and (event.status == "closed" or a.status == "rolled_back"),
            "closure state",
        )
        return {
            **evidence,
            "auto": True,
            "receipt": True,
            "generation": decision_info["generation"],
        }
    require(
        a.status == "rolled_back" and a.rollback_status == "completed",
        "original not restored",
    )
    rb = (
        await db.scalars(
            select(orm.Action).where(
                orm.Action.event_id == eid,
                orm.Action.source_action_id == a.action_id,
                orm.Action.tool_name == DELETE,
            )
        )
    ).one()
    await decision(db, rb, tenant, did, False)
    require(rb.status == "success" and await command(db, rb, did) != cid, "restore receipt")
    require(
        await exists(
            """select 1 from autonomy_work w join autonomy_work r using(event_id)
        join event_audit_log l using(event_id) where w.event_id=:eid and w.key='reverse:'||:eid and w.state='compensating'
        and w.data->>'reason' in ('late_counterevidence','case_withdrawn','verified_refutation')
        and r.key='restored:'||:rb and r.state='verified' and l.reason='rollback '||:aid||' -> '||:rb||' '||(w.data->>'reason')""",
            rb=rb.action_id,
        ),
        "reversal audit",
    )
    return {
        **evidence,
        "counterevidence": True,
        "rollback": True,
        "restore_action_id": rb.action_id,
    }


async def verify_db(
    db: AsyncSession,
    tenant: str,
    refs: dict[str, tuple[str, str]],
    *,
    require_model: bool = True,
) -> Info:
    await db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
    await db.execute(text("SET LOCAL statement_timeout='10s'"))
    results = {}
    for role, (did, eid) in refs.items():
        results[role] = await check_event(db, tenant, did, eid, role, require_model=require_model)
    if "breaker" in results:
        require(
            results["breaker"]["generation"] == results["strong"]["generation"],
            "different fleet generations",
        )
    return results


async def verify(args: argparse.Namespace) -> Info:
    if args.preflight_only:
        return preflight()
    refs = targets(json.loads(args.scenario_json.read_text()), args.device)
    live = await online(args)
    dsn = os.environ["DATABASE_URL"].replace("postgresql://", "postgresql+asyncpg://", 1)
    if not dsn.startswith("postgresql+asyncpg://"):
        raise ValueError("PostgreSQL required")
    engine = create_async_engine(dsn, connect_args={"timeout": args.timeout})
    try:
        async with AsyncSession(engine, autoflush=False) as db:
            checks = await verify_db(db, args.tenant, refs)
    finally:
        await engine.dispose()
    return scenario_checks(
        {
            "cases": {
                "online_capabilities": live,
                "weak_readonly_evidence": checks["weak"],
                "strong_auto_reversible": checks["strong"],
                "late_counterevidence_rollback": checks["rollback"],
                "fleet_breaker_manual": checks["breaker"],
            }
        }
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--preflight-only", action="store_true", help="仅通过 HDC 读取全部板卡状态")
    p.add_argument("--api-base", default="http://127.0.0.1:18000")
    p.add_argument("--gateway", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9527)
    p.add_argument("--server-hostname")
    p.add_argument("--device", action="append", default=[])
    p.add_argument("--tenant")
    p.add_argument("--ca-cert")
    p.add_argument("--client-cert")
    p.add_argument("--client-key")
    p.add_argument("--device-registry", type=Path)
    p.add_argument("--scenario-json", type=Path)
    p.add_argument("--timeout", type=float, default=10)
    p.add_argument("--output", type=Path)
    args = p.parse_args(argv)
    if not args.preflight_only and not all(
        [
            args.tenant,
            args.device,
            args.ca_cert,
            args.device_registry,
            args.scenario_json,
            os.getenv("DATABASE_URL"),
            os.getenv("SOC_AUTH_TOKEN"),
        ]
    ):
        p.error("完整验收需要租户、设备、CA、登记表、用例引用、DATABASE_URL 和 SOC_AUTH_TOKEN")
    report: Info = {
        "schema": "shadowtrace.rk3568.v2",
        "scope": "hdc_preflight" if args.preflight_only else "business",
        "generated_at": dt.datetime.now(dt.UTC).isoformat(),
    }
    try:
        report.update(asyncio.run(verify(args)))
    except Exception as exc:  # noqa: BLE001
        report.update(status="failed", error=type(exc).__name__)
        if type(exc) is ValueError:
            report["condition"] = str(exc)[:120]
    content = json.dumps(report, indent=2, ensure_ascii=False)
    print(content)
    if args.output:
        args.output.write_text(content + "\n")
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
