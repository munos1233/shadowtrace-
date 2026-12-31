"""业务系统签发的审计记录。只接收封闭字段，不接受客户端提供的投影或处置权限。"""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.audit_export.contract import (
    ACTIONS,
    MAX_BODY,
    SIGNING_DOMAIN,
    Authority,
    Record,
)
from app.audit_export.contract import (
    object_digest as _digest,
)
from app.audit_export.contract import (
    unique_fields as _unique,
)
from app.audit_export.legacy_identity_v1 import USER_FIELD, Binding
from app.db import models as orm
from app.services.behavior_observation_service import BehaviorObservationService
from app.services.correlation_worker import wake_worker


def _coverage_status(states: list[str]) -> str:
    """把签发源明细合成为不掩盖部分缺失的状态。"""
    values = set(states)
    if not values or values == {"missing"}:
        return "not_observed"
    if values == {"observed"}:
        return "observed"
    if "stale" in values:
        return "stale"
    if "delayed" in values:
        return "delayed"
    return "incomplete"


def _registry() -> dict[str, Any]:
    path = os.environ.get("SOC_TRUSTED_AUDIT_FILE", "")
    if not path:
        raise HTTPException(503, "受信审计未启用")
    try:
        with Path(path).open("rb") as stream:
            data = stream.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise ValueError
        entries = json.loads(data, object_pairs_hook=_unique)
        if not isinstance(entries, dict) or len(entries) > 64:
            raise ValueError
        return entries
    except (OSError, ValueError, RecursionError) as exc:
        raise HTTPException(503, "受信审计配置不可用") from exc


def _authority(issuer: str) -> Authority:
    entries = _registry()
    if issuer not in entries:
        raise HTTPException(401, "审计签发者未通过验证")
    try:
        return Authority.model_validate(entries[issuer])
    except (OSError, ValueError, RecursionError) as exc:
        raise HTTPException(503, "受信审计配置不可用") from exc


async def source_health(
    db: AsyncSession,
    policy: object | None = None,
    *,
    device_id: str | None = None,
    tenant_id: str | None = None,
    devices: frozenset[str] | None = None,
) -> dict[str, Any]:
    """只返回当前组织允许的签发范围内最近一次有效接入，不暴露密钥、用户或设备。"""
    from sqlalchemy import column, func, literal, select, true
    from sqlalchemy.dialects.postgresql import JSONB

    from app.services import cross_context

    def unavailable(reason: str) -> dict[str, Any]:
        return {"status": reason, "sources": {p: {"status": reason} for p in ACTIONS}}

    if not os.environ.get("SOC_TRUSTED_AUDIT_FILE"):
        return unavailable("unconfigured")
    tenant = tenant_id or getattr(policy, "tenant_id", None)
    if not tenant:
        return unavailable("unconfigured")
    try:
        registry = await asyncio.to_thread(_registry)
        sources = {
            name: Authority.model_validate(entry)
            for name, entry in registry.items()
            if name.isascii()
            and 0 < len(name) <= 96
            and all(c.isalnum() or c in "_.-" for c in name)
        }
        if len(sources) != len(registry):
            return unavailable("invalid_registry")
    except (HTTPException, ValueError, RecursionError):
        return unavailable("invalid_registry")
    policy_devices = getattr(policy, "devices", None)
    visible = devices if devices is not None else policy_devices
    if visible is None:
        visible = frozenset(
            device
            for grant in sources.values()
            if grant.tenant_id == tenant
            for device in grant.devices
        )
    if device_id is not None:
        visible = visible & {device_id}
    now = datetime.now(UTC)
    table = orm.BehaviorObservation
    attrs = table.normalized_attributes
    result: dict[str, dict[str, Any]] = {}
    for product in ACTIONS:
        bindings = [
            {
                "issuer": name,
                "connector": "ta-" + _digest(tenant, name, product),
                "device": cross_context.fingerprint(device),
            }
            for name, grant in sorted(sources.items())
            if grant.tenant_id == tenant and product in grant.products
            for device in sorted(grant.devices & visible)
        ]
        if not bindings:
            result[product] = {"status": "unconfigured"}
            continue
        # 两个独立索引探测。最新接收的补传记录与最新发生的事件可能不同。
        bound = func.jsonb_array_elements(literal(bindings, type_=JSONB)).table_valued(
            column("value", JSONB)
        )
        entry = bound.c.value
        base = (
            select(table.observed_at, table.ingested_at, table.created_at)
            .where(
                table.source_tenant_id == tenant,
                table.source_product == product,
                table.connector_id == entry["connector"].astext,
                table.source_kind == "log",
                table.source_object_type == "trusted-audit-v1",
                attrs["audit_issuer"].astext == entry["issuer"].astext,
                attrs["trusted_device_fingerprint"].astext == entry["device"].astext,
                attrs["withdrawn"].as_boolean().is_not(True),
                cross_context.active(table),
            )
            .correlate(bound)
        )
        occurred = base.order_by(table.observed_at.desc(), table.observation_id).limit(1).lateral()
        received = base.order_by(table.ingested_at.desc(), table.observation_id).limit(1).lateral()
        rows = await db.execute(
            select(
                entry["issuer"].astext,
                occurred.c.observed_at,
                received.c.observed_at,
                received.c.ingested_at,
                received.c.created_at,
            ).select_from(bound.outerjoin(occurred, true()).outerjoin(received, true()))
        )
        coverage: dict[str, dict[str, Any]] = {}
        details = []
        states = []
        latest_event = latest_receipt = None
        for issuer, event_at, replay_at, received_at, projected_at in rows:
            interval = sources[issuer].expected_interval_seconds
            stats = coverage.setdefault(
                issuer,
                dict(
                    expected=0,
                    observed=0,
                    missing=0,
                    stale=0,
                    delayed=0,
                    expected_interval_seconds=interval,
                ),
            )
            stats["expected"] += 1
            age = max(0, int((now - event_at).total_seconds())) if event_at else None
            due = event_at + timedelta(seconds=interval) if interval and event_at else None
            stale = bool(due and due < now)
            lag = max(0, int((received_at - replay_at).total_seconds())) if received_at else None
            delayed = bool(interval and lag is not None and lag > interval)
            stats["observed" if event_at else "missing"] += 1
            stats["stale"] += int(stale)
            stats["delayed"] += int(delayed)
            state = (
                "missing"
                if not event_at
                else "stale"
                if stale
                else "delayed"
                if delayed
                else "observed"
            )
            states.append(state)
            if event_at and (not latest_event or event_at > latest_event):
                latest_event = event_at
            if received_at and (not latest_receipt or received_at > latest_receipt):
                latest_receipt = received_at
            if device_id is not None:
                details.append(
                    {
                        "issuer": issuer,
                        "device_id": device_id,
                        "status": state,
                        "last_received_at": received_at.isoformat() if received_at else None,
                        "last_occurred_at": event_at.isoformat() if event_at else None,
                        "last_projected_at": projected_at.isoformat() if projected_at else None,
                        "age_seconds": age,
                        "expected_interval_seconds": interval,
                        "last_ingest_lag_seconds": lag,
                        "delayed": delayed,
                        "gap_since": due.isoformat() if stale and due else None,
                    }
                )
        status = _coverage_status(states)
        result[product] = {
            "status": status,
            "last_ingested_at": latest_receipt.isoformat() if latest_receipt else None,
            "last_occurred_at": latest_event.isoformat() if latest_event else None,
            "age_seconds": max(0, int((now - latest_event).total_seconds()))
            if latest_event
            else None,
            "delayed_device_sources": sum(s["delayed"] for s in coverage.values()),
            "coverage_by_issuer": coverage,
            **({"devices": details} if device_id is not None else {}),
        }
    statuses = {item["status"] for item in result.values()}
    return {
        "status": "observed"
        if statuses == {"observed"}
        else "unconfigured"
        if statuses == {"unconfigured"}
        else "incomplete",
        "sources": result,
        "sampled_at": now.isoformat(),
    }


def _allow(authority: Authority, record: Record) -> None:
    if (
        authority.tenant_id != record.tenant_id
        or record.product not in authority.products
        or record.device not in authority.devices
        or not authority.allows_binding(record.binding)
        or (record.exception and record.exception not in authority.exceptions)
    ):
        raise HTTPException(403, "审计来源、组织、设备或签发范围未授权")


async def authenticate(request: Request) -> tuple[str, Authority, Record]:
    issuer = request.headers.get("x-audit-issuer", "")
    stamp = request.headers.get("x-audit-time", "")
    signature = request.headers.get("x-audit-signature", "")
    if (
        not issuer.isascii()
        or not issuer
        or len(issuer) > 96
        or not stamp.isascii()
        or not all(c.isalnum() or c in "_.-" for c in issuer)
        or not stamp.isdecimal()
        or len(stamp) != 10
        or not signature.isascii()
        or abs(int(time.time()) - int(stamp)) > 60
    ):
        raise HTTPException(401, "签发时间或身份无效")
    authority = await asyncio.to_thread(_authority, issuer)
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_BODY:
            raise HTTPException(413, "审计记录超限")
        raw.extend(chunk)
    if abs(int(time.time()) - int(stamp)) > 60:
        raise HTTPException(401, "签发时间超窗")
    message = SIGNING_DOMAIN + f"{issuer}\n{stamp}\n".encode() + raw
    expected = hmac.digest(bytes.fromhex(authority.key_hex), message, "sha256").hex()
    if len(signature) != 64 or not hmac.compare_digest(expected, signature):
        raise HTTPException(401, "审计签名无效")
    try:
        data = json.loads(raw, object_pairs_hook=_unique)
        record = Record.model_validate(data)
        if not isinstance(data["occurred_at"], str) or (
            record.binding and not isinstance(data["binding"]["expires_at"], str)
        ):
            raise ValueError
    except (ValueError, RecursionError, TypeError) as exc:
        raise HTTPException(422, "审计记录不符合契约") from exc
    await asyncio.to_thread(_allow, authority, record)
    now = datetime.now(UTC)
    if not now - timedelta(days=7) <= record.occurred_at <= now + timedelta(seconds=60):
        raise HTTPException(422, "审计发生时间越界")
    return issuer, authority, record


def _normalized(
    issuer: str,
    record: Record,
    authority: Authority | None = None,
    accepted_at: datetime | None = None,
) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "account": record.account,
        "tenant_id": record.tenant_id,
        "session_id": record.session_id,
        "session_instance": record.session_instance,
        "audit_action": record.action,
        "audit_issuer": issuer,
        "audit_exception": record.exception,
        "task_id": record.task_id,
        "exception_scope": record.exception_scope.model_dump(mode="json")
        if record.exception_scope
        else None,
        "trusted_device": record.device,
        "occurred_at": record.occurred_at.isoformat(),
        "result": record.result,
        "withdrawn": record.withdrawn,
    }
    # 兼容授权只来自本机注册表，冻结接收时的决定，迟到重放不延长例外。
    if (
        authority is not None
        and record.exception
        and not record.task_id
        and not record.exception_scope
    ):
        until = getattr(authority, "legacy_exception_until", {}).get(record.exception)
        if until and record.exception in authority.exceptions and accepted_at:
            fields["legacy_exception_until"] = until.isoformat()
            fields["exception_received_at"] = accepted_at.isoformat()
    if record.product == "account_audit":
        fields.update(
            login_result=record.result,
            privilege=record.privilege,
            privilege_direction=record.privilege_direction,
            privilege_level=record.privilege_level,
            grant_id=record.grant_id,
            privilege_resource=record.privilege_resource,
            privilege_valid_from=record.privilege_valid_from.isoformat()
            if record.privilege_valid_from
            else None,
            privilege_valid_until=record.privilege_valid_until.isoformat()
            if record.privilege_valid_until
            else None,
            new_device=record.new_device,
            coarse_location=record.coarse_location,
            baseline_samples=record.baseline_samples,
        )
        if record.binding:
            fields["binding"] = record.binding.model_dump(mode="json")
            if isinstance(record.binding, Binding):
                fields[USER_FIELD] = fields["binding"][USER_FIELD]
    elif record.product == "business_audit":
        if record.authorization_use:
            # 普通签发者可继续报告读取事实，但不能给自己授予鉴权决定的证明权。
            fields["use_attested"] = getattr(authority, "attest_authorization_use", False) is True
        fields.update(
            read_object=record.read_object,
            authorization_use=record.authorization_use.model_dump()
            if record.authorization_use
            else None,
            quantity=record.quantity,
            object_class=record.object_class,
        )
    else:
        fields.update(
            destination=record.destination,
            direction="upload",
            destination_trust=record.destination_trust,
            destination_new=record.destination_new,
            upload_bytes=record.upload_bytes,
            volume_kind=record.volume_kind,
            transfer_ref=record.transfer_ref,
            part_id=record.part_id,
            object_count=record.object_count,
        )
    return {k: v for k, v in fields.items() if v is not None}


async def ingest(request: Request, factory: async_sessionmaker[AsyncSession]) -> dict[str, Any]:
    issuer, authority, record = await authenticate(request)
    tenant = record.tenant_id
    connector = "ta-" + _digest(tenant, issuer, record.product)
    source_id = "audit-" + _digest(connector, record.object_id)
    # 旧版未包含会话实例，继续使用原摘要保证升级前后的重复提交一致。
    data = record.model_dump(mode="json")
    for key in (
        "session_instance",
        "task_id",
        "exception_scope",
        "privilege_direction",
        "privilege_level",
        "grant_id",
        "privilege_resource",
        "privilege_valid_from",
        "privilege_valid_until",
        "authorization_use",
        "destination_new",
        "volume_kind",
        "transfer_ref",
        "part_id",
    ):
        if data[key] is None:
            data.pop(key)
    digest = _digest(data)
    now = datetime.now(UTC)
    normalized = _normalized(issuer, record, authority, now)
    if realm := getattr(authority, "audit_realm", None):
        normalized["audit_realm"] = realm
    async with factory() as db, db.begin():
        await db.execute(
            insert(orm.SourceConnector)
            .values(
                connector_id=connector,
                source_product=record.product,
                display_name=issuer,
                status="active",
                connector_metadata={"tenant_id": tenant},
            )
            .on_conflict_do_nothing()
        )
        created = await db.scalar(
            insert(orm.SourceObject)
            .values(
                source_record_id=source_id,
                source_tenant_id=tenant,
                source_product=record.product,
                connector_id=connector,
                source_kind="log",
                source_object_id=source_id,
                source_object_type="trusted-audit-v1",
                source_updated_at=record.occurred_at,
                ingested_at=now,
                normalized=normalized,
                current_state_version=record.version,
                current_concurrency_token=digest,
                raw_payload_hash=digest,
            )
            .on_conflict_do_nothing()
            .returning(orm.SourceObject.source_record_id)
        )
        row = await db.get(orm.SourceObject, source_id, with_for_update=True)
        if row is None or row.connector_id != connector or row.source_tenant_id != tenant:
            raise HTTPException(409, "审计来源冲突")
        duplicate = not created and row.current_state_version == record.version
        if not created and (
            row.normalized.get("trusted_device") != record.device
            or row.current_state_version > record.version
            or (duplicate and row.current_concurrency_token != digest)
        ):
            raise HTTPException(409, "对象归属、版本或内容冲突")
        if not created and not duplicate:
            row.current_state_version = record.version
            row.current_concurrency_token = digest
            row.current_source_updated_at = now
            row.normalized = normalized
            row.ingested_at = now
            await db.flush()
        if not duplicate:
            # 来源、投影、旧版替代和 worker 进度同事务。失败时不发成功 ACK。
            await BehaviorObservationService(factory).project_source_object(source_id, session=db)
        if await asyncio.to_thread(_authority, issuer) != authority:
            raise HTTPException(403, "签发授权已变化")
        await asyncio.to_thread(_allow, authority, record)
    wake_worker()
    return {"source_record_id": source_id, "version": record.version, "duplicate": duplicate}
