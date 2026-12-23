"""业务系统签发的审计记录。只接收封闭字段，不接受客户端提供的投影或处置权限。"""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import HTTPException, Request
from sqlalchemy.dialects.postgresql import insert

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
from app.core.probe_access import probe_access_policy
from app.db import models as orm
from app.services.behavior_observation_service import BehaviorObservationService
from app.services.correlation_worker import wake_worker


def _registry() -> dict:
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
        return Authority.model_validate(entries[issuer], strict=False)
    except (OSError, ValueError, RecursionError) as exc:
        raise HTTPException(503, "受信审计配置不可用") from exc


async def source_health(db, policy, *, device_id: str | None = None):
    """只返回当前组织允许的签发范围内最近一次有效接入，不暴露密钥、用户或设备。"""
    from sqlalchemy import select

    if not os.environ.get("SOC_TRUSTED_AUDIT_FILE"):
        return {"status": "unconfigured"}
    if policy is None:
        return {"status": "access_policy_missing"}
    try:
        registry = await asyncio.to_thread(_registry)
        sources = {
            name: Authority.model_validate(entry, strict=False)
            for name, entry in registry.items()
            if name.isascii()
            and 0 < len(name) <= 96
            and all(c.isalnum() or c in "_.-" for c in name)
        }
    except (HTTPException, ValueError, RecursionError):
        return {"status": "invalid_registry"}
    result = {}
    table = orm.BehaviorObservation
    visible = policy.devices if device_id is None else policy.devices & {device_id}
    for product in ACTIONS:
        issuers = {
            name: grant.devices & visible
            for name, grant in sources.items()
            if grant.tenant_id == policy.tenant_id
            and product in grant.products
            and grant.devices & visible
        }
        if not issuers:
            result[product] = {"status": "unconfigured"}
            continue
        # 每个签发方与设备只查最新发生和最新接收记录，避免健康查询扫描历史。
        from sqlalchemy import column, func, literal, true
        from sqlalchemy.dialects.postgresql import JSONB

        from app.services import cross_context

        bindings = func.jsonb_array_elements(
            literal(
                [
                    {
                        "issuer": name,
                        "connector": "ta-" + _digest(policy.tenant_id, name, product),
                        "device": cross_context.fingerprint(device),
                    }
                    for name, devices in issuers.items()
                    for device in devices
                ],
                type_=JSONB,
            )
        ).table_valued(column("value", JSONB))
        entry = bindings.c.value
        attrs = table.normalized_attributes
        active = (
            select(table.observed_at, table.ingested_at)
            .where(
                table.source_tenant_id == policy.tenant_id,
                table.source_product == product,
                table.connector_id == entry["connector"].astext,
                table.source_kind == "log",
                table.source_object_type == "trusted-audit-v1",
                attrs["audit_issuer"].astext == entry["issuer"].astext,
                attrs["trusted_device_fingerprint"].astext == entry["device"].astext,
                attrs["withdrawn"].as_boolean().is_not(True),
                cross_context.active(table),
            )
            .correlate(bindings)
        )
        newest = active.order_by(table.observed_at.desc()).limit(1).lateral()
        received = active.order_by(table.ingested_at.desc()).limit(1).lateral()
        base = (
            select(
                entry["issuer"].astext.label("issuer"),
                newest.c.observed_at.label("occurred"),
                received.c.ingested_at.label("ingested"),
                received.c.observed_at.label("delivered_observation"),
            )
            .select_from(bindings)
            .join(newest, true())
            .join(received, true())
        )
        now = datetime.now(UTC)
        coverage = {
            name: {
                "expected": len(devices),
                "observed": 0,
                "stale": 0,
                "expected_interval_seconds": sources[name].expected_interval_seconds,
            }
            for name, devices in issuers.items()
        }
        last = at = None
        delayed = 0
        stream = await db.stream(base.execution_options(yield_per=256))
        async for item in stream:
            stats = coverage[item.issuer]
            stats["observed"] += 1
            interval = stats["expected_interval_seconds"]
            if item.ingested:
                at = max(at, item.ingested) if at else item.ingested
            if item.occurred:
                last = max(last, item.occurred) if last else item.occurred
                if (
                    item.ingested
                    and interval
                    and (item.ingested - item.delivered_observation).total_seconds() > interval
                ):
                    delayed += 1
            if interval and (not item.occurred or (now - item.occurred).total_seconds() > interval):
                stats["stale"] += 1
        result[product] = {
            "status": "observed" if at else "not_observed",
            "last_ingested_at": at.isoformat() if at else None,
            "last_occurred_at": last.isoformat() if last else None,
            "age_seconds": max(0, int((now - last).total_seconds())) if last else None,
            "delayed_device_sources": delayed,
            "coverage_by_issuer": coverage,
        }
    return {
        "status": "observed"
        if all(x["status"] == "observed" for x in result.values())
        else "incomplete",
        "sources": result,
    }


def _allow(authority, record):
    try:
        policy = probe_access_policy()
    except (ValueError, OSError) as exc:
        raise HTTPException(503, "设备授权配置不可用") from exc
    if (
        policy is None
        or policy.tenant_id != record.tenant_id
        or authority.tenant_id != record.tenant_id
        or record.product not in authority.products
        or record.device not in policy.devices
        or record.device not in authority.devices
        or (record.binding and not authority.bind_sessions)
        or (record.exception and record.exception not in authority.exceptions)
    ):
        raise HTTPException(403, "审计来源、组织、设备或签发范围未授权")


async def authenticate(request: Request):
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


def _normalized(issuer, record):
    fields = {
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
    if record.product == "account_audit":
        fields.update(
            login_result=record.result,
            privilege=record.privilege,
            privilege_direction=record.privilege_direction,
            privilege_level=record.privilege_level,
            new_device=record.new_device,
            coarse_location=record.coarse_location,
            baseline_samples=record.baseline_samples,
        )
        if record.binding:
            fields.update(
                binding=record.binding.model_dump(mode="json"),
                ohos_user_id=record.binding.ohos_user_id,
            )
    elif record.product == "business_audit":
        fields.update(
            read_object=record.read_object,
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
            object_count=record.object_count,
        )
    return {k: v for k, v in fields.items() if v is not None}


async def ingest(request: Request, factory):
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
        "destination_new",
    ):
        if data[key] is None:
            data.pop(key)
    digest = _digest(data)
    now = datetime.now(UTC)
    normalized = _normalized(issuer, record)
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
