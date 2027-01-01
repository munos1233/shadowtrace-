"""Seed the standalone Mock XDR service and ingest via SourceAdapter (ISSUE-088).

Used by ``scripts/bootstrap.sh`` so demo events exist in **both** PostgreSQL and
the mock-xdr container (read + disposition writeback stay consistent).

Usage (inside backend container)::

    python3 scripts/seed_mock_xdr_and_ingest.py \\
        --scenario insider_data_exfiltration \\
        --mock-xdr-url http://mock-xdr:8100 \\
        --seed 42
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from collections import Counter, defaultdict
from pathlib import Path

import httpx

_ROOT = Path(__file__).resolve().parents[1]
_BACKEND = _ROOT / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.adapters.mock_xdr import MockXDRSourceAdapter
from app.core.config import get_settings, is_mock_disposition_mode, is_mock_source_mode
from app.core.redis_client import RedisClient
from app.data_generators.scenarios import (
    SCENARIO_BUILDERS,
    build_scenario,
)
from app.db import models as orm
from app.db.session import dispose_session_provider, get_session_factory
from app.ingestion.source_ingester import (
    IngestionKindSummary,
    IngestionSummary,
    SourceIngester,
    StreamSummary,
)
from app.mock_xdr.models import MockXDRScenario
from app.mock_xdr.state import MOCK_XDR_DEFAULT_READ_TOKEN, MOCK_XDR_DEFAULT_WRITE_TOKEN
from app.models.enums import ConnectorStatus, SourceObjectKind
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import DegradedFlagService
from app.services.event_service import EventService
from sqlalchemy import select, tuple_

DEMO_SCENARIOS = (
    "insider_data_exfiltration",
    "account_anomaly_fp",
    "suspicious_domain_access",
)
KEY = (
    "source_product",
    "source_tenant_id",
    "connector_id",
    "source_kind",
    "source_object_id",
)
KINDS = ("incidents", "alerts", "assets", "logs")


def reader(client):
    return MockXDRSourceAdapter(
        client=client,
        read_token=MOCK_XDR_DEFAULT_READ_TOKEN,
        write_token=MOCK_XDR_DEFAULT_WRITE_TOKEN,
        max_retries=0,
    )


def _identity(ref):
    return tuple(
        ref.get(key) if isinstance(ref, dict) else getattr(ref, key) for key in KEY
    )


def _bundle(parts):
    if len(parts) == 1:
        return parts[0]
    # seed 会清空服务端。三个场景必须一次装载，否则前两个事件无法查询、读回。
    first = parts[0]
    if any(
        (s.source_tenant_id, s.base_time, s.failure_profile)
        != (first.source_tenant_id, first.base_time, first.failure_profile)
        for s in parts
    ):
        raise ValueError("incompatible demo scenarios")
    combined = first.model_dump()
    combined["scenario_id"] = "core-bootstrap"
    for field in (*KINDS, "connectors", "telemetry_timeline", "ticks"):
        combined[field] = [row for part in parts for row in getattr(part, field)]
    return MockXDRScenario.model_validate(combined)


async def _event_ids(factory, snapshot):
    # 限定来源五元组和主记录，不能把同一时段新增的其他事件交给演示审批。
    refs = [row.reference for row in snapshot.incidents]
    refs.extend(row.reference for row in snapshot.alerts if row.incident_ref is None)
    expected = {_identity(ref) for ref in refs}
    if not expected:
        raise ValueError("scenario has no primary events")
    event, source = orm.SecurityEvent, orm.SourceObject
    stmt = (
        select(event.event_id, event.creation_source_ref, source)
        .select_from(source)
        .join(event, event.current_primary_source_record_id == source.source_record_id)
        .where(
            event.source_type == "mock_xdr",
            tuple_(*(getattr(source, k) for k in KEY)).in_(expected),
        )
    )
    async with factory() as session:
        rows = (await session.execute(stmt)).all()
    result = {}
    for event_id, ref, record in rows:
        identity = _identity(ref)
        if identity != _identity(record) or identity in result:
            raise ValueError("ambiguous demo event")
        result[identity] = event_id
    return result, expected


def _signature(records):
    return Counter(json.dumps(r, sort_keys=True, allow_nan=False) for r in records)


async def _load_snapshot(adapter, snapshot):
    # 只读无水位的快照。先校验所有分页、来源和证据，再让正常入库及投影路径处理。
    if await adapter.health_check() != ConnectorStatus.ONLINE:
        raise ValueError("mock service offline")
    connectors = await adapter.list_connectors()
    if Counter(
        (c.connector_id, c.source_product, c.schema_version) for c in connectors
    ) != Counter(
        (c.connector_id, c.source_product, c.schema_version)
        for c in snapshot.connectors
    ):
        raise ValueError("mock connector mismatch")
    objects = {}
    for field in KINDS:
        kind = SourceObjectKind(field[:-1])
        expected = {_identity(item.reference) for item in getattr(snapshot, field)}
        seen = set()
        cursor = None
        items = []
        while True:
            page = await adapter.list_objects([kind], cursor=cursor, limit=50)
            if (
                page.schema_version != "1"
                or page.malformed_items
                or page.object_kind != kind
            ):
                raise ValueError("invalid mock page")
            for item in page.items:
                key = _identity(item.reference)
                if (
                    key not in expected
                    or key in seen
                    or item.reference.schema_version != "1"
                ):
                    raise ValueError("unexpected mock object")
                seen.add(key)
                items.append(item)
            if not page.has_more:
                break
            if not page.next_cursor or not page.items or len(seen) >= len(expected):
                raise ValueError("invalid mock cursor")
            cursor = page.next_cursor
        if seen != expected:
            raise ValueError("incomplete mock page")
        objects[kind] = items
    evidence = await adapter.list_evidence_records()
    if evidence is None:
        if snapshot.telemetry_timeline:
            raise ValueError("missing evidence")
    elif (
        evidence.schema_version != "1"
        or evidence.source_product != "mock_xdr"
        or evidence.source_tenant_id != snapshot.source_tenant_id
        or evidence.connector_id not in {c.connector_id for c in connectors}
        or _signature(r for rows in evidence.records_by_source.values() for r in rows)
        != _signature(snapshot.model_dump(mode="json")["telemetry_timeline"])
    ):
        raise ValueError("unexpected mock evidence")
    return connectors, objects


async def replay(
    client,
    scenarios,
    *,
    seed=42,
    instance=0,
    closed_loop=False,
    seed_only=False,
    bootstrap=False,
    force=False,
):
    settings = get_settings()
    if not (
        not settings.is_production()
        and settings.simulation_enabled
        and is_mock_source_mode(settings.source_mode)
        and is_mock_disposition_mode(settings.disposition_mode)
        and settings.disposition_adapter_kind == "mock"
        and settings.tool_mode == "mock"
        and not settings.allow_live_side_effects
        and not settings.allow_xdr_writeback
        and not settings.auto_response_enabled
    ):
        raise ValueError("mock-only seed required")
    parts = [
        build_scenario(name, seed=seed, instance=instance, closed_loop=closed_loop)
        for name in scenarios
    ]
    snapshot = _bundle(parts)
    if seed_only and bootstrap:
        raise ValueError("bootstrap requires ingest")
    adapter = reader(client)
    loaded = False
    if bootstrap and not force:
        response = await client.get("/mock-xdr/v1/health")
        response.raise_for_status()
        loaded = any(response.json()["object_counts"].values())
    if not loaded:
        response = await client.post(
            "/mock-xdr/v1/control/seed", json=snapshot.model_dump(mode="json")
        )
        response.raise_for_status()
        result = response.json()
        if (
            result.get("scenario_id") != snapshot.scenario_id
            or result.get("schema_version") != "1"
        ):
            raise ValueError("mock seed mismatch")
        if seed_only:
            return result
    connectors, objects = await _load_snapshot(adapter, snapshot)
    factory = get_session_factory()
    for connector in connectors:
        connector.metadata["source_tenant_id"] = snapshot.source_tenant_id
    before, expected = await _event_ids(factory, snapshot)
    redis = RedisClient()
    try:
        store = EventContextStore(redis, factory)
        service = EventService(
            factory, store, degraded_flags=DegradedFlagService(store, factory)
        )
        ingester = SourceIngester(service, factory, source_mode="mock_xdr")
        discovered, _ = await ingester.ingest_items(
            connectors, source_type=adapter.name
        )
        if discovered.errors or discovered.rejected or discovered.degraded:
            raise ValueError("mock connector rejected")
        summary = IngestionSummary()
        for kind, items in objects.items():
            page, _ = await ingester.ingest_items(items, source_type=adapter.name)
            # 只投影每条流共有的计量，轮询总预算和补充遥测不能混入单个对象类型。
            summary.kind_summaries[kind.value] = IngestionKindSummary(
                object_kind=kind, **page.model_dump(include=set(StreamSummary.model_fields))
            )
            summary.accepted += page.accepted
            summary.duplicate += page.duplicate
            summary.rejected += page.rejected
            summary.errors.extend(page.errors)
            summary.degraded |= page.degraded
        # Mock HTTP 证据页只有一个连接器字段。核验全页后，按原场景恢复独立证据范围。
        for part in parts:
            channels = defaultdict(list)
            for record in part.model_dump(mode="json")["telemetry_timeline"]:
                channels[record.get("channel") or "unknown"].append(record)
            if channels:
                ref = next(
                    row.reference for field in KINDS for row in getattr(part, field)
                )
                _, degraded = await ingester.ingest_telemetry(
                    dict(channels),
                    source_type=adapter.name,
                    connector_id=ref.connector_id,
                    source_tenant_id=ref.source_tenant_id,
                )
                summary.degraded |= degraded
        after, _ = await _event_ids(factory, snapshot)
        if (
            summary.degraded
            or summary.errors
            or summary.rejected
            or set(after) != expected
            or not before.items() <= after.items()
        ):
            raise ValueError(f"incomplete demo ingest: {summary}")
        return dict(
            summary.model_dump(mode="json"),
            event_ids=sorted(set(after.values()) - set(before.values())),
            demo_ids=sorted(after.values()),
            demo_sources={
                event_id: dict(zip(KEY, identity, strict=True))
                for identity, event_id in after.items()
            },
        )
    finally:
        await redis.aclose()


async def run(args):
    try:
        async with httpx.AsyncClient(
            base_url=args.mock_xdr_url.rstrip("/"), timeout=60.0
        ) as client:
            output = await replay(
                client,
                DEMO_SCENARIOS if args.bootstrap else [args.scenario],
                seed=args.seed,
                instance=args.instance,
                closed_loop=args.suite == "eventtype8",
                seed_only=args.seed_only,
                bootstrap=args.bootstrap,
                force=args.force,
            )
        print(json.dumps(output, ensure_ascii=False))
        if (
            not args.seed_only
            and not args.bootstrap
            and (not output["event_ids"] or output["accepted"] < 1)
        ):
            logging.getLogger(__name__).error(
                "gold evaluation requires a new scenario event"
            )
            return 1
        return 0
    finally:
        await dispose_session_provider()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Seed and ingest only the selected Mock XDR snapshot"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--scenario", choices=sorted(SCENARIO_BUILDERS))
    group.add_argument("--bootstrap", action="store_true")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace the loaded mock bootstrap snapshot",
    )
    parser.add_argument("--mock-xdr-url", default="http://mock-xdr:8100")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--instance", type=int, default=0)
    parser.add_argument("--seed-only", action="store_true")
    parser.add_argument("--suite", choices=("demo", "eventtype8"), default="demo")
    return asyncio.run(run(parser.parse_args(argv)))


if __name__ == "__main__":
    raise SystemExit(main())
