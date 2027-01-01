"""SDK v1 只读扩展，仅查询受信发布者提供的本地审计快照。"""

import asyncio
import hashlib
import os
import re
import sqlite3
import threading
import time
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.adapters import sdk

INCIDENT = sdk.SourceObjectKind.INCIDENT
LOGIN = "query_account_login"
FILE = "query_file_access"
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
MICROSECOND = timedelta(microseconds=1)


def _us(stamp):
    if stamp is None or stamp.utcoffset() is None:
        raise ValueError("audit_missing_time")
    return (stamp - EPOCH) // MICROSECOND


def _time(us):
    return EPOCH + timedelta(microseconds=us)


class Source(sdk.BaseSourceAdapter):
    name = "sqlite_audit"

    def __init__(self, scope, path):
        if scope.source_product != self.name or not path.is_absolute():
            raise ValueError("audit_invalid_configuration")
        self.scope = scope
        self.key = scope.source_tenant_id, scope.connector_id
        self.checkpoint_scope = hashlib.sha256(repr(self.key).encode()).hexdigest()
        self.path = path
        self._cache = None
        self._refresh = threading.Lock()

    def capabilities(self):
        return {
            sdk.ConnectorCapability.LOG_INGESTION: sdk.CapabilityState.SUPPORTED,
            sdk.ConnectorCapability.QUERY: sdk.CapabilityState.SUPPORTED,
        }

    def _read(self, query):
        # 打开、元数据核对和实际查询在同一线程、同一只读事务完成。
        if self.path.is_symlink() or not self.path.is_file():
            raise ValueError("audit_no_snapshot")
        deadline = time.monotonic() + 1.0
        uri = self.path.as_uri() + "?mode=ro"
        try:
            with closing(sqlite3.connect(uri, uri=True, timeout=0.25)) as db:
                db.row_factory = sqlite3.Row
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65536)
                db.set_progress_handler(lambda: time.monotonic() >= deadline, 1000)
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
                if db.execute("PRAGMA user_version").fetchone()[0] != 1:
                    raise ValueError("audit_unknown_schema")
                feed = db.execute(
                    "SELECT generation,synced_us FROM feed WHERE tenant=? AND connector=?",
                    self.key,
                ).fetchone()
                if feed is None or not re.fullmatch("[0-9a-f]{32}", feed["generation"]):
                    raise ValueError("audit_missing_scope")
                synced_at = _time(feed["synced_us"])
                if synced_at > datetime.now(UTC):
                    raise ValueError("audit_future_snapshot")
                return query(db, feed)
        except sqlite3.Error as exc:
            if getattr(exc, "sqlite_errorcode", 0) & 255 in {
                sqlite3.SQLITE_BUSY,
                sqlite3.SQLITE_LOCKED,
                sqlite3.SQLITE_INTERRUPT,
            }:
                raise TimeoutError("audit_read_timeout") from None
            raise ValueError("audit_read_failed") from None

    @staticmethod
    def _check_schema(db, feed):
        db.execute("SELECT seq,incident_id,account,updated_us,severity FROM incident LIMIT 0")
        db.execute(
            "SELECT tenant,connector,incident_id,account,tool,record_id,logged_us,fact,outcome "
            "FROM observation LIMIT 0"
        )
        return sdk.ConnectorStatus.ONLINE

    def _observe(self):
        try:
            status = self._read(self._check_schema)
        except (ValueError, OSError, OverflowError, TypeError):
            status = sdk.ConnectorStatus.OFFLINE
        self._cache = sdk.AdapterHealth(datetime.now(UTC), status)
        return status

    def _refresh_once(self):
        try:
            self._observe()
        finally:
            self._refresh.release()

    def health(self):
        # 各进程独立缓存。首次访问先返回未知，交给后台探测，绝不阻塞事件循环。
        cached = self._cache
        now = datetime.now(UTC)
        if cached is None or now - cached.observed_at > timedelta(seconds=15):
            if self._refresh.acquire(blocking=False):
                threading.Thread(target=self._refresh_once, daemon=True).start()
        return cached or sdk.AdapterHealth(now, sdk.ConnectorStatus.UNKNOWN)

    async def health_check(self):
        return await asyncio.to_thread(self._observe)

    def _ref(self, kind, record_id, domain, at, parent=None):
        return sdk.SourceReference(
            source_kind=kind,
            source_product=self.name,
            source_tenant_id=self.key[0],
            connector_id=self.key[1],
            source_object_id=record_id,
            source_object_type=domain,
            source_updated_at=at,
            parent_source_object_id=parent,
        )

    def _incident(self, row, feed):
        if row["updated_us"] > feed["synced_us"]:
            raise ValueError("audit_unpublished_incident")
        account = row["account"]
        title = f"Account activity for {account}"
        ref = self._ref(INCIDENT, row["incident_id"], "access_incident", _time(row["updated_us"]))
        ref.source_concurrency_token = str(row["updated_us"])
        return sdk.SourceIncident(
            reference=ref,
            title=title,
            level=row["severity"],
            normalized={
                "title": title,
                "event_type": "account_anomaly",
                "severity": row["severity"],
                "account": account,
                "primary_entities": [f"account:{account}"],
            },
            raw_payload={"account": account},
        )

    async def list_objects(
        self, object_types, *, connector_id=None, cursor=None, updated_after=None, limit=100
    ):
        if (
            tuple(object_types) != (INCIDENT,)
            or connector_id not in (None, self.key[1])
            or not 1 <= limit <= 1000
        ):
            raise ValueError("audit_invalid_stream")
        lower = _us(updated_after) if updated_after else -1

        def page(db, feed):
            # 快照更换后停止旧扫描，Core 依已提交时间重启。并列时间用 seq 继续。
            stamp, seq = lower, 0
            generation = feed["generation"]
            if cursor is not None:
                match = re.fullmatch(r"([0-9a-f]{32}):(\d{1,18}):(\d{1,19})", cursor)
                if not match or match[1] != generation or int(match[2]) <= lower:
                    raise sdk.CursorExpiredError("audit_snapshot_changed")
                stamp, seq = int(match[2]), int(match[3])
            rows = db.execute(
                "SELECT seq,incident_id,account,updated_us,severity FROM incident "
                "WHERE tenant=? AND connector=? AND updated_us>? AND (updated_us,seq)>(?,?) "
                "ORDER BY updated_us,seq LIMIT ?",
                (*self.key, lower, stamp, seq, limit + 1),
            ).fetchall()
            more = len(rows) > limit
            token = None
            if more:
                row = rows[limit - 1]
                token = f"{generation}:{row['updated_us']}:{row['seq']}"
            return sdk.SourcePage(
                object_kind=INCIDENT,
                connector_id=self.key[1],
                items=[self._incident(row, feed) for row in rows[:limit]],
                has_more=more,
                next_cursor=token,
            )

        return await asyncio.to_thread(self._read, page)

    async def get_object(self, source_kind, source_object_id):
        if source_kind != INCIDENT:
            raise ValueError("audit_invalid_kind")

        def one(db, feed):
            row = db.execute(
                "SELECT incident_id,account,updated_us,severity FROM incident "
                "WHERE tenant=? AND connector=? AND incident_id=?",
                (*self.key, source_object_id),
            ).fetchone()
            return self._incident(row, feed) if row is not None else None

        return await asyncio.to_thread(self._read, one)

    async def query(self, request):
        if (
            request.scope != self.scope
            or request.source_kind is not INCIDENT
            or request.tool_name not in (LOGIN, FILE)
            or request.cursor is not None
            or set(request.entity) != {"account"}
            or not 1 <= request.limit <= 200
            or _us(request.start_at) > _us(request.end_at)
        ):
            raise ValueError("audit_invalid_request")

        def evidence(db, feed):
            parent = request.source_object_id
            account = request.entity["account"]
            # 二次核对事件与账号的绑定，不接受同组织其他事件或其他账号的记录。
            rows = db.execute(
                "SELECT o.record_id,o.logged_us,o.fact,o.outcome FROM observation o "
                "JOIN incident i USING(tenant,connector,incident_id,account) "
                "WHERE o.tenant=? AND o.connector=? AND o.incident_id=? AND o.account=? "
                "AND o.tool=? AND o.logged_us BETWEEN ? AND ? "
                "ORDER BY o.logged_us,o.record_id LIMIT ?",
                (
                    *self.key,
                    parent,
                    account,
                    request.tool_name,
                    _us(request.start_at),
                    _us(request.end_at),
                    request.limit + 1,
                ),
            ).fetchall()
            records = []
            for row in rows[: request.limit]:
                at = _time(row["logged_us"])
                if row["logged_us"] > feed["synced_us"]:
                    raise ValueError("audit_unpublished_record")
                ref = self._ref(
                    sdk.SourceObjectKind.LOG,
                    row["record_id"],
                    request.tool_name.removeprefix("query_"),
                    at,
                    parent,
                )
                if request.tool_name == LOGIN:
                    fields = dict(event_type="login", src_ip=row["fact"], result=row["outcome"])
                else:
                    fields = dict(file_name=row["fact"], action=row["outcome"])
                records.append(sdk.EvidenceRecord(ref, at, {"account": account, **fields}))
            # SDK 固定查询为单页。超限必须保留缺口，不能声称查全。
            return sdk.EvidencePage(
                tuple(records), _time(feed["synced_us"]), complete=len(rows) <= request.limit
            )

        return await asyncio.to_thread(self._read, evidence)


def register(scope):
    source = Source(scope, Path(os.environ["ST_SQLITE_AUDIT_PATH"]))
    return sdk.AdapterV1(
        api_version=sdk.SDK_VERSION,
        scope=scope,
        display_name="SQLite audit snapshot",
        policy=sdk.DispositionPolicy.NOT_REQUIRED,
        source=source,
        health=source.health,
        object_kinds=(INCIDENT,),
        evidence_queries=tuple(sdk.EvidenceQuery(name, source.query) for name in (LOGIN, FILE)),
    )
