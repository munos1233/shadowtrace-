"""仅供回环基准使用。网关、API 与用例使用同一套一次性 PostgreSQL 和 Redis。"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import (
    AsyncExitStack,
    ExitStack,
    asynccontextmanager,
    contextmanager,
    suppress,
)
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import text

BACKEND = Path(__file__).resolve().parents[1] / "backend"
APP = "ADD_APP_RUNNING_CONTROL_RULE"
READ = "COLLECT_EVIDENCE"
DELETE = "DELETE_APP_RUNNING_CONTROL_RULE"


def run(*cmd: str, cwd: Path | None = None) -> str:
    return subprocess.run(
        cmd, cwd=cwd, check=True, stdout=subprocess.PIPE, text=True, timeout=120
    ).stdout.strip()


@contextmanager
def service(image: str, port: int, *opts: str):
    cid = run(
        "docker",
        "run",
        "--rm",
        "--pull=never",
        "-d",
        "-p",
        f"127.0.0.1::{port}",
        *opts,
        image,
    )
    try:
        addr = run("docker", "port", cid, str(port))
        if not addr.startswith("127.0.0.1:"):
            raise RuntimeError("lab endpoint must be loopback")
        yield cid, addr
    finally:
        run("docker", "stop", "-t", "2", cid)


def certificates(folder: Path, args: Any) -> None:
    exe = os.getenv("EDR_OPENSSL_CLI") or shutil.which("openssl") or "openssl"
    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    run(
        exe,
        "req",
        "-x509",
        *key,
        "-subj",
        "/CN=Fleet CA",
        "-days",
        "1",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        cwd=folder,
    )
    for name in ("server", "client"):
        run(
            exe,
            "req",
            "-new",
            *key,
            "-subj",
            "/CN=" + name,
            "-keyout",
            name + ".key",
            "-out",
            name + ".csr",
            cwd=folder,
        )
        (folder / "ext").write_text(f"extendedKeyUsage={name}Auth\nsubjectAltName=IP:127.0.0.1\n")
        run(
            exe,
            "x509",
            "-req",
            "-in",
            name + ".csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            "ext",
            "-out",
            name + ".pem",
            cwd=folder,
        )
    args.ca_cert = str(folder / "ca.pem")
    args.client_cert = str(folder / "client.pem")
    args.client_key = str(folder / "client.key")


class ErrorCounter(logging.Handler):
    """后台任务记录异常后仍可能返回，不能据此签发通过结果。"""

    def __init__(self) -> None:
        super().__init__(logging.ERROR)
        self.errors = 0

    def emit(self, record: logging.LogRecord) -> None:
        self.errors += 1


class Api:
    """持有本次创建的 API 子进程，不查找或终止主机已有进程。"""

    def __init__(self) -> None:
        self.child: asyncio.subprocess.Process | None = None
        self.port = 0
        self.errors = 0
        self.reader: asyncio.Task[None] | None = None

    async def read_errors(self, stream: asyncio.StreamReader) -> None:
        async for line in stream:
            sys.stderr.buffer.write(line)
            if (
                b"ERROR" in line
                or b"Traceback (most recent call last)" in line
                or b"envelope failed schema validation" in line
                or b"Event loop is closed" in line
            ):
                self.errors += 1

    async def start(self) -> None:
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", self.port))
            self.port = sock.getsockname()[1]
            self.child = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:socket_app",
                "--fd",
                str(sock.fileno()),
                "--log-level",
                "warning",
                "--no-access-log",
                env={
                    **os.environ,
                    "SERVICE_ROLE": "api",
                    "OHOS_PROBE_ENABLED": "false",
                },
                cwd=BACKEND,
                pass_fds=(sock.fileno(),),
                stderr=asyncio.subprocess.PIPE,
            )
            assert self.child.stderr
            self.reader = asyncio.create_task(self.read_errors(self.child.stderr))
        async with (
            asyncio.timeout(45),
            httpx.AsyncClient(trust_env=False, timeout=2) as client,
        ):
            while self.child.returncode is None:
                with suppress(httpx.HTTPError):
                    resp = await client.get(f"http://127.0.0.1:{self.port}/api/v1/health")
                    if resp.status_code == 200 and resp.json().get("status") == "ok":
                        return
                await asyncio.sleep(0.3)
        raise RuntimeError("test API exited before readiness")

    async def stop(self) -> None:
        if self.child and self.child.returncode is None:
            self.child.terminate()
            try:
                await asyncio.wait_for(self.child.wait(), 15)
            except TimeoutError:
                self.child.kill()
                await self.child.wait()
                raise
        if self.reader:
            await self.reader
            self.reader = None
        if self.child and self.child.returncode not in (0, -15):
            self.errors += 1


@asynccontextmanager
async def laboratory(args: Any):
    if args.host != "127.0.0.1" or os.getenv("APP_ENV", "").strip().lower() == "production":
        raise ValueError("isolated gateway needs a loopback development environment")
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="fleet-")))
        certificates(folder, args)
        password = secrets.token_hex(16)
        pg, addr = stack.enter_context(
            service(
                "pgvector/pgvector:pg16",
                5432,
                "-e",
                "POSTGRES_PASSWORD=" + password,
                "-e",
                "POSTGRES_DB=fleet",
            )
        )
        _, redis = stack.enter_context(service("redis:7", 6379))
        for _ in range(60):
            if (
                await asyncio.to_thread(
                    subprocess.run,
                    [
                        "docker",
                        "exec",
                        pg,
                        "pg_isready",
                        "-U",
                        "postgres",
                        "-h",
                        "127.0.0.1",
                    ],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    timeout=5,
                )
            ).returncode == 0:
                break
            await asyncio.sleep(0.25)
        run(
            "docker",
            "exec",
            pg,
            "psql",
            "-U",
            "postgres",
            "-d",
            "fleet",
            "-c",
            "CREATE EXTENSION vector",
        )
        args.registry = {f"fleet-{i:04d}": secrets.token_hex(24) for i in range(args.devices)}
        args.token = secrets.token_hex(32)
        devices = list(args.registry)
        grants = {k: devices for k in ("read", "respond", "evidence")}
        scope = folder / "scope.json"
        scope.write_text(
            json.dumps(
                {
                    "tenant_id": args.run,
                    "devices": devices,
                    "subjects": {"probe-autonomy": grants},
                }
            )
        )
        prior = os.environ.copy()
        stack.callback(os.environ.update, prior)
        stack.callback(os.environ.clear)
        os.environ.clear()
        os.environ.update(
            {
                k: prior[k]
                for k in ("PATH", "HOME", "TMPDIR", "LANG", "PYTHONDONTWRITEBYTECODE")
                if k in prior
            }
        )
        os.environ.update(
            DATABASE_URL=f"postgresql+asyncpg://postgres:{password}@{addr}/fleet",
            REDIS_URL=f"redis://{redis}/0",
            OHOS_PROBE_TOKEN=args.token,
            OHOS_PROBE_DEVICES=json.dumps(args.registry),
            OHOS_PROBE_DEVICE_REGISTRY="",
            OHOS_PROBE_STATE_PATH=str(folder / "sessions.json"),
            OHOS_PROBE_ACCESS_POLICY=str(scope),
            PROBE_AUTONOMY_ENABLED="true",
            PROBE_AUTONOMY_OPERATIONS=APP + "," + READ,
            PROBE_AUTONOMY_UTC_HOURS=",".join(map(str, range(24))),
            FLEET_FRACTION="1",
            FLEET_DEVICE_THRESHOLD=str(args.breaker_threshold),
            ALLOW_XDR_WRITEBACK="true",
            BLOCK_LIVE_ACTION_EXECUTION="false",
            READONLY_REVIEW_ENABLED="true",
            SERVICE_ROLE="probe_gateway",
        )
        run(sys.executable, "-m", "app.db.release_migration", "--upgrade", cwd=BACKEND)
        from app.core.config import get_settings

        get_settings.cache_clear()
        from app.adapters.ohos_probe.runtime import install_probe_hooks
        from app.adapters.ohos_probe.server import (
            OhosProbeTCPServer,
            ProbeTlsConfig,
            get_ohos_probe_session_manager,
        )
        from app.core.container import get_runtime_container
        from app.db.session import get_session_factory
        from app.db.session_provider import reset_session_provider_async
        from app.services.events.ingest import drain_late_evidence_rechecks

        manager = get_ohos_probe_session_manager()
        server = OhosProbeTCPServer(
            port=args.port,
            session_manager=manager,
            tls_config=ProbeTlsConfig(
                args.tls_mode,
                str(folder / "server.pem"),
                str(folder / "server.key"),
                args.ca_cert if args.tls_mode == "mtls" else "",
            ),
        )
        install_probe_hooks(server)
        api = Api()
        monitor = ErrorCounter()
        logging.getLogger().addHandler(monitor)
        stack.callback(logging.getLogger().removeHandler, monitor)
        try:
            await api.start()
            await server.start()
            if not server.is_running:
                raise RuntimeError("gateway failed to start")
            args.port = server.bound_port
            yield Lab(args, api, server, get_session_factory())
        finally:
            # 先停止新入站，排空最后一批已提交来源的异步补证，再释放引擎和容器。
            async with AsyncExitStack() as cleanup:
                cleanup.callback(get_settings.cache_clear)
                cleanup.push_async_callback(reset_session_provider_async)
                cleanup.push_async_callback(get_runtime_container().aclose_all)
                cleanup.push_async_callback(api.stop)
                cleanup.push_async_callback(drain_late_evidence_rechecks, timeout_s=args.timeout)
                await server.stop()
        if monitor.errors or api.errors:
            raise RuntimeError(f"background failures: gateway={monitor.errors}, api={api.errors}")


class Lab:
    def __init__(self, args: Any, api: Api, server: Any, factory: Any):
        self.args, self.api, self.server, self.factory = args, api, server, factory

    async def rows(self, sql: str, **kwargs: Any) -> list[Any]:
        async with self.factory() as db:
            return list((await db.execute(text(sql), kwargs)).mappings())

    async def poll(self, sql: str, n: int, **kwargs: Any) -> list[Any]:
        from app.api.v1.deps import get_disposition_sync

        sync = await get_disposition_sync()
        deadline = time.monotonic() + self.args.timeout
        while True:
            await sync.process_ready_outboxes()
            self.server.trigger_dispatch_wakeup()
            rows = await self.rows(sql, **kwargs)
            if len(rows) >= n:
                return rows
            if time.monotonic() > deadline:
                for query in (
                    "select kind,state,data->>'error' err,count(*) from autonomy_work group by 1,2,3",
                    "select decision,detail->>'rule_applied',count(*) from approval_record group by 1,2",
                    "select tool_name,status,writeback_status,count(*) from action group by 1,2,3",
                ):
                    print(await self.rows(query), file=sys.stderr)
                raise RuntimeError(f"expected {n} got {len(rows)}: " + sql[:120])
            await asyncio.sleep(0.3)

    async def correlate(self) -> None:
        from app.services.correlation_worker import drain_once
        from app.services.events.ingest import drain_late_evidence_rechecks

        await drain_late_evidence_rechecks(timeout_s=self.args.timeout)
        async with asyncio.timeout(self.args.timeout):
            while await drain_once(self.factory):
                await asyncio.sleep(0)

    async def scores(self, ids: list[str]) -> None:
        from app.api.v1.deps import get_event_service
        from app.models.enums import Severity

        service = await get_event_service()
        # 固定风险评分是仿真输入。正式授权、熔断、审批、回执及反证仍交给业务服务。
        async with self.factory() as db, db.begin():
            for eid in ids:
                await service._apply_risk_fields_in_session(
                    db, eid, risk_score=98, severity=Severity.HIGH, confidence=0.99
                )

    async def exercise(self, clients: list[Any], report: dict[str, Any]) -> None:
        from loadtest_ohos_fleet import ratio, summary, together

        n = len(clients)
        report["port"] = self.server.bound_port
        report["risk_input"] = "fixed 98/0.99, simulation only"
        await self.correlate()
        cases = await self.rows(
            """select i.device_id,i.incident_id,
            extract(epoch from (i.created_at-s.created_at))*1000 as ms
            from probe_incident i join source_object s on s.connector_id=i.device_id
            and s.source_tenant_id=i.source_tenant_id and s.source_object_id like '%-exec'
            and i.source_object_ids ? s.source_object_id where i.source_tenant_id=:tenant""",
            tenant=self.args.run,
        )
        report["ingest_to_case_ms"] = summary([float(r["ms"]) for r in cases])
        if len(cases) != n or {r["device_id"] for r in cases} != {c.device for c in clients}:
            raise RuntimeError(f"expected {n} correlated cases, found {len(cases)}")
        events = await self.rows("""select event_id,creation_source_ref->>'connector_id' did
            from security_event where creation_source_ref->>'source_object_id' like '%-exec'""")
        ids = {r["did"]: r["event_id"] for r in events}
        sources = await self.rows("select count(*) n from source_object")
        if len(events) != n or len(ids) != n or sources[0]["n"] != 4 * n + len(clients[::10]):
            raise RuntimeError(f"unexpected cardinality events={len(events)} sources={sources}")
        report["deduplicated_sources"] = sources[0]["n"]
        sessions = {c.device: self.server.registry.writable_connection(c.device) for c in clients}
        await self.api.stop()
        await together(clients, "deliver", "baseline", True)
        await self.api.start()
        await together(clients, "deliver", "baseline", True)
        survivors = sum(
            sessions[c.device] is not None
            and sessions[c.device] is self.server.registry.writable_connection(c.device)
            for c in clients
        )
        report["api_restart_survival"] = ratio(survivors, n)
        if survivors != n:
            raise RuntimeError("gateway session changed")
        read = await self.poll(
            """select distinct b.connector_id from behavior_observation b
            join autonomy_work w on w.data->>'fact'=b.observation_id where b.action='probe_readback'
            and w.kind='reassess' and w.state!='ready'""",
            len(clients[::10]),
        )
        report["readonly_reassessed"] = len(read)
        count = min(n, self.args.breaker_threshold - 1)
        group = clients[:count]
        await self.scores([ids[c.device] for c in group])
        closed = await self.poll(
            """select e.event_id from security_event e join action a using(event_id)
            join approval_record p using(action_id,event_id) where p.decision='auto_approve'
            and e.status='closed' and a.status='success' and a.tool_name=:op and a.auto_execute
            and exists(select 1 from event_audit_log l where l.event_id=e.event_id
            and l.to_status='closed' and l.operator like 'probe-policy:%')""",
            count,
            op=APP,
        )
        report["zero_human_closure_rate"] = ratio(len(closed), count)
        report["eligible_controls"] = count
        report["closed_without_human"] = len(closed)
        report["closure_rate_all_strong"] = ratio(len(closed), n)
        await asyncio.sleep(self.args.counter_delay)
        # 分离影响面与失败率两个门，默认五十台时验证两个独立设备的反转。
        trials = max(1, min(2, count, (len(read) + count) // 3))
        await together(group[:trials], "deliver", "counter", True)
        await self.correlate()
        restored = await self.poll(
            """select a.event_id from action a join action b on b.source_action_id=a.action_id
            join autonomy_work w on w.key='restored:'||b.action_id
            where a.status='rolled_back' and a.rollback_status='completed' and b.status='success'
            and b.tool_name=:op and w.state='verified'""",
            trials,
            op=DELETE,
        )
        report["rollback_success_rate"] = ratio(len(restored), trials)
        report["rollback_trials"] = trials
        if (
            {r["event_id"] for r in restored} != {ids[c.device] for c in group[:trials]}
            or any(c.endpoint.controlled for c in group[:trials])
            or not all(c.endpoint.controlled for c in group[trials:])
            or await self.rows(
                "select incident_id from probe_incident where device_id=any(:targets)",
                targets=[c.device for c in group[:trials]],
            )
        ):
            raise RuntimeError("counterevidence failed to retract case or restore endpoint")
        await self.scores([ids[c.device] for c in clients[count:]])
        decisions = await self.poll(
            """select r.decision,r.detail->>'rule_applied' reason,a.event_id
            from approval_record r join action a using(action_id,event_id) where a.tool_name=:op""",
            n,
            op=APP,
        )
        trips = await self.rows("""select s.reason from fleet_state s join fleet_audit a
            using(tenant,generation) where a.kind='trip' and a.detail=s.reason""")
        auto = {ids[c.device] for c in group}
        correct = sum(
            r["decision"] == "auto_approve"
            if r["event_id"] in auto
            else r["decision"] == "require_approval" and r["reason"] == "fleet_impact"
            for r in decisions
        )
        report["breaker_accuracy"] = ratio(correct, n) if count < n else None
        report["breaker"] = {
            "threshold": self.args.breaker_threshold,
            "trips": [t["reason"] for t in trips],
            "manual": sum(r["decision"] == "require_approval" for r in decisions),
            "trials": len(decisions),
        }
        from app.adapters.ohos_probe.receipt_consensus import command_consensus

        commands = await self.rows("""select event_id,probe_device_id,probe_command_id from disposition_outbox
            where probe_command_id is not null and latest_writeback_status='confirmed'""")
        async with self.factory() as db:
            for row in commands:
                outcome = await command_consensus(
                    db, row["probe_device_id"], row["probe_command_id"], row["event_id"]
                )
                if not outcome or outcome.conflict or outcome.receipt.get("verified") is not True:
                    raise RuntimeError("missing verified command consensus")
        report["verified_commands"] = len(commands)
        if (
            len(commands) != len(read) + count + trials
            or correct != n
            or len(decisions) != n
            or report["breaker"]["trips"] != (["fleet_impact"] if count < n else [])
            or any(c.endpoint.controlled for c in clients[count:])
        ):
            raise RuntimeError("incorrect breaker or consensus count")

        from verify_rk3568_e2e import verify_db

        weak = await self.rows(
            """select a.event_id,x.probe_device_id did from action a
            join disposition_outbox x using(action_id,event_id) where a.tool_name=:op""",
            op=READ,
        )
        if {r["did"] for r in weak} != {c.device for c in clients[::10]}:
            raise RuntimeError("readonly subject mismatch")
        refs = {
            "weak": (weak[0]["did"], weak[0]["event_id"]),
            "strong": (group[-1].device, ids[group[-1].device]),
            "rollback": (group[0].device, ids[group[0].device]),
        }
        if count < n:
            refs["breaker"] = (clients[count].device, ids[clients[count].device])
        async with self.factory() as db:
            report["audit_sample"] = await verify_db(db, self.args.run, refs, require_model=False)
