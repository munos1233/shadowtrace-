"""用专属仿真身份回放真实 TLS 帧。隔离模式启动一次性数据库和真实 SOC 网关。"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import math
import os
import secrets
import ssl
import sys
import time
import uuid
import zlib
from contextlib import AsyncExitStack, suppress
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "scripts")]
from app.adapters.ohos_probe.command import (
    canonical_json,
    command_mac,
    device_mac,
    message_mac,
)
from app.adapters.ohos_probe.protocol import MAX_FRAME_BYTES, normalize_ndjson_frame
from seed_probe_demo import (
    build_demo_chain_frames,
    build_heartbeat_frame,
    build_ssl_context,
)

Frame = dict[str, Any]
ADD = "ADD_APP_RUNNING_CONTROL_RULE"
REMOVE = "DELETE_APP_RUNNING_CONTROL_RULE"
READ = "COLLECT_EVIDENCE"
APP_ID = "app.shared.fixture-id"


def delivery_id(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def sign_frame(frame: Frame, token: str, secret: str) -> Frame:
    if not token or not secret:
        raise ValueError("missing fleet credentials")
    signed = dict(frame)
    signed["deviceMac"] = device_mac(secret, signed)
    signed["mac"] = message_mac(token, signed)
    return signed


def heartbeat(device_id: str, boot_id: str, now_ms: int, controlled: bool = False) -> Frame:
    frame = build_heartbeat_frame(device_id=device_id, boot_id=boot_id, timestamp_ms=now_ms)
    frame["probeBuildVersion"] = "fleet-lab"
    frame["disposition"] = {
        "operationCapabilities": {
            "socTlsChannel": True,
            "endpointRecoveryPending": False,
            "recoveryPending": False,
            "endpoint": {
                "checkedAtMs": now_ms,
                "evidenceStaging": True,
                "evidenceRead": True,
                "evidenceReclaim": True,
            },
        },
        "live": {
            "runningControls": [{"userId": 100, "appIds": [APP_ID] if controlled else []}],
            "appTokenBinding": True,
        },
    }
    return frame


def workload(device: str, run: str, boot: str, now: int) -> dict[str, Frame]:
    write, high, network = build_demo_chain_frames(
        device_id=device,
        boot_id=boot,
        run_id=run,
        base_timestamp_ms=now - 5000,
        start_ticks=410200,
    )
    subject = high["subject"]
    subject.update(bundleName="app.shared", uid=20010001, tokenId=7001, comm="fixture")
    data = high["payload"]
    data.update(
        kernel_saw_exec=True,
        proc_snapshot_matched=True,
        exe_identity_matched=True,
        procObservationSource="live_proc",
        collectStartTicks=subject["startTicks"],
        enricherObservedStartTicks=subject["startTicks"],
        enricherObservedUid=subject["uid"],
        enricherObservedExe=subject["exePath"],
        auditExec={
            "uid": subject["uid"],
            "exePath": subject["exePath"],
            "success": True,
        },
        hapSignature={
            "scope": "installed_hap",
            "source": "bms.install_record",
            "certificateStatus": "fingerprint_only",
            "certificateSha256": data["sha256"],
            "sampledAtMs": now - 4000,
            "bundleName": "app.shared",
            "appId": APP_ID,
        },
    )
    high["detection"] = {
        "severity": "HIGH",
        "iocMatched": True,
        "ruleId": "sha-test",
        "detail": "Matched sha256=" + data["sha256"],
    }
    root = high["eventId"]
    counter = dict(
        high,
        eventId=root + "-rev-1",
        execRevision={"rootId": root, "number": 1},
        payload=dict(
            data,
            revision=True,
            revises=root,
            identityConflict=True,
            counterEvidenceOf=root,
        ),
    )
    weak = dict(
        high,
        eventId=root + "-weak",
        subject={"pid": 301, "uid": 20010001},
        payload={},
        detection={"severity": "HIGH", "ruleId": "fleet-weak", "ruleMatched": True},
    )
    baseline = dict(
        write,
        eventId=root + "-baseline",
        subject={"pid": -1},
        payload={"filePath": "/data/local/tmp/fixture-normal"},
    )
    frames = {
        "baseline": baseline,
        "write": write,
        "high": high,
        "network": network,
        "weak": weak,
        "counter": counter,
    }
    for frame in frames.values():
        frame["deliveryId"] = delivery_id(device + ":" + frame["eventId"])
    return frames


def event_frame(device_id: str, run_id: str, kind: str, now_ms: int) -> Frame:
    return workload(device_id, run_id, str(uuid.uuid5(uuid.NAMESPACE_DNS, device_id)), now_ms)[kind]


def wire(frame: Frame, replay: bool = False) -> bytes:
    line = normalize_ndjson_frame(frame)
    if not line:
        raise ValueError("invalid frame")
    if not replay:
        return line.encode()
    return wire(
        {
            "msgType": "SPOOL_REPLAY",
            "codec": "zlib",
            "data": base64.b64encode(zlib.compress(line.encode())).decode(),
        }
    )


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(values) - 1) * fraction
    low = int(position)
    return round(
        ordered[low] + (ordered[min(low + 1, len(values) - 1)] - ordered[low]) * (position - low),
        3,
    )


def summary(values: list[float]) -> Frame:
    return {
        "n": len(values),
        **{f"p{p}": percentile(values, p / 100) for p in (50, 95, 99)},
    }


def ratio(good: int, total: int) -> float | None:
    return round(good / total, 6) if total else None


def now_ms() -> int:
    return time.time_ns() // 1_000_000


class Endpoint:
    """命令仅作用于当前仿真设备的内存状态。按命令编号缓存已验证的回执。"""

    def __init__(self, device: str, token: str):
        self.device = device
        self.token = token
        self.controlled = False
        self.cache: dict[str, tuple[str, Frame]] = {}

    def respond(self, command: Frame) -> Frame:
        cid, stamp, ops = (
            command["commandId"],
            command["timestampMs"],
            command["operations"],
        )
        if (
            not isinstance(cid, str)
            or not cid
            or type(stamp) is not int
            or not -60000 <= now_ms() - stamp <= 300000
            or not isinstance(ops, list)
            or len(ops) != 1
            or command.get("iocUpdate") is not None
            or not hmac.compare_digest(
                command_mac(self.token, cid, stamp, ops, None), command.get("mac", "")
            )
        ):
            raise ValueError("invalid command")
        op, params = ops[0]["op"], ops[0].get("params", {})
        digest = delivery_id(canonical_json({"op": op, "params": params}))
        if cid in self.cache:
            previous, receipt = self.cache[cid]
            if previous != digest:
                raise ValueError("command identity changed")
            return receipt
        result: Frame = {
            "op": op,
            "targetDigest": digest,
            "rollbackSupported": op in (ADD, REMOVE),
        }
        ok = False
        if op == READ and params == {"kind": "processes"}:
            content = b'{"processes":[]}'
            result["evidence"] = {
                "kind": "processes",
                "artifactId": delivery_id(cid),
                "bytes": len(content),
                "partial": False,
                "sha256": hashlib.sha256(content).hexdigest(),
            }
            ok = True
        elif op == "GET_HOST_ISOLATION" and not params:
            result["evidence"] = {"state": "released", "isolated": False}
            ok = True
        elif (
            op in (ADD, REMOVE)
            and params.get("userId") == 100
            and params.get("appId") == APP_ID
            and params.get("bundleName", "app.shared") == "app.shared"
            and params.get("tokenId", 7001) == 7001
            and params.get("allowRunning", False) is False
        ):
            self.controlled = op == ADD
            ok = self.controlled == (op == ADD)
        result.update(success=ok, readbackVerified=ok, errCode=0 if ok else 1)
        receipt = {
            "msgType": "COMMAND_RECEIPT",
            "schemaVersion": "1.0",
            "deviceId": self.device,
            "deliveryId": delivery_id(self.device + ":" + cid),
            "commandId": cid,
            "timestampMs": now_ms(),
            "allSucceeded": ok,
            "results": [result],
        }
        if len(self.cache) >= 256:
            raise RuntimeError("simulation command budget exhausted")
        self.cache[cid] = (digest, receipt)
        return receipt


class Client:
    def __init__(self, device: str, secret: str, args: argparse.Namespace, ctx: ssl.SSLContext):
        self.device, self.secret, self.args, self.ctx = device, secret, args, ctx
        self.boot = str(uuid.uuid4())
        self.endpoint = Endpoint(device, args.token)
        self.frames = workload(device, args.run + "-" + device, self.boot, now_ms())
        self.waiters: dict[str, asyncio.Event] = {}
        self.pending: set[str] = set()
        self.reader_task: asyncio.Task[None] | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.sent = 0
        self.latencies: list[float] = []
        self.acks = 0
        self.replays = 0
        self.counters = 0
        self.receipts = 0
        self.failed = 0
        self.error = ""

    async def send(self, frame: Frame, replay: bool = False) -> None:
        assert self.writer
        self.writer.write(wire(sign_frame(frame, self.args.token, self.secret), replay))
        await asyncio.wait_for(self.writer.drain(), self.args.timeout)

    async def connect(self) -> None:
        async with asyncio.timeout(self.args.timeout):
            reader, self.writer = await asyncio.open_connection(
                self.args.host,
                self.args.port,
                ssl=self.ctx,
                server_hostname=self.args.server_hostname or self.args.host,
                limit=MAX_FRAME_BYTES,
                ssl_shutdown_timeout=2,
            )
            ready = json.loads(await reader.readline())
            if ready != {
                "msgType": "TLS_READY",
                "mutual": int(self.args.tls_mode == "mtls"),
            }:
                raise ValueError("wrong TLS mode")
            self.reader_task = asyncio.create_task(self.receive(reader))
            await self.beat()
            await self.deliver("baseline")

    async def beat(self) -> None:
        await self.send(heartbeat(self.device, self.boot, now_ms(), self.endpoint.controlled))

    async def receive(self, reader: asyncio.StreamReader) -> None:
        try:
            while raw := await reader.readline():
                frame = json.loads(raw)
                if frame["msgType"] == "COMMAND":
                    reply = self.endpoint.respond(frame)
                    self.failed += int(not reply["allSucceeded"])
                    self.pending.add(reply["deliveryId"])
                    await self.send(reply)
                elif frame["msgType"] == "UPLINK_ACK":
                    key = frame["deliveryId"]
                    if frame["status"] != "committed":
                        raise ValueError("delivery rejected")
                    if key in self.pending:
                        self.pending.remove(key)
                        self.receipts += 1
                    elif key in self.waiters:
                        self.waiters[key].set()
                    else:
                        raise ValueError("unsolicited ACK")
            self.error = "gateway disconnected"
        except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
            self.error = type(exc).__name__ + " in receiver"
        finally:
            for waiter in self.waiters.values():
                waiter.set()

    async def deliver(self, kind: str, replay: bool = False) -> None:
        if self.error:
            raise ConnectionError(self.error)
        frame = self.frames[kind]
        key = frame["deliveryId"]
        waiter = self.waiters[key] = asyncio.Event()
        start = time.perf_counter()
        self.sent += 1
        try:
            await self.send(frame, replay)
            await asyncio.wait_for(waiter.wait(), self.args.timeout)
            if self.error:
                raise ConnectionError(self.error)
            self.acks += 1
            self.replays += int(replay)
            self.counters += int(kind == "counter")
            self.latencies.append((time.perf_counter() - start) * 1000)
        finally:
            del self.waiters[key]

    async def chain(self) -> None:
        for kind in ("network", "write", "high", "high"):
            await self.deliver(kind, kind in ("write", "high"))

    async def close(self) -> None:
        if self.reader_task:
            self.reader_task.cancel()
            await asyncio.gather(self.reader_task, return_exceptions=True)
        if self.writer:
            self.writer.close()
            with suppress(OSError, TimeoutError):
                await asyncio.wait_for(self.writer.wait_closed(), 3)


async def together(clients: list[Client], method: str, *args: Any) -> None:
    results = await asyncio.gather(
        *(getattr(c, method)(*args) for c in clients), return_exceptions=True
    )
    failures = [
        (c.device, type(r).__name__)
        for c, r in zip(clients, results, strict=True)
        if isinstance(r, BaseException)
    ]
    if failures:
        raise RuntimeError(f"{method}: {len(failures)} failures {failures[:4]}")


async def pulse(clients: list[Client]) -> None:
    while True:
        await asyncio.sleep(10)
        await together(clients, "beat")


async def run_fleet(args: argparse.Namespace, report: Frame) -> None:
    clients: list[Client] = []
    async with AsyncExitStack() as stack:
        lab = None
        if args.spawn_local_gateway:
            from fleet_lab import laboratory

            lab = await stack.enter_async_context(laboratory(args))
        ctx = build_ssl_context(
            tls_mode=args.tls_mode,
            ca_cert=args.ca_cert,
            client_cert=args.client_cert,
            client_key=args.client_key,
        )
        assert ctx
        for i in range(args.devices):
            did = f"fleet-{i:04d}"
            clients.append(Client(did, args.registry[did], args, ctx))
        start = time.perf_counter()
        bg = None
        try:
            await together(clients, "connect")
            report["concurrent"] = sum(not c.error for c in clients)
            bg = asyncio.create_task(pulse(clients))
            await together(clients, "chain")
            report["burst_seconds"] = round(time.perf_counter() - start, 4)
            report["burst_unique_eps"] = round(4 * len(clients) / (time.perf_counter() - start), 3)
            await together(clients[::10], "deliver", "weak")
            if lab:
                await lab.exercise(clients, report)
            else:
                await asyncio.sleep(args.counter_delay)
                await together(clients[::2], "deliver", "counter", True)
            until = time.monotonic() + args.duration
            iteration = 0
            while time.monotonic() < until:
                iteration += 1
                for c in clients:
                    base = c.frames["baseline"]
                    eid = f"{c.args.run}-{c.device}-sample-{iteration}"
                    c.frames["sample"] = dict(
                        base,
                        eventId=eid,
                        deliveryId=delivery_id(eid),
                        timestampMs=now_ms(),
                    )
                await together(clients, "deliver", "sample")
                await asyncio.sleep(min(1, max(0, until - time.monotonic())))
            await together(clients, "deliver", "baseline", True)
            if bg.done():
                await bg
            if lab and report["verified_commands"] != sum(c.receipts for c in clients):
                raise RuntimeError("receipt ACK count mismatch")
            if any(c.pending or c.error or c.failed for c in clients):
                raise RuntimeError("unconfirmed delivery or failed command")
        finally:
            elapsed = time.perf_counter() - start
            if bg:
                bg.cancel()
                await asyncio.gather(bg, return_exceptions=True)
            acked = sum(c.acks for c in clients)
            connected = sum(c.acks > 0 for c in clients)
            report.update(
                connected=connected,
                connect_success_rate=ratio(connected, args.devices),
                events_sent=sum(c.sent for c in clients),
                events_acked=acked,
                replay_acks=sum(c.replays for c in clients),
                counter_frames=sum(c.counters for c in clients),
                command_receipt_acks=sum(c.receipts for c in clients),
                elapsed_s=round(elapsed, 3),
                event_throughput_eps=round(acked / max(elapsed, 0.001), 3),
                ack_latency_ms=summary([x for c in clients for x in c.latencies]),
            )
            await asyncio.gather(*(c.close() for c in clients))
    report["pass"] = True


def markdown(report: Frame) -> str:
    rows = ["# OpenHarmony 仿真车队基准", "", "| 指标 | 观测值 |", "|---|---|"]
    for key, value in report.items():
        pretty = (
            json.dumps(value, ensure_ascii=False).replace("|", "\\|")
            if value is not None
            else "未测"
        )
        rows.append(f"| {key} | {pretty} |")
    rows.extend(
        [
            "",
            "仅统计独立仿真身份。ACK 时延和 PostgreSQL 成案时延分列。总 EPS 含重放和等待，突发 EPS 去重。",
            "",
        ]
    )
    return "\n".join(rows)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9527)
    p.add_argument("--devices", type=int, default=50, choices=range(1, 201), metavar="1..200")
    p.add_argument("--duration", type=float, default=5)
    p.add_argument("--counter-delay", type=float, default=0.5)
    p.add_argument("--timeout", type=float, default=60)
    p.add_argument("--tls-mode", choices=("tls", "mtls"), default="tls")
    p.add_argument("--ca-cert", default="")
    p.add_argument("--client-cert", default="")
    p.add_argument("--client-key", default="")
    p.add_argument("--server-hostname")
    p.add_argument("--registry", type=Path)
    p.add_argument("--breaker-threshold", type=int, default=5)
    p.add_argument("--spawn-local-gateway", action="store_true")
    p.add_argument("--out-dir", type=Path, default=Path("/tmp"))
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    args.run = secrets.token_hex(6)
    report: Frame = {
        "schema": "shadowtrace.fleet.v2",
        "run": args.run,
        "devices": args.devices,
        "port": args.port,
        "tls": args.tls_mode,
        "generated_at": int(time.time()),
        "scope": "isolated_soc" if args.spawn_local_gateway else "external_wire",
        "ingest_to_case_ms": None,
        "zero_human_closure_rate": None,
        "rollback_success_rate": None,
        "breaker_accuracy": None,
        "api_restart_survival": None,
        "pass": False,
    }
    try:
        if (
            not all(math.isfinite(x) for x in (args.timeout, args.duration, args.counter_delay))
            or args.timeout <= 0
            or min(args.duration, args.counter_delay) < 0
            or args.breaker_threshold < 2
        ):
            raise ValueError("invalid bounds")
        if not args.spawn_local_gateway:
            if not args.registry:
                raise ValueError("dedicated simulation registry required")
            raw = json.loads(args.registry.read_text())
            args.registry = raw.get("devices", raw)
            args.token = os.environ["OHOS_PROBE_TOKEN"]
            if set(args.registry) != {f"fleet-{i:04d}" for i in range(args.devices)}:
                raise ValueError("only dedicated fleet identities accepted")
        asyncio.run(run_fleet(args, report))
    except Exception as exc:  # noqa: BLE001
        report.update(error=type(exc).__name__, **{"pass": False})
        if isinstance(exc, (RuntimeError, ValueError, OSError)):
            report["reason"] = str(exc)[:400]
    args.out_dir.mkdir(parents=True, exist_ok=True)
    stem = args.out_dir / f"ohos-fleet-{args.run}"
    stem.with_suffix(".json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    stem.with_suffix(".md").write_text(markdown(report))
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print("JSON_REPORT=", stem.with_suffix(".json"))
    print("MARKDOWN_REPORT=", stem.with_suffix(".md"))
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
