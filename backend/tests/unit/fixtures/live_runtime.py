"""在发行门禁的独立回环网络回放已安装适配包。模型仅用固定、离线的 HTTP 合同样本。"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

import httpx
from check_investigation_runtime import process, require
from package_adapter import build_wheel


class ModelFixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.endswith("embeddings"):
            reply = {
                "data": [
                    {"index": i, "embedding": [0.1] * 1024} for i, _ in enumerate(request["input"])
                ]
            }
        else:
            content = {
                "event_type": "account_anomaly",
                "entities": {"accounts": [{"username": "acct", "entity_id": "acct"}]},
                "decision_summary": "Account activity for acct",
                "title": "Account activity",
                "summary": "Review the two verified records.",
                "steps": [
                    {
                        "step_order": 1,
                        "assigned_agent": "evidence_agent",
                        "goal": "Verify login and file access",
                        "required_tools": ["query_account_login", "query_file_access"],
                    }
                ],
            }
            reply = {
                "model": "local-replay",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": json.dumps(content)},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 40, "completion_tokens": 50, "total_tokens": 90},
            }
        body = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


async def ingest():
    from sqlalchemy import select

    from app.adapters import extension, factory
    from app.api.v1 import deps
    from app.core.config import get_settings
    from app.db.models import SecurityEvent
    from app.ingestion.source_ingester import SourceIngester

    cfg = get_settings()
    require(cfg.is_production() and not cfg.simulation_enabled, "需要生产配置")
    db = deps._get_session_factory()
    async with db() as session:
        require(await session.scalar(select(SecurityEvent)) is None, "验收库必须为空")
    plugin = extension.installed(cfg)
    poll = SourceIngester(await deps.get_event_service(), db, source_mode="adapter")
    result = await poll.poll(factory.build_source_adapter(cfg), plugin.object_kinds, batch_size=10)
    require(result.accepted == 1 and not result.errors, "未接入唯一事件")


def run(env):
    subprocess.run([sys.executable, __file__, "seed"], env=env, check=True)
    headers = {"X-Auth-Subject": "b4", "X-Auth-Tenant-Id": "lab", "X-Auth-Roles": "analyst"}
    with httpx.Client(
        base_url="http://127.0.0.1:18405/api/v1/", headers=headers, timeout=12, trust_env=False
    ) as api:

        def get(path):
            response = api.get(path)
            response.raise_for_status()
            return response.json()

        def start():
            return process(
                env,
                "uvicorn",
                "app.main:socket_app",
                "--no-proxy-headers",
                "--host",
                "127.0.0.1",
                "--port",
                "18405",
            )

        def wait():
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                try:
                    if get("health") == {"status": "ok"}:
                        return
                except httpx.ConnectError:
                    time.sleep(0.25)
            raise RuntimeError("API 未就绪")

        with start():
            wait()
            items = get("events")["items"]
            require(len(items) == 1, "接入查询不符")
            path = "events/" + items[0]["event_id"]
            preview = get(path + "/investigation-capability")
            require(
                preview["available_queries"] == ["query_account_login", "query_file_access"]
                and not preview["missing_queries"]
                and preview["can_propose_response"]
                and preview["evidence_mode"] == "active",
                "主动补证预览不符",
            )
            body = {k: preview[k] for k in ("policy_version", "evidence_version")}
            body.update(generate_report=True, include_response_execution=False)
            accepted = api.post(path + "/investigate", json=body)
            require(accepted.status_code == 202, "调查未受理")
            task = "investigation-intents/" + accepted.json()["intent_id"]
            require(get(task)["state"] == "PENDING", "worker 启动前应为待领取")
            print("SOC_LIVE_PENDING_OK", flush=True)
        # 首次受理后立即退出 API，唤醒可能尚未投递。与生产一致运行 Beat 恢复。
        with (
            start(),
            process(
                env,
                "celery",
                "-A",
                "app.core.celery_app",
                "beat",
                "--schedule",
                "/tmp/shadowtrace-beat",
            ),
            process(
                env,
                "celery",
                "-A",
                "app.core.celery_app",
                "worker",
                "--pool=solo",
                "-Q",
                "investigation",
                "--without-mingle",
                "--without-gossip",
                "--loglevel=INFO",
            ),
        ):
            wait()
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                result = get(task)
                if result["state"] == "SUCCESS":
                    break
                require(result["state"] in ("PENDING", "STARTED", "RETRY"), str(result))
                time.sleep(0.5)
            else:
                raise RuntimeError(f"隔离调查超时 {result}")
            require(result["intent_status"] == "terminal", "任务未终结")
            report = get(path + "/report")["report"]
            require(report["event_id"] == items[0]["event_id"], "报告事件错误")
            require(
                api.get(path + "/report", headers={"X-Auth-Tenant-Id": "outside"}).status_code
                == 404,
                "异组织可读报告",
            )
        with start():
            wait()
            require(
                get(path + "/report")["report"] == report and get(task)["state"] == "SUCCESS",
                "重启后归档丢失",
            )
        print("SOC_LIVE_WORKER_OK preview accepted restart terminal report", flush=True)


def main():
    require(
        not any(
            line.split()[1] == "00000000"
            for line in Path("/proc/net/route").read_text().splitlines()[1:]
        ),
        "仅允许独立回环网络",
    )
    db = urlsplit(os.environ["DATABASE_URL"])
    require(db.hostname == "127.0.0.1" and db.path == "/evidence_test", "仅允许发行补证临时库")
    for key in ("REDIS_URL", "CELERY_BROKER_URL", "CELERY_RESULT_BACKEND"):
        require(urlsplit(os.environ[key]).hostname == "127.0.0.1", "仅允许独立回环 Redis")
    if sys.argv[1:] == ["seed"]:
        asyncio.run(ingest())
        return
    with (
        tempfile.TemporaryDirectory() as folder,
        ThreadingHTTPServer(("127.0.0.1", 18406), ModelFixture) as server,
    ):
        wheel = build_wheel(Path(folder), "portlab", "1.1.0", entry="register_evidence")
        subprocess.run(
            [
                "/usr/local/bin/python",
                "-m",
                "pip",
                "--isolated",
                "--disable-pip-version-check",
                "install",
                "--no-cache-dir",
                "--no-deps",
                "--no-index",
                "--no-compile",
                "--target",
                folder,
                str(wheel),
            ],
            check=True,
        )
        env = os.environ | {
            "PYTHONPATH": folder + ":" + os.environ["PYTHONPATH"],
            "APP_ENV": "production",
            "TASK_MODE": "celery",
            "ORCHESTRATION_MODE": "graph",
            "TRUSTED_AUTH_PROXY_ENABLED": "true",
            "TRUSTED_PROXY_ALLOWLIST": "127.0.0.1",
            "SOCKETIO_CORS_ALLOWED_ORIGINS": "https://test.invalid",
            "SOURCE_MODE": "adapter",
            "SOC_ADAPTER_NAME": "portlab",
            "SOC_ADAPTER_VERSION": "1.1.0",
            "SOC_ADAPTER_TENANT": "lab",
            "SOC_ADAPTER_CONNECTOR": "lab-main",
            "SOC_ADAPTER_OPERATIONS": "disable_account",
            "TOOL_MODE": "live",
            "SOC_DEVICE_GRANTS": json.dumps({"lab": {"b4": ["lab-main"]}}),
            "SIMULATION_ENABLED": "false",
            "TOOL_CALL_COMPATIBILITY_PATH_ENABLED": "false",
            "DISPOSITION_MODE": "live_xdr",
            "DISPOSITION_ADAPTER_KIND": "adapter",
            "ALLOW_LIVE_SIDE_EFFECTS": "true",
            "ALLOW_XDR_WRITEBACK": "true",
            "BLOCK_LIVE_ACTION_EXECUTION": "false",
            "AUTO_INVESTIGATE_ENABLED": "false",
            "AUTO_RESPONSE_ENABLED": "false",
            "NEO4J_ENABLED": "false",
            "RETRIEVAL_FIXTURE_FALLBACK": "false",
            "PLAYBOOK_FIXTURE_FALLBACK": "false",
            "LLM_MODE": "openai_compatible",
            "LLM_PRIMARY_MODEL": "local-replay",
            "LLM_FALLBACK_MODELS": "",
            "LLM_API_KEY": "fixture",
            "LLM_API_BASE_URL": "http://127.0.0.1:18406/v1",
            "LLM_MODEL_PRICES": json.dumps(
                {
                    "local-replay": {
                        "price_version": "v1",
                        "prompt_per_1k": 0.1,
                        "completion_per_1k": 0.1,
                    }
                }
            ),
            "EMBEDDING_MODE": "remote",
            "EMBEDDING_API_KEY": "fixture",
            "EMBEDDING_MODEL_ID": "test-embedding",
            "EMBEDDING_API_BASE_URL": "http://127.0.0.1:18406/v1",
            "EMBEDDING_RELEASE_ID": "replay-v1",
        }
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            run(env)
        finally:
            server.shutdown()


if __name__ == "__main__":
    main()
