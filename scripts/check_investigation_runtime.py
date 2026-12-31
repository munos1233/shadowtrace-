"""在发行容器的独立回环网络中，验证 HTTP、进程内执行、Celery 和最终业务状态。"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from check_celery_investigation import check, local_api, require


@contextmanager
def process(env, *command):
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(
            [sys.executable, "-m", *command],
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            yield proc
            require(proc.poll() is None, f"{command[0]} 提前退出")
        except BaseException:
            log.seek(0)
            # 仅显示本测试进程最后几行，不记录身份令牌。
            for line in log.read().decode(errors="replace").splitlines()[-34:]:
                if not any(
                    term in line.lower()
                    for term in (
                        "token",
                        "postgresql",
                        "redis://",
                        "password",
                        "authorization",
                    )
                ):
                    print(line[-300:], file=sys.stderr)
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise


def exercise(mode, token, base):
    env = base | {"TASK_MODE": mode}
    call = local_api(18401, token)
    with process(
        env, "uvicorn", "app.main:socket_app", "--host", "127.0.0.1", "--port", "18401"
    ) as server:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and server.poll() is None:
            try:
                if call("/health", 200, None, 4) == {"status": "ok"}:
                    break
            except OSError:
                time.sleep(0.25)
        else:
            raise RuntimeError("未取得预期健康响应")
        source = "smoke-" + mode + "-" + secrets.token_hex(5)
        event_id = call(
            "/events",
            201,
            {
                "title": source,
                "event_type": "account_anomaly",
                "severity": "medium",
                "creation_source_ref": {
                    "source_kind": "incident",
                    "source_product": "manual_demo",
                    "source_object_id": source,
                    "connector_id": "release-lab",
                    "source_tenant_id": "lab",
                },
            },
            10,
        )["event_id"]
        if mode == "celery":
            with process(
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
            ):
                check(event_id, call)
            print(
                "SOC_CELERY_INVESTIGATION_OK preview accepted terminal reporting",
                flush=True,
            )
        else:
            path = "/events/" + event_id
            view = call(path + "/investigation-capability", 200, None, 10)
            require(view["can_analyze"] and view["task_mode"] == mode, "后台预览不符")
            req = {
                "generate_report": False,
                "include_response_execution": False,
                "evidence_version": view["evidence_version"],
                "policy_version": view["policy_version"],
            }
            accepted = call(path + "/investigate", 202, req, 15)
            require(
                accepted["task_mode"] == mode and accepted["event_id"] == event_id,
                "后台受理不符",
            )
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                progress = call(
                    "/investigation-intents/" + accepted["intent_id"], 200, None, 8
                )
                require(
                    all(
                        progress[k] == accepted[k]
                        for k in (
                            "event_id",
                            "task_id",
                            "task_mode",
                            "intent_id",
                            "revision",
                        )
                    ),
                    "后台任务不匹配",
                )
                if progress["state"] == "SUCCESS":
                    detail = call(path, 200, None, 10)
                    require(
                        progress["intent_status"] == "terminal"
                        and progress["event_status"] == "reporting"
                        and detail["event"]["status"] == "reporting"
                        and detail["analysis_only_complete"] is True,
                        "后台业务回读不符",
                    )
                    break
                require(progress["state"] in ("PENDING", "STARTED"), "后台未完成")
                time.sleep(0.5)
            else:
                raise RuntimeError("后台任务未在 120 秒内完成")
            print(
                "SOC_BACKGROUND_INVESTIGATION_OK preview accepted terminal reporting",
                flush=True,
            )


def main():
    db = urlsplit(os.environ["DATABASE_URL"])
    require(
        db.hostname == "127.0.0.1" and db.path == "/progress_test",
        "只允许发行验收临时库",
    )
    for name in ("REDIS_URL", "CELERY_BROKER_URL", "CELERY_RESULT_BACKEND"):
        require(
            urlsplit(os.environ[name]).hostname == "127.0.0.1", "只允许隔离的回环 Redis"
        )
    require(
        not any(
            line.split()[1] == "00000000"
            for line in Path("/proc/net/route").read_text().splitlines()[1:]
        ),
        "发行验收容器不能有默认路由",
    )
    token = secrets.token_hex(24)
    base = os.environ | {
        "APP_ENV": "development",
        "SOURCE_MODE": "mock_xdr",
        "TOOL_MODE": "mock",
        "DISPOSITION_BASE_URL": "http://127.0.0.1:18100",
        "SIMULATION_ENABLED": "true",
        "DISPOSITION_MODE": "mock_xdr",
        "ALLOW_LIVE_SIDE_EFFECTS": "false",
        "ALLOW_XDR_WRITEBACK": "false",
        "LLM_MODE": "mock",
        "DEV_AUTH_TOKENS": json.dumps(
            {token: {"subject": "reviewer", "roles": ["analyst"], "tenant_id": "lab"}}
        ),
    }
    with process(
        base,
        "uvicorn",
        "app.mock_xdr.api:app",
        "--host",
        "127.0.0.1",
        "--port",
        "18100",
    ):
        for workflow in ("analysis_only", "graph"):
            print("SOC_INVESTIGATION_WORKFLOW", workflow, flush=True)
            for mode in ("background", "celery"):
                exercise(mode, token, base | {"ORCHESTRATION_MODE": workflow})


if __name__ == "__main__":
    main()
