"""在隔离栈的回环地址验证人工调查。需要独立的 NEW 事件和分析员身份。"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import quote

TIMEOUT = 120
Request = Callable[[str, int, dict[str, Any] | None, float], dict[str, Any]]


class SmokeError(RuntimeError):
    pass


def require(ok: bool, message: str) -> None:
    if not ok:
        raise SmokeError(message)


def local_api(port: int, token: str) -> Request:
    require(0 < port <= 65535 and bool(token.strip()), "缺少本地端口或验收身份")

    def request(
        path: str, expected: int, data: dict[str, Any] | None, timeout: float
    ) -> dict[str, Any]:
        # 仅连接本网络空间的回环地址。禁止重定向和环境代理携带身份访问其他服务。
        headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
        raw = None
        if data is not None:
            raw = json.dumps(data, sort_keys=True).encode()
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = (
                "smoke-" + hashlib.sha256(path.encode() + raw).hexdigest()
            )
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            conn.request(
                "GET" if raw is None else "POST", "/api/v1" + path, raw, headers
            )
            response = conn.getresponse()
            require(
                response.status == expected, f"HTTP {response.status}，预期 {expected}"
            )
            payload = json.loads(response.read())
            if not isinstance(payload, dict):
                raise SmokeError("接口响应不是对象")
            return payload
        finally:
            conn.close()

    return request


def check(event_id: str, request: Request) -> None:
    """只执行一次提交。重试时按账本轮次查询，始终保留最初的超时上限。"""
    end = time.monotonic() + TIMEOUT

    def remaining() -> float:
        left = end - time.monotonic()
        require(left > 0, "120 秒内未取得调查完成证明")
        return left

    def read(path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        result = request(path, 200 if body is None else 202, body, remaining())
        remaining()
        return result

    require(bool(event_id.strip()) and event_id not in (".", ".."), "需要专用验收事件")
    path = "/events/" + quote(event_id, safe="")
    preview = read(path + "/investigation-capability")
    evidence, policy = preview.get("evidence_version"), preview.get("policy_version")
    require(
        preview.get("event_id") == event_id
        and preview.get("task_mode") == "celery"
        and preview.get("can_analyze") is True
        and preview.get("can_review_evidence") is True
        and type(evidence) is int
        and evidence >= 1
        and isinstance(policy, str)
        and bool(policy.strip()),
        "当前事件、任务模式或调查权限不满足验收要求",
    )
    accepted = read(
        path + "/investigate",
        {
            "evidence_version": evidence,
            "policy_version": policy,
            "include_response_execution": False,
            "generate_report": False,
        },
    )
    intent, task = accepted.get("intent_id"), accepted.get("task_id")
    require(
        accepted.get("event_id") == event_id
        and accepted.get("task_mode") == "celery"
        and accepted.get("include_response_execution") is False
        and accepted.get("generate_report") is False
        and isinstance(intent, str)
        and bool(intent.strip())
        and isinstance(task, str)
        and bool(task.strip()),
        "受理结果未绑定纯分析请求",
    )
    revision = 0
    while True:
        current = read("/investigation-intents/" + quote(intent, safe=""))
        require(
            current.get("event_id") == event_id
            and current.get("intent_id") == intent
            and current.get("task_mode") == "celery",
            "调查意图归属不一致",
        )
        new_revision, new_task = current.get("revision"), current.get("task_id")
        require(
            type(new_revision) is int
            and new_revision >= max(1, revision)
            and isinstance(new_task, str)
            and bool(new_task.strip())
            and (
                (new_task == task)
                if revision in (0, new_revision)
                else (new_task != task)
            ),
            "调查任务与受理结果或轮次不一致",
        )
        task, revision = new_task, new_revision
        state, status = current.get("state"), current.get("intent_status")
        if status == "terminal":
            break
        require(
            status in ("pending", "claimed", "enqueued", "started", "retry")
            and state in ("PENDING", "STARTED", "RETRY", "UNKNOWN"),
            "调查失败、已跳过或任务与账本状态冲突",
        )
        time.sleep(min(1, remaining()))

    # 不接收仅有 Celery SUCCESS 的结果。旧 worker 对 skipped 同样可以正常返回。
    expected = {
        "event_id": event_id,
        "intent_id": intent,
        "task_id": task,
        "revision": revision,
        "task_mode": "celery",
        "state": "SUCCESS",
        "intent_status": "terminal",
        "event_status": "reporting",
    }
    for row in (current, read("/tasks/" + quote(task, safe=""))):
        require(
            type(row.get("revision")) is int
            and all(row.get(k) == v for k, v in expected.items()),
            "调查意图、任务与业务终态不一致",
        )
    # graph 和 analysis_only 在不生成报告时均停在 reporting，不应因调查直接关单。
    detail = read(path)
    event = detail.get("event")
    require(
        isinstance(event, dict)
        and event.get("event_id") == event_id
        and event.get("status") == "reporting"
        and detail.get("analysis_only_complete") is True,
        "事件回读缺少纯分析完成证明",
    )


if __name__ == "__main__":
    try:
        check(
            os.environ["SMOKE_EVENT_ID"],
            local_api(
                int(os.getenv("BACKEND_PORT", "8000")),
                os.environ["SMOKE_ANALYST_TOKEN"],
            ),
        )
    except SmokeError as exc:
        raise SystemExit(str(exc)) from None
    except (ValueError, KeyError, OSError, http.client.HTTPException) as exc:
        # 不回显凭据、调查正文或非预期的服务端内容。
        raise SystemExit(f"调查验收失败 ({type(exc).__name__})") from None
    print("SOC_CELERY_INVESTIGATION_OK preview accepted terminal reporting")
