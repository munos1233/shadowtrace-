#!/usr/bin/env python3
"""Scripted approve/reject for dynamic-eval / demo gold paths (ISSUE-256).

Human-gated actions must be decided by this script (or an operator UI).
**Never** end an evaluation by waiting for ``APPROVAL_TIMEOUT_MINUTES``
(production default 30) — that empty-waits and trips R2-012 / ISSUE-247 paths.

Usage (host, against a running stack)::

    python3 scripts/dynamic_eval_approve.py \\
        --base-url http://127.0.0.1:8000 \\
        --token bootstrap-token \\
        --event-id evt-... \\
        --decision approve
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

_SKIP_TOOL_NAMES = frozenset({"generate_report"})

TERMINAL_EVENT_STATUSES = frozenset(
    {
        "closed",
        "contained",
        "failed",
        "reporting",
    }
)
SUCCESSISH_EVENT_STATUSES = frozenset(
    {
        "closed",
        "contained",
        "reporting",
        "executing_response",
        "verifying",
        "replanning",
    }
)


@dataclass(frozen=True)
class ApiResponse:
    status: int
    data: Any


class DynamicEvalApiError(RuntimeError):
    """HTTP / contract failure during dynamic eval."""


def _identifier(value: Any, name: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
        raise DynamicEvalApiError(f"missing or invalid {name}")
    return value


def demo_capability(client: DynamicEvalClient, event_id: str) -> dict[str, Any]:
    """模拟标识和操作者权限均取自目标事件，不能从部署配置推断。"""
    _identifier(event_id, "event_id")
    view = client.get_json(f"/api/v1/events/{event_id}/investigation-capability")
    if (
        not isinstance(view, dict)
        or view.get("event_id") != event_id
        or view.get("configured") is not True
        or view.get("simulated") is not True
        or view.get("can_review_evidence") is not True
    ):
        raise DynamicEvalApiError(f"not an authorized simulation event: {event_id}")
    return view


def unwrap_event_detail_payload(
    payload: Any,
    *,
    expected_event_id: str | None = None,
) -> dict[str, Any]:
    """Normalize GET /api/v1/events/{event_id} JSON to a SecurityEvent dict.

    Production returns ``EventDetailResponse`` with the event nested under
    ``event``; older stacks may still return a flat SecurityEvent. After
    unwrap, ``event_id`` is validated when *expected_event_id* is provided.
    """
    if not isinstance(payload, dict):
        raise DynamicEvalApiError(f"unexpected event payload: {payload!r}")

    nested = payload.get("event")
    if isinstance(nested, dict):
        event = nested
    elif "event_id" in payload:
        event = payload
    else:
        raise DynamicEvalApiError(f"unexpected event payload: {payload!r}")

    event_id = event.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        raise DynamicEvalApiError(f"unexpected event payload: {payload!r}")

    if expected_event_id is not None and event_id != expected_event_id:
        raise DynamicEvalApiError(
            f"event_id mismatch for GET detail: expected {expected_event_id!r}, got {event_id!r}"
        )
    return event


class DynamicEvalClient:
    """Minimal stdlib HTTP client for /api/v1 (no third-party deps on host)."""

    def __init__(
        self,
        *,
        base_url: str,
        token: str,
        timeout_s: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout_s = timeout_s

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        max_retries: int = 3,
    ) -> ApiResponse:
        if not path.startswith("/"):
            path = "/" + path
        url = f"{self.base_url}{path}"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
        }
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        last_exc: Exception | None = None
        for attempt in range(1, max_retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                    raw = resp.read()
                    payload: Any = {}
                    if raw:
                        payload = json.loads(raw.decode("utf-8"))
                    return ApiResponse(status=int(resp.status), data=payload)
            except urllib.error.HTTPError as exc:
                raw = exc.read() if exc.fp is not None else b""
                try:
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                except (json.JSONDecodeError, UnicodeDecodeError):
                    payload = {"raw": raw.decode("utf-8", errors="replace")}
                if exc.code >= 500 and attempt < max_retries:
                    last_exc = DynamicEvalApiError(f"HTTP {exc.code} {method} {path}: {payload}")
                    time.sleep(2**attempt)
                    continue
                raise DynamicEvalApiError(f"HTTP {exc.code} {method} {path}: {payload}") from exc
            except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                last_exc = exc
                if attempt < max_retries:
                    time.sleep(2**attempt)
                    continue
                raise DynamicEvalApiError(f"{method} {path} failed: {exc}") from exc
        raise DynamicEvalApiError(f"{method} {path} failed: {last_exc}")

    def get_json(self, path: str) -> Any:
        return self.request("GET", path).data

    def post_json(self, path: str, body: dict[str, Any] | None = None) -> ApiResponse:
        return self.request("POST", path, body or {})


def is_human_gated_action(action: dict[str, Any]) -> bool:
    """True when *action* is waiting on a human decision (eval gold path).

    Selects any non-system ``waiting_approval`` row so the gold path cannot stall
    on unexpected levels; ``generate_report`` remains skipped.
    """
    if action.get("tool_name") in _SKIP_TOOL_NAMES:
        return False
    if action.get("action_category") == "system":
        return False
    return str(action.get("status") or "") == "waiting_approval"


def select_pending_actions(actions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deterministic pending human-gated actions (L2 preferred, then by id)."""
    pending = [a for a in actions if is_human_gated_action(a)]
    if (
        any(type(a.get("plan_revision")) is not int or a["plan_revision"] < 1 for a in pending)
        or len({a["plan_revision"] for a in pending}) > 1
    ):
        raise DynamicEvalApiError("mixed or invalid plan revisions")
    return sorted(
        pending,
        key=lambda a: (
            0 if str(a.get("action_level", "")).lower() == "l2" else 1,
            str(a.get("action_id") or ""),
        ),
    )


def list_event_actions(
    client: DynamicEvalClient,
    event_id: str,
    *,
    status: str | None = "waiting_approval",
    page_size: int = 50,
) -> list[dict[str, Any]]:
    """List actions for *event_id*, walking every page until *total* is reached."""
    _identifier(event_id, "event_id")
    page = 1
    collected: list[dict[str, Any]] = []
    total: int | None = None
    while page <= 50:
        params: dict[str, str] = {"page": str(page), "page_size": str(page_size)}
        if status:
            params["status"] = status
        path = f"/api/v1/events/{event_id}/actions?{urlencode(params)}"
        payload = client.get_json(path)
        items = payload.get("items") if isinstance(payload, dict) else None
        if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
            raise DynamicEvalApiError(f"unexpected actions payload for {event_id}: {payload!r}")
        reported = payload.get("total")
        if (
            type(reported) is not int
            or (total is not None and reported != total)
            or len(collected) + len(items) > reported
            or payload.get("page", page) != page
            or any(item.get("event_id") != event_id for item in items)
        ):
            raise DynamicEvalApiError(f"inconsistent actions page for {event_id}")
        total = reported
        collected.extend(items)
        if len(collected) == total:
            return collected
        if not items:
            raise DynamicEvalApiError(f"actions pagination truncated for {event_id}")
        page += 1
    raise DynamicEvalApiError(f"actions pagination exceeded 50 pages for {event_id}")


@dataclass(frozen=True)
class ApprovalTarget:
    action_id: str
    approval_id: str
    action_level: str
    scope: str


def freeze_pending(event_id: str, actions: list[dict[str, Any]]) -> tuple[ApprovalTarget, ...]:
    """冻结本次选择，批内任一行无效时禁止提交整批。"""
    targets = []
    action_ids: set[str] = set()
    approval_ids: set[str] = set()
    for action in select_pending_actions(actions):
        action_id = _identifier(action.get("action_id"), "action_id")
        approval_id = _identifier(action.get("approval_id"), "approval_id")
        if (
            action_id in action_ids
            or approval_id in approval_ids
            or action.get("event_id") != event_id
            or action.get("superseded_by_revision") is not None
            or action.get("provider_name") != "mock_xdr"
            or action.get("action_category") != "response"
            or not action.get("action_fingerprint")
            or not action.get("tool_name")
        ):
            raise DynamicEvalApiError(f"invalid demo approval for {event_id}: {action_id}")
        action_ids.add(action_id)
        approval_ids.add(approval_id)
        # 用完整行校验同一轮中的目标、参数、计划版本和执行主体，忽略 JSON 键顺序。
        encoded = json.dumps(action, sort_keys=True, separators=(",", ":")).encode()
        targets.append(
            ApprovalTarget(
                action_id,
                approval_id,
                action.get("action_level", ""),
                hashlib.sha256(encoded).hexdigest(),
            )
        )
    return tuple(targets)


def decide_action(
    client: DynamicEvalClient,
    action_id: str,
    *,
    decision: str,
    comment: str,
    decision_id: str,
    approval_id: str,
) -> dict[str, Any]:
    decision_norm = decision.strip().lower()
    if decision_norm not in {"approve", "reject"}:
        raise ValueError("decision must be 'approve' or 'reject'")
    _identifier(action_id, "action_id")
    body = {
        "comment": comment,
        "decision_id": decision_id,
        "approval_id": _identifier(approval_id, "approval_id"),
    }
    resp = client.post_json(f"/api/v1/actions/{action_id}/{decision_norm}", body)
    data = resp.data
    if (
        resp.status != 200
        or not isinstance(data, dict)
        or data.get("action_id") != action_id
        or data.get("decision_id") != decision_id
        or data.get("status") != ("approved" if decision_norm == "approve" else "rejected")
        or data.get("resume_status") not in (None, "ok", "skipped", "deferred")
        or data.get("degraded")
    ):
        raise DynamicEvalApiError(f"invalid decision or failed resume: {action_id} {approval_id}")
    return data


def _check_demo_operations(
    client: DynamicEvalClient, view: dict[str, Any], actions: list[dict[str, Any]]
) -> None:
    operations = view.get("response_operations")
    if not isinstance(operations, list) or not operations:
        raise DynamicEvalApiError("no authorized demo operations")
    for action in select_pending_actions(actions):
        tool = action["tool_name"]
        kind = action.get("target_type")
        target = action.get("target")
        if not isinstance(target, str) or not target.strip():
            raise DynamicEvalApiError("missing response target")
        if tool != "update_source_event_disposition":
            if not any(
                isinstance(op, dict)
                and op.get("operation_code") == tool
                and op.get("target_type") == kind
                for op in operations
            ):
                raise DynamicEvalApiError(f"unauthorized operation and target type: {tool}")
            continue
        # 终态回写不属于实体工具。分别检查模拟提供方的能力及事件实际来源，
        # 不把部署级连接器展示 ID 当成具体场景的来源 ID。
        event_id = view["event_id"]
        payload = client.get_json("/api/v1/connectors")
        connectors = payload.get("items") if isinstance(payload, dict) else None
        if not isinstance(connectors, list) or not any(
            isinstance(item, dict)
            and item.get("simulated") is True
            and item.get("configured") is True
            and item.get("source_product") == "mock_xdr"
            and (item.get("capabilities") or {}).get("EVENT_DISPOSITION") == "SUPPORTED"
            for item in connectors
        ):
            raise DynamicEvalApiError("mock event disposition unavailable")
        event = unwrap_event_detail_payload(
            client.get_json(f"/api/v1/events/{event_id}"), expected_event_id=event_id
        )
        ref = event.get("creation_source_ref")
        frozen = action.get("disposition_source_ref")
        keys = (
            "source_product",
            "source_tenant_id",
            "connector_id",
            "source_kind",
            "source_object_id",
        )
        if (
            kind != "source_object"
            or action.get("execution_phase") != "post_verify"
            or action.get("execution_owner") != "xdr_managed"
            or not isinstance(ref, dict)
            or not isinstance(frozen, dict)
            or ref.get("source_product") != "mock_xdr"
            or ref.get("source_object_id") != target
            or ref.get("connector_id") != view.get("connector_id")
            or any(not ref.get(k) or frozen.get(k) != ref[k] for k in keys)
        ):
            raise DynamicEvalApiError("terminal disposition does not match event source")


def approve_or_reject_pending(
    client: DynamicEvalClient,
    event_id: str,
    *,
    decision: str = "approve",
    comment: str = "ISSUE-256 dynamic-eval scripted decision (not approval timeout)",
    decision_id_prefix: str = "dyn-eval",
    selected: tuple[ApprovalTarget, ...] | None = None,
) -> list[dict[str, Any]]:
    """仅决定首次选中的模拟审批。遇到撤销、换轮或对象变化时中止。"""
    if selected is None:
        selected = freeze_pending(event_id, list_event_actions(client, event_id))
    if not selected:
        return []
    view = demo_capability(client, event_id)
    actions = list_event_actions(client, event_id)
    if freeze_pending(event_id, actions) != selected:
        raise DynamicEvalApiError(f"pending approval selection changed: {event_id}")
    _check_demo_operations(client, view, actions)
    outcomes: list[dict[str, Any]] = []
    decision = decision.strip().lower()
    for action in selected:
        # 以审批轮次为幂等边界。列表排序、其他行消失或 HTTP 重试均不改变键。
        identity = [event_id, action.action_id, action.approval_id, decision]
        digest = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
        decision_id = f"{decision_id_prefix}-{digest}"
        result = decide_action(
            client,
            action.action_id,
            decision=decision,
            comment=comment,
            decision_id=decision_id,
            approval_id=action.approval_id,
        )
        outcomes.append(
            {
                "action_id": action.action_id,
                "approval_id": action.approval_id,
                "action_level": action.action_level,
                "decision": decision,
                "api": result,
            }
        )
    return outcomes


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scripted approve/reject for waiting_approval actions (ISSUE-256)"
    )
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8000",
        help="Backend origin (default: http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--token",
        default="bootstrap-token",
        help="Bearer token with approver role (compose default: bootstrap-token)",
    )
    parser.add_argument("--event-id", required=True, help="Target event_id")
    parser.add_argument(
        "--decision",
        choices=("approve", "reject"),
        default="approve",
        help="Decision for all currently waiting human-gated actions",
    )
    parser.add_argument(
        "--comment",
        default="ISSUE-256 dynamic-eval scripted decision (not approval timeout)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON outcome",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    client = DynamicEvalClient(base_url=args.base_url, token=args.token)
    outcomes = approve_or_reject_pending(
        client,
        args.event_id,
        decision=args.decision,
        comment=args.comment,
    )
    payload = {
        "event_id": args.event_id,
        "decision": args.decision,
        "decided_count": len(outcomes),
        "outcomes": outcomes,
        "note": "Eval must script approve/reject; do not wait for APPROVAL_TIMEOUT_MINUTES",
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        if not outcomes:
            print(
                f"[dynamic-eval-approve] no waiting_approval human-gated actions on {args.event_id}"
            )
        for row in outcomes:
            print(
                f"[dynamic-eval-approve] {args.decision} {row['action_id']} "
                f"level={row.get('action_level')}"
            )
        print(f"[dynamic-eval-approve] decided_count={len(outcomes)}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (DynamicEvalApiError, ValueError) as exc:
        print(f"[dynamic-eval-approve] ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
