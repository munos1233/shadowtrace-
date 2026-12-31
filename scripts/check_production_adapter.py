"""在隔离的生产配置中跑真实 SDK 入口、定时采集、审批与读回。"""

from __future__ import annotations

import json
import secrets
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

SITE = """SOC_SOURCE_MODE=adapter
SOC_ADAPTER_NAME=portlab
SOC_ADAPTER_VERSION=1.0.0
SOC_ADAPTER_TENANT=lab
SOC_ADAPTER_CONNECTOR=lab-main
SOC_ADAPTER_OPERATIONS=disable_account
SOC_INGESTION_SCHEDULER_ENABLED=true
SOC_AUTO_INVESTIGATE_ENABLED=true
SOC_DISPOSITION_MODE=live_xdr
SOC_DISPOSITION_ADAPTER_KIND=adapter
SOC_ALLOW_LIVE_SIDE_EFFECTS=true
SOC_ALLOW_XDR_WRITEBACK=true
SOC_BLOCK_LIVE_ACTION_EXECUTION=false
"""
ROLES = ("migrate", "backend", "worker", "beat")


@contextmanager
def installed_image(work: Path, tag: str):
    # 单独的构建上下文仅含一份离线测试包，不让样例进入发行镜像。
    package = (
        Path(__file__).resolve().parents[1]
        / "backend/tests/unit/fixtures/package_adapter.py"
    )
    folder = work / "build"
    folder.mkdir()
    subprocess.run([sys.executable, "-I", "-B", str(package), str(folder)], check=True)
    base = "shadowtrace-core-backend:" + tag
    image = "shadowtrace-adapter-check:" + secrets.token_hex(12)
    (folder / "Dockerfile").write_text(
        f"""FROM {base} AS wheel
COPY *.whl /tmp/
RUN /usr/local/bin/python -m pip --isolated --disable-pip-version-check install \\
    --no-index --no-deps --no-cache-dir --no-compile --target /tmp/package /tmp/*.whl
FROM {base}
COPY --from=wheel /tmp/package/ /app/.venv/lib/python3.11/site-packages/
"""
    )
    subprocess.run(
        ["docker", "build", "--pull=false", "--network=none", "-t", image, str(folder)],
        check=True,
    )
    try:
        yield image
    finally:
        subprocess.run(["docker", "image", "rm", image], check=True)


def configure(work: Path, image: str):
    with (work / "site.env").open("a") as out:
        out.write(SITE)
    with (work / "runtime.env").open("a") as out:
        out.write(
            "\nINGESTION_POLL_INTERVAL_S=3\nOUTBOX_DELIVERY_RECONCILE_INTERVAL_S=2\n"
        )
    (work / "sdk.yml").write_text(
        json.dumps({"services": {role: {"image": image} for role in ROLES}})
    )


def require(condition, reason):
    if not condition:
        raise RuntimeError("SDK production check failed: " + reason)


def check_roles(config, image):
    for role in ROLES:
        service = config["services"][role]
        env = service["environment"]
        require(
            service["image"] == image
            and env["APP_ENV"] == "production"
            and env["SOURCE_MODE"] == "adapter"
            and env["AUTO_INVESTIGATE_ENABLED"] == "true"
            and env["AUTO_RESPONSE_ENABLED"] == env["SIMULATION_ENABLED"] == "false",
            f"production configuration diverged for {role}",
        )


def check_adapter(invoke, check):
    analyst = "Cookie: session=fixture-reader"
    approver = "Authorization: Bearer fixture-approver"
    foreign = "Authorization: Bearer fixture-foreign"

    def sql(query):
        return invoke("exec", "-T", "postgres", "psql", "-U", "soc", "-Atc", query)

    def api(path, actor=analyst, payload=None, status=200):
        data = check(
            "/api/v1/" + path,
            status,
            actor,
            "Content-Type: application/json",
            body=None if payload is None else json.dumps(payload).encode(),
        )
        return json.loads(data) if status == 200 else None

    def wait_for(query, expected):
        deadline = time.monotonic() + 60
        while True:
            result = sql(query)
            if result == expected:
                return
            require(
                time.monotonic() < deadline,
                f"{query} returned {result!r}, expected {expected!r}",
            )
            time.sleep(1)

    wait_for("SELECT count(*) FROM security_event", "1")
    connectors = api("connectors")["items"]
    # 两个接入面并存，签发目录已配置，但本项目没有发送过审计数据。
    by_id = {item["connector_id"]: item for item in connectors}
    require(
        len(connectors) == 2
        and set(by_id) == {"lab-main", "trusted-audit:account_audit"}
        and by_id["lab-main"]["online"]
        and not by_id["trusted-audit:account_audit"]["online"]
        and not any(item["simulated"] for item in connectors),
        "installed connector and separate trusted audit channel",
    )
    require(not api("connectors", foreign)["items"], "connector tenant scope")
    events = api("events")["items"]
    require(
        len(events) == 1 and not api("events", foreign)["items"], "event tenant scope"
    )
    event = "events/" + events[0]["event_id"]
    operations = api(event + "/investigation-capability")["response_operations"]
    require(
        [o["operation_code"] for o in operations] == ["disable_account"],
        "operation scope",
    )
    require(
        sql(
            "SELECT count(*) FROM event_audit_log WHERE operator='AutoInvestigatePolicyService' "
            "AND reason='auto_investigate:skipped_price_unknown'"
        )
        == "1",
        "unknown price",
    )
    draft = event + "/action-drafts"
    fields = dict(
        request_id="manual-request-1",
        device_id="lab-main",
        operation_code="disable_account",
        target_type="account",
        target="acct",
        parameters={},
        reason="fixture",
        preview_only=True,
    )
    api(draft, analyst, fields | {"operation_code": "force_logout"}, 409)
    preview = api(draft, analyst, fields)["preview"]
    fields.update(preview_only=False, preview_hash=preview["preview_hash"])
    api(draft, analyst, fields | {"target": "other"}, 409)
    created = api(draft, analyst, fields)
    replay = api(draft, analyst, fields)
    action = created["action_id"]
    require(
        action
        and not created["idempotent"]
        and replay["idempotent"]
        and replay["action_id"] == action,
        "draft idempotency",
    )
    pending = api("approvals/pending", approver)["items"]
    require(
        len(pending) == 1
        and pending[0]["action_id"] == action
        and pending[0]["approval_id"]
        and not api("approvals/pending", foreign)["items"],
        "pending approvals",
    )
    vote = dict(
        approval_id=pending[0]["approval_id"], decision_id="vote-1", comment="verified"
    )
    path = f"actions/{action}/approve"
    api(path, analyst, vote, 403)
    api(path, approver, vote | {"approval_id": "previous-cycle"}, 409)
    require(
        sql("SELECT count(*) FROM disposition_outbox") == "0",
        "dispatched before approval",
    )
    for _ in range(2):
        response = api(path, approver, vote)
        require(
            response["action_id"] == action
            and response["decision_id"] == vote["decision_id"]
            and response["status"] == "approved",
            "approval projection",
        )
    wait_for(
        "SELECT a.status, j.status, j.raw_result->'effect_completion'->>'verified', "
        "o.delivery_status FROM action a JOIN action_execution_job j USING(action_id) "
        "JOIN disposition_outbox o USING(action_id)",
        "success|success|true|delivered",
    )
    wait_for(
        "SELECT count(*) FROM source_checkpoint WHERE connector_id='lab-main' AND row_version>1",
        "1",
    )
    require(
        sql(
            "SELECT (SELECT count(*) FROM security_event), (SELECT count(*) FROM action), "
            "(SELECT count(*) FROM disposition_outbox), (SELECT count(*) FROM investigation_intent), "
            "(SELECT count(*) FROM security_event WHERE status='closed')"
        )
        == "1|1|1|0|0",
        "duplicate ingestion, unapproved work or automatic closure",
    )
