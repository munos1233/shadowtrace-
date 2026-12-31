"""Start an isolated copy of the production stack and test its HTTP and audit paths."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# 只使用临时身份、密钥、数据卷及网络，所有 HTTP 请求均在独立项目内部发起。
OVERLAY = """
services:
  frontend:
    ports: !reset []
    volumes:
      - ./auth.crt:/etc/ssl/certs/ca-certificates.crt:ro
    depends_on:
      verifier:
        condition: service_healthy
  verifier:
    image: shadowtrace-core-frontend:${SOC_IMAGE_TAG:?}
    pull_policy: never
    volumes:
      - ./auth.crt:/tmp/auth.crt:ro
      - ./auth.key:/tmp/auth.key:ro
      - ./verifier.conf:/etc/nginx/conf.d/default.conf:ro
    networks: [egress]
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1/health"]
      interval: 2s
      timeout: 3s
      retries: 15
networks:
  proxy:
    internal: true
  egress:
    internal: true
"""
VERIFIER = """
server {
    listen 80;
    location = /health { return 200; }
}
server {
    listen 443 ssl;
    ssl_certificate /tmp/auth.crt;
    ssl_certificate_key /tmp/auth.key;
    location = /verify {
        if ($http_x_auth_subject != "") { return 403; }
        if ($http_authorization = "Bearer fixture-admin") {
            add_header X-Auth-Subject test;
            add_header X-Auth-Roles admin;
            add_header X-Auth-Tenant-Id lab;
            return 204;
        }
        if ($http_authorization = "Bearer fixture-approver") {
            add_header X-Auth-Subject approver;
            add_header X-Auth-Roles approver;
            add_header X-Auth-Tenant-Id lab;
            return 204;
        }
        if ($http_authorization = "Bearer fixture-foreign") {
            add_header X-Auth-Subject outsider;
            add_header X-Auth-Roles analyst;
            add_header X-Auth-Tenant-Id elsewhere;
            return 204;
        }
        if ($http_cookie = "session=fixture-reader") {
            add_header X-Auth-Subject reader;
            add_header X-Auth-Roles analyst;
            add_header X-Auth-Tenant-Id lab;
            return 204;
        }
        return 401;
    }
}
"""


def prepare(work: Path, tag: str, key: str) -> None:
    for path in (
        "docker-compose.production.yml",
        "docker-compose.audit.yml",
        "nginx.core.production.conf.template",
        "postgres/init-vector.sql",
    ):
        (work / path).parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / "infra" / path, work / path)
    runtime = (ROOT / "infra/runtime.production.env.example").read_text()
    (work / "runtime.env").write_text(
        re.sub(r"(?m)^((?:LLM|EMBEDDING)_API_KEY)=$", r"\1=fixture", runtime)
    )
    password = secrets.token_hex(16)
    subnet = f"10.{secrets.randbelow(255)}.{secrets.randbelow(255)}"
    (work / "site.env").write_text(
        f"""SOC_IMAGE_TAG={tag}
SOC_POSTGRES_PASSWORD={password}
SOC_DATABASE_URL=postgresql+asyncpg://soc:{password}@postgres:5432/soc
SOC_AUTH_VERIFY_URL=https://verifier/verify
SOC_AUTH_SERVER_NAME=verifier
SOC_PUBLIC_ORIGIN=https://soc.example.test
SOC_RUNTIME_ENV=./runtime.env
SOC_AUDIT_DIRECTORY=./audit
SOC_PROXY_SUBNET={subnet}.0/27
SOC_PROXY_IP={subnet}.10
"""
    )
    (work / "verifier.conf").write_text(VERIFIER)
    (work / "test.yml").write_text(OVERLAY)
    (work / "audit").mkdir(mode=0o755)
    registry = work / "audit/issuers.json"
    registry.write_text(
        json.dumps(
            {
                "erp": {
                    "tenant_id": "lab",
                    "devices": ["device1"],
                    "products": ["account_audit"],
                    "key_hex": key,
                }
            }
        )
    )
    registry.parent.chmod(0o755)
    registry.chmod(0o644)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=verifier",
            "-keyout",
            "auth.key",
            "-out",
            "auth.crt",
        ],
        cwd=work,
        check=True,
        stderr=subprocess.PIPE,
    )


def run(work: Path, tag: str, adapter_image: str | None = None) -> None:
    project = "core-smoke-" + secrets.token_hex(10)
    key = secrets.token_hex(32)
    prepare(work, tag, key)
    env = {
        k: v for k, v in os.environ.items() if not k.startswith(("SOC_", "COMPOSE_"))
    }
    base = [
        "docker",
        "compose",
        "-p",
        project,
        "--env-file",
        "site.env",
        "-f",
        "docker-compose.production.yml",
        "-f",
        "docker-compose.audit.yml",
    ]

    if adapter_image:
        import check_production_adapter as sdk_check

        sdk_check.configure(work, adapter_image)
        base.extend(["-f", "sdk.yml"])

    def invoke(*args: str, body: bytes | None = None, overlay: bool = True) -> str:
        return (
            subprocess.run(
                [*base, *(["-f", "test.yml"] if overlay else []), *args],
                cwd=work,
                env=env,
                input=body,
                stdout=subprocess.PIPE,
                check=True,
                timeout=300,
            )
            .stdout.decode()
            .strip()
        )

    def check(
        path: str, expected: int, *headers: str, body: bytes | None = None
    ) -> str:
        args = [
            "exec",
            "-T",
            "frontend",
            "curl",
            "-sS",
            "--max-time",
            "20",
            "-w",
            "\\n%{http_code}",
        ]
        for header in headers:
            args += ["-H", header]
        if body is not None:
            args += ["--data-binary", "@-"]
        data, _, status = invoke(
            *args, "http://127.0.0.1" + path, body=body
        ).rpartition("\n")
        if status != str(expected):
            raise RuntimeError(f"{path} expected HTTP {expected}, got {status}")
        return data

    # 先验证未经覆盖的服务定义，再确认临时栈无对外端口及外部网络。
    invoke("config", "--quiet", overlay=False)
    config = json.loads(invoke("config", "--format", "json"))
    if (
        config["name"] != project
        or any(svc.get("ports") for svc in config["services"].values())
        or any(not net.get("internal") for net in config["networks"].values())
        or any(
            not vol["name"].startswith(project + "_")
            for vol in config["volumes"].values()
        )
    ):
        raise RuntimeError("production smoke project isolation failed")
    if adapter_image:
        sdk_check.check_roles(config, adapter_image)
    print(f"SOC_PRODUCTION_PROJECT={project}", flush=True)
    try:
        invoke(
            "up",
            "-d",
            "--pull",
            "never",
            "--no-build",
            "--wait",
            "--wait-timeout",
            "200",
        )
        check("/health", 200)
        check(
            "/api/v1/ops/correlation",
            401,
            "X-Auth-Subject: forged",
            "X-Auth-Roles: admin",
        )
        check(
            "/api/v1/ops/correlation",
            403,
            "Cookie: session=fixture-reader",
            "X-Auth-Roles: admin",
        )
        check("/api/v1/ops/correlation", 200, "Authorization: Bearer fixture-admin")
        check("/socket.io/?transport=polling&EIO=4", 401)
        check(
            "/socket.io/?transport=polling&EIO=4", 200, "Cookie: session=fixture-reader"
        )
        if adapter_image:
            sdk_check.check_adapter(invoke, check)
            return
        route = "/api/v1/ingestion/trusted-audit"
        body = json.dumps(
            {
                "tenant_id": "lab",
                "device": "device1",
                "account": "alice",
                "object_id": "first",
                "session_id": "s1",
                "product": "account_audit",
                "version": 1,
                "action": "login",
                "result": "success",
                "occurred_at": datetime.now(UTC).isoformat(),
            }
        ).encode()
        stamp = int(time.time())
        headers = ["X-Audit-Issuer: erp", f"X-Audit-Time: {stamp}"]
        message = f"POST {route}\nv1\nerp\n{stamp}\n".encode() + body
        signed = hmac.digest(bytes.fromhex(key), message, "sha256").hex()
        check(route, 401, *headers, body=body)
        headers.append("X-Audit-Signature: " + signed)
        ack = json.loads(check(route, 202, *headers, body=body))
        replay = json.loads(check(route, 202, *headers, body=body))
        if (
            ack["duplicate"] is not False
            or ack["version"] != 1
            or replay != {**ack, "duplicate": True}
        ):
            raise RuntimeError("audit replay mismatch")
        sql = "SELECT count(*) FROM behavior_observation WHERE source_product='account_audit'"
        if invoke("exec", "-T", "postgres", "psql", "-U", "soc", "-Atc", sql) != "1":
            raise RuntimeError("signed record was not projected exactly once")
        queues = invoke(
            "exec",
            "-T",
            "worker",
            "python",
            "-m",
            "celery",
            "-A",
            "app.core.celery_app",
            "inspect",
            "active_queues",
            "--json",
        )
        active = {
            item["name"] for entries in json.loads(queues).values() for item in entries
        }
        if not {"ingestion", "investigation"} <= active:
            raise RuntimeError("production worker missing queues")
        if "beat" not in invoke("ps", "--status", "running", "--services").splitlines():
            raise RuntimeError("beat is not running")
    except Exception:
        invoke("ps", "-a")
        print(
            invoke("logs", "--tail", "20", "migrate", "backend", "worker", "frontend")
        )
        raise
    finally:
        invoke("down", "--volumes", "--timeout", "5")
    print(
        "SOC_PRODUCTION_OK migration auth socketio signed_audit replay projection queues beat"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("--adapter", action="store_true")
    args = parser.parse_args()
    tag = args.tag
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", tag):
        parser.error("invalid local image tag")
    with tempfile.TemporaryDirectory(prefix="core-smoke-") as folder:
        work = Path(folder).resolve()
        if args.adapter:
            from check_production_adapter import installed_image

            with installed_image(work, tag) as image:
                run(work, tag, image)
            print(
                "SOC_PRODUCTION_SDK_OK poll admission scope draft approval replay delivery readback"
            )
        else:
            run(work, tag)
