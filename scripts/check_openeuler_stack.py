"""在全新项目、卷、回环端口和临时身份上验收 openEuler 生产 Compose。"""

from __future__ import annotations

import importlib
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE = os.getenv("SOC_CONTAINER_ENGINE", "docker")
IMAGES = ("backend", "postgres", "redis", "frontend")
TASKS = ("worker", "ingestion-worker", "beat", "migrate")


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise RuntimeError(reason)


def port() -> str:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return str(listener.getsockname()[1])


def inputs(tmp: Path, tag: str) -> dict[str, str]:
    openssl = os.getenv("EDR_OPENSSL_CLI", "openssl")
    tls = tmp / "tls"
    tls.mkdir()

    # 站点证书不参与测试。客户端私钥不挂载进服务容器。
    def cert(*args: str) -> None:
        subprocess.run(
            [openssl, *args], cwd=tmp, check=True, timeout=30, capture_output=True
        )

    key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes")
    cert(
        "req",
        "-x509",
        *key,
        "-days",
        "1",
        "-subj",
        "/CN=OE test CA",
        "-keyout",
        "ca.key",
        "-out",
        "tls/ca.pem",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
    )
    for role, path in (("server", "tls/server"), ("client", "client")):
        cert(
            "req",
            "-new",
            *key,
            "-subj",
            f"/CN={role}",
            "-keyout",
            f"{path}.key",
            "-out",
            "request.csr",
        )
        (tmp / "ext").write_text(
            "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=" + role + "Auth\n"
        )
        cert(
            "x509",
            "-req",
            "-in",
            "request.csr",
            "-CA",
            "tls/ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            "ext",
            "-out",
            f"{path}.pem",
        )
    # 临时目录由宿主账户私有。容器仅挂载下列一次性文件。
    (tls / "server.key").chmod(0o644)
    tls.chmod(0o755)
    device = "oe-accept"
    (tmp / "devices").write_text(json.dumps({device: secrets.token_hex(32)}))
    (tmp / "access").write_text(
        json.dumps(
            {
                "tenant_id": "oe-test",
                "devices": [device],
                "subjects": {"reviewer": {"read": [device]}},
            }
        )
    )
    for f in (tmp / "access", tmp / "devices", tls / "ca.pem", tls / "server.pem"):
        f.chmod(0o644)
    (tmp / "runtime").write_text(
        "LLM_MODE=openai_compatible\nLLM_API_BASE_URL=https://127.0.0.1:1/v1\n"
        "EMBEDDING_MODE=remote\nEMBEDDING_MODEL_ID=oe-test\nEMBEDDING_RELEASE_ID=oe-test\n"
        "EMBEDDING_API_BASE_URL=https://127.0.0.1:1\n"
    )
    pw = secrets.token_hex(24)
    subnet = f"10.228.{secrets.randbelow(250)}"
    # 丢弃宿主站点配置，禁止意外读取宿主 .env 文件。
    env = {
        k: v for k, v in os.environ.items() if not k.startswith(("SOC_", "COMPOSE_"))
    }
    env.update(
        SOC_IMAGE_TAG=tag,
        SOC_PROXY_IP=subnet + ".10",
        SOC_PROXY_SUBNET=subnet + ".0/24",
        SOC_RUNTIME_ENV=str(tmp / "runtime"),
        SOC_ACCESS_POLICY=str(tmp / "access"),
        SOC_DEVICE_REGISTRY=str(tmp / "devices"),
        SOC_TLS_DIRECTORY=str(tls),
        SOC_TLS_MODE="mtls",
        SOC_TLS_CLIENT_CA="/run/probe/tls/ca.pem",
        SOC_PROBE_BIND="127.0.0.1",
        SOC_PROBE_PORT=port(),
        SOC_WEB_PORT=port(),
        SOC_POSTGRES_PASSWORD=pw,
        SOC_DATABASE_URL=f"postgresql+asyncpg://soc:{pw}@postgres:5432/soc",
        SOC_PROBE_TOKEN=secrets.token_hex(36),
        SOC_REDIS_PASSWORD=secrets.token_hex(32),
        SOC_AUTH_VERIFY_URL="https://127.0.0.1:1/identity",
        SOC_AUTH_SERVER_NAME="identity.invalid",
        SOC_PUBLIC_ORIGIN="https://oe.invalid",
        COMPOSE_DISABLE_ENV_FILE="true",
    )
    return env


def check_network(tmp: Path, env: dict[str, str]) -> None:
    http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = "http://127.0.0.1:" + env["SOC_WEB_PORT"]
    with http.open(url + "/api/v1/ready", timeout=8) as r:
        require(json.load(r) == {"status": "ok"}, "not ready")
    try:
        http.open(url + "/api/v1/connectors", timeout=8)
    except urllib.error.HTTPError as error:
        require(error.code in (401, 403, 500, 502, 503), "unexpected auth response")
    else:
        raise RuntimeError("protected API returned success with no identity provider")
    ctx = ssl.create_default_context(cafile=str(tmp / "tls/ca.pem"))
    addr = ("127.0.0.1", int(env["SOC_PROBE_PORT"]))

    def hello(send_sample: bool = False) -> bytes:
        with (
            socket.create_connection(addr, timeout=6) as sock,
            ctx.wrap_socket(sock, server_hostname="127.0.0.1") as stream,
            stream.makefile("rb") as response,
        ):
            ready = response.readline(512)
            if send_sample:
                # 同一投递先实时发送，再按磁盘补传协议重放。只使用当前临时租户。
                fleet = importlib.import_module("loadtest_ohos_fleet")
                boot = str(uuid.uuid4())
                secret = json.loads((tmp / "devices").read_text())["oe-accept"]
                token = env["SOC_PROBE_TOKEN"]
                sample = fleet.workload(
                    "oe-accept", "oe-" + boot, boot, fleet.now_ms()
                )["baseline"]
                hb = fleet.heartbeat("oe-accept", boot, fleet.now_ms())
                stream.sendall(fleet.wire(fleet.sign_frame(hb, token, secret)))
                for replay in (False, True):
                    stream.sendall(
                        fleet.wire(fleet.sign_frame(sample, token, secret), replay)
                    )
                    ack = json.loads(response.readline(4096))
                    require(
                        ack["msgType"] == "UPLINK_ACK"
                        and ack["deliveryId"] == sample["deliveryId"]
                        and ack["status"] == "committed",
                        "missing committed ACK",
                    )
            return ready

    try:
        require(not hello(), "accepted a client without mTLS identity")
    except (ssl.SSLError, ConnectionResetError):
        pass
    ctx.load_cert_chain(tmp / "client.pem", tmp / "client.key")
    require(
        json.loads(hello(send_sample=True)) == {"msgType": "TLS_READY", "mutual": 1},
        "mTLS unavailable",
    )


def main() -> None:
    project = "oecheck-" + secrets.token_hex(6)
    tag = os.environ["SOC_IMAGE_TAG"]
    with tempfile.TemporaryDirectory(prefix=project) as name:
        tmp = Path(name).resolve()
        env = inputs(tmp, tag)
        # SELinux 的 :Z 仅作用于测试目录副本。
        site = tmp / "infra"
        site.mkdir()
        for filename in (
            "docker-compose.production.yml",
            "docker-compose.openeuler.override.yml",
            "nginx.probe.production.conf.template",
            "postgres/init-vector.sql",
        ):
            target = site / filename
            target.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / "infra" / filename, target)
        cmd = [
            ENGINE,
            "compose",
            "--env-file",
            "/dev/null",
            "-p",
            project,
            "-f",
            "docker-compose.production.yml",
            "-f",
            "docker-compose.openeuler.override.yml",
        ]

        def compose(*args: str) -> str:
            return subprocess.run(
                [*cmd, *args],
                cwd=site,
                env=env,
                stdout=subprocess.PIPE,
                check=True,
                timeout=250,
                text=True,
            ).stdout.strip()

        def execute(service: str, *args: str) -> str:
            return compose("exec", "-T", service, *args)

        cfg = json.loads(compose("config", "--format", "json"))
        require(cfg["name"] == project, "unexpected project name")
        for name in (*IMAGES, *TASKS):
            service = cfg["services"][name]
            kind = "backend" if name in TASKS else name
            require(service["image"] == f"shadowtrace-oe-{kind}:{tag}", "wrong image")
            if name not in ("backend", "frontend"):
                require(not service.get("ports"), "internal port published")
        try:
            compose(
                "up", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "200"
            )
            check_network(tmp, env)
            rendered = execute("frontend", "cat", "/etc/nginx/conf.d/default.conf")
            require(
                "$http_upgrade" in rendered
                and "$uri" in rendered
                and "SOC_AUTH_" not in rendered,
                "template variables",
            )
            require(execute("backend", "id", "-u") == "10001", "unexpected runtime uid")
            require(execute("redis", "redis-cli", "ping") == "PONG", "Redis ping")
            require(
                "NOAUTH"
                in execute("redis", "env", "-u", "REDISCLI_AUTH", "redis-cli", "ping"),
                "anonymous Redis connection",
            )

            def sql(statement: str) -> str:
                return execute(
                    "postgres",
                    "psql",
                    "-U",
                    "postgres",
                    "-d",
                    "soc",
                    "-XAt",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-c",
                    statement,
                )

            head = (ROOT / "backend/migrations/release-head").read_text().strip()
            require(
                sql("SELECT version_num FROM alembic_version") == head, "migration head"
            )
            require(
                sql("SELECT rolsuper FROM pg_roles WHERE rolname='soc'") == "f",
                "privileged application role",
            )
            require(
                sql("SELECT '[1,2]'::vector <-> '[4,6]'::vector") == "5", "pgvector"
            )
            require(
                sql(
                    "SELECT count(*) FROM source_object WHERE connector_id='oe-accept' AND source_object_id LIKE '%-baseline'"
                )
                == "1",
                "duplicate telemetry",
            )
            execute(
                "backend",
                "python",
                "-c",
                (
                    "from app.core.celery_app import celery_app; "
                    "q=celery_app.control.inspect(timeout=5).active_queues() or {}; "
                    "names={entry['name'] for queues in q.values() for entry in queues}; "
                    "raise SystemExit(0 if {'ingestion','investigation'} <= names else 1)"
                ),
            )
            sql("CREATE TABLE oe_restart(id int); INSERT INTO oe_restart VALUES (1)")
            execute("redis", "redis-cli", "set", "oe-test", "persisted")
            compose("restart", "redis", "postgres")
            execute(
                "postgres",
                "sh",
                "-ec",
                "for n in $(seq 30); do pg_isready -h 127.0.0.1 -U soc -d soc && exit 0; sleep 1; done; exit 1",
            )
            execute(
                "frontend",
                "curl",
                "--retry",
                "10",
                "--retry-all-errors",
                "--retry-delay",
                "1",
                "-fsS",
                "http://127.0.0.1/api/v1/ready",
            )
            require(sql("SELECT id FROM oe_restart") == "1", "database did not persist")
            require(
                execute("redis", "redis-cli", "get", "oe-test") == "persisted",
                "AOF restart",
            )
            check_network(tmp, env)
            require(
                len(compose("ps", "--services", "--status", "running").splitlines())
                == 7,
                "worker lifecycle",
            )
            print(
                "SOC_OE_STACK_PASS",
                head,
                "mTLS HMAC replay celery nginx auth pgvector redis restart",
            )
        except Exception:
            print(compose("logs", "--tail=12", "--no-color"))
            raise
        finally:
            compose("down", "--volumes", "--timeout", "5")


if __name__ == "__main__":
    main()
