"""守住 openEuler 生产镜像、授权挂载和启动入口的边界。"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
INFRA = ROOT / "infra"
OE = INFRA / "openeuler"


@pytest.mark.parametrize(
    "path",
    [
        ROOT / "backend/Dockerfile.openeuler",
        ROOT / "frontend/Dockerfile.openeuler",
        OE / "redis.Dockerfile",
        OE / "postgres.Dockerfile",
    ],
)
def test_release_images_use_open_euler(path: Path) -> None:
    text = path.read_text()
    stages = re.findall(r"^FROM (\S+)", text, flags=re.M)
    image = r"openeuler/openeuler:24\.03-lts@sha256:[0-9a-f]{64}"
    assert re.fullmatch(image, stages[0])
    assert all(
        re.fullmatch(image, stage) or stage in {"runtime", "tooling", "scratch"} for stage in stages
    )
    assert stages[-1] in {stages[0], "runtime"}
    assert "dnf install" in text and "--nogpgcheck" not in text and "sslverify=0" not in text


def test_shared_and_private_paths_and_queues() -> None:
    base = yaml.safe_load((INFRA / "docker-compose.production.yml").read_text())["services"]
    overlay = yaml.safe_load((INFRA / "docker-compose.openeuler.override.yml").read_text())
    assert overlay["name"] != "ohos-probe-soc"
    services = overlay["services"]
    assert services.keys() == base.keys()
    assert not any("ports" in settings for settings in services.values())
    for name in ("backend", "migrate", "worker", "ingestion-worker", "beat"):
        service = services[name]
        assert service["image"] == services["backend"]["image"]
        assert any(v.endswith("/run/probe/access.json:ro,z") for v in service["volumes"])
        assert service["environment"]["OHOS_PROBE_ENABLED"] == (
            "true" if name == "backend" else "false"
        )
        assert "SOC_REDIS_PASSWORD:?" in service["environment"]["CELERY_BROKER_URL"]
    for path in ("devices.json", "tls"):
        assert any(v.endswith(f"/run/probe/{path}:ro,Z") for v in services["backend"]["volumes"])
    assert "postgres_data:/var/lib/postgresql/data" in services["postgres"]["volumes"]
    assert "127.0.0.1:" in base["frontend"]["ports"][0]
    assert not base["postgres"].get("ports") and not base["redis"].get("ports")


@pytest.mark.parametrize(
    ("url", "name"),
    [
        ("http://id.example/test", "id.example"),
        ("https://id.example/test", ""),
        ("https://id.example/test", "bad name"),
        ("https://id.example/test\n", "id.example"),
    ],
)
def test_frontend_rejects_invalid_identity_settings(url: str, name: str) -> None:
    result = subprocess.run(
        ["sh", str(ROOT / "frontend/openeuler/entrypoint.sh"), "true"],
        env={"PATH": os.environ["PATH"], "SOC_AUTH_VERIFY_URL": url, "SOC_AUTH_SERVER_NAME": name},
        capture_output=True,
        timeout=3,
    )
    assert result.returncode in (1, 2, 64)
    assert b"envsubst:" not in result.stderr and b"/etc/nginx" not in result.stderr


def test_redis_refuses_invalid_password_before_start() -> None:
    for password in ("", "short", "long but contains whitespace" * 2):
        result = subprocess.run(
            ["sh", str(OE / "redis-entrypoint.sh"), "redis-server"],
            env={"REDISCLI_AUTH": password},
            capture_output=True,
            timeout=3,
        )
        assert result.returncode in (1, 2, 64)


def test_compile_inputs_and_runtime_data_are_separate() -> None:
    pg = (OE / "postgres.Dockerfile").read_text()
    assert "postgresql-16." in pg and pg.count("sha256sum -c -") == 2
    assert "USER postgres" in pg and 'OPTFLAGS=""' in pg
    assert not any(name in pg.split("FROM ")[-1] for name in (" gcc ", " make "))
    backend = (ROOT / "backend/Dockerfile.openeuler").read_text()
    assert "--require-hashes" in backend and "--offline --no-index" in backend
    assert "COPY --from=builder /app /app" in backend
    assert "uv:latest" not in backend
    assert " openssl " in backend and "openssl version" in backend
