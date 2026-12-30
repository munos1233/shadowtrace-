"""Unit tests for single-worker OHOS probe startup guard and container defaults."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from app.main import _detect_configured_workers, _lifespan, _validate_ohos_probe_worker_count

REPO_ROOT = Path(__file__).resolve().parents[3]


def _settings(*, enabled: bool = True, port: int = 9527) -> SimpleNamespace:
    return SimpleNamespace(ohos_probe_enabled=enabled, ohos_probe_bind_port=port)


def test_detect_configured_workers_reads_env_and_cli() -> None:
    assert _detect_configured_workers(env={}, argv=["uvicorn", "app.main:socket_app"]) == []
    assert _detect_configured_workers(
        env={"UVICORN_WORKERS": "1", "WEB_CONCURRENCY": "1"},
        argv=["uvicorn", "app.main:socket_app", "--workers", "1"],
    ) == [("UVICORN_WORKERS", 1), ("WEB_CONCURRENCY", 1), ("argv:--workers", 1)]
    assert _detect_configured_workers(
        env={},
        argv=["uvicorn", "app.main:socket_app", "--workers=2", "-w", "3", "-w=4"],
    ) == [("argv:--workers", 2), ("argv:-w", 3), ("argv:-w", 4)]


def test_single_worker_guard_allows_single_or_disabled() -> None:
    assert _validate_ohos_probe_worker_count(_settings(enabled=True), env={}, argv=[]) == 1
    assert (
        _validate_ohos_probe_worker_count(
            _settings(enabled=True),
            env={"UVICORN_WORKERS": "1", "WEB_CONCURRENCY": "1"},
            argv=["uvicorn", "--workers", "1"],
        )
        == 1
    )
    # Multi-worker HTTP API replicas remain permitted when embedded probe listener is off.
    assert (
        _validate_ohos_probe_worker_count(
            _settings(enabled=False),
            env={"UVICORN_WORKERS": "4", "WEB_CONCURRENCY": "4"},
            argv=["uvicorn", "--workers", "4"],
        )
        == 1
    )


@pytest.mark.parametrize(
    ("env", "argv", "expected_fragment"),
    [
        ({"UVICORN_WORKERS": "2"}, [], "UVICORN_WORKERS=2"),
        ({"WEB_CONCURRENCY": "3"}, [], "WEB_CONCURRENCY=3"),
        ({}, ["uvicorn", "app.main:socket_app", "--workers", "2"], "argv:--workers=2"),
        ({}, ["uvicorn", "app.main:socket_app", "--workers=4"], "argv:--workers=4"),
        ({}, ["gunicorn", "-w", "2", "app.main:socket_app"], "argv:-w=2"),
        ({"UVICORN_WORKERS": "0"}, [], "must be >= 1"),
        ({"UVICORN_WORKERS": "abc"}, [], "positive integer"),
    ],
)
def test_single_worker_guard_rejects_multi_worker_or_invalid_values(
    env: dict[str, str],
    argv: list[str],
    expected_fragment: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    with pytest.raises(RuntimeError, match=expected_fragment):
        _validate_ohos_probe_worker_count(_settings(enabled=True), env=env, argv=argv)
    if expected_fragment.startswith(("UVICORN_WORKERS=", "WEB_CONCURRENCY=", "argv:")):
        assert any("OHOS_PROBE_ENABLED=true" in rec.message for rec in caplog.records)


@pytest.mark.asyncio
async def test_lifespan_refuses_startup_with_multi_worker_when_probe_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app import main as main_module
    from app.core.config import get_settings

    monkeypatch.setenv("OHOS_PROBE_ENABLED", "true")
    monkeypatch.setenv("UVICORN_WORKERS", "2")
    get_settings.cache_clear()
    try:
        with pytest.raises(RuntimeError, match="UVICORN_WORKERS=2"):
            async with _lifespan(main_module.app):
                pass
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize("dockerfile_rel", ["backend/Dockerfile", "backend/Dockerfile.openeuler"])
def test_dockerfiles_default_to_single_worker(dockerfile_rel: str) -> None:
    text = (REPO_ROOT / dockerfile_rel).read_text(encoding="utf-8")
    assert "UVICORN_WORKERS=1" in text
    assert '${UVICORN_WORKERS:-1}' in text
    assert '"--workers", "2"' not in text
    assert "--workers 2" not in text


def test_openeuler_dockerfile_and_compose_override_contract() -> None:
    dockerfile_text = (REPO_ROOT / "backend" / "Dockerfile.openeuler").read_text(encoding="utf-8")
    assert "FROM openeuler/openeuler:24.03-lts" in dockerfile_text
    assert "dnf install" in dockerfile_text
    assert "uv sync --frozen --no-dev" in dockerfile_text

    override_path = REPO_ROOT / "infra" / "docker-compose.openeuler.override.yml"
    raw = override_path.read_text(encoding="utf-8")
    assert ":ro,Z" in raw

    # Strip Docker Compose !override tag for standard YAML safe_load check.
    sanitized = raw.replace("!override", "")
    parsed = yaml.safe_load(sanitized)
    services = parsed["services"]
    assert services["backend"]["build"]["dockerfile"] == "backend/Dockerfile.openeuler"
    assert any(
        isinstance(vol, str) and vol.endswith(":ro,Z")
        for vol in services["postgres"]["volumes"]
    )
