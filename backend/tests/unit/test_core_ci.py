"""Core 发行门禁必须实际执行，并明确拒绝缺少依赖、空跑及漏测。"""

from __future__ import annotations

import importlib
import json
import runpy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
GATE = runpy.run_path(str(ROOT / "scripts/check_core_ci.py"))


def test_ci_workflows_have_real_entrypoints() -> None:
    assert GATE["check_workflows"](ROOT) > 0


@pytest.mark.parametrize(
    "command",
    [
        "pytest tests/test_contracts/test_drift.py -q",
        "pytest tests/non_existent/",
        "pytest tests/unit/test_release_migration.py::test_deleted",
    ],
)
def test_stale_paths_fail_before_tests(command: str) -> None:
    with pytest.raises(ValueError):
        GATE["check_paths"](ROOT, ROOT / "backend", command)


def test_relative_test_path_cannot_be_resolved_against_wrong_directory() -> None:
    with pytest.raises(ValueError):
        GATE["check_paths"](ROOT, ROOT, "pytest tests/unit/test_release_migration.py")


@pytest.mark.parametrize(
    "body", ["", "<testcase><skipped/></testcase>", "<testcase><failure/></testcase>"]
)
def test_empty_or_skipped_gate_is_not_green(tmp_path: Path, body: str) -> None:
    report = tmp_path / "junit.xml"
    report.write_text(f"<testsuite>{body}</testsuite>")
    with pytest.raises(ValueError):
        GATE["check_junit"](report)


@pytest.mark.parametrize(
    "module",
    [
        "app.evaluation.fixture_loader",
        "app.evaluation.detection.fixture_loader",
        "app.evaluation.detection.fixture_seeder",
        "app.evaluation.detection.production_bootstrap",
        "scripts.run_evaluation",
        "scripts.run_detection_evaluation",
        "scripts.run_detection_production_comparison",
        "scripts.bootstrap_detection_production_promotions",
    ],
)
def test_evaluation_entrypoint_dependency_closure(module: str) -> None:
    assert importlib.import_module(module)


def test_bad_fixture_must_be_rejected_even_in_observe_mode(tmp_path: Path) -> None:
    baseline = ROOT / "data/evaluation/detection_shadow_v1_fail_closed/baseline_artifact.json"
    GATE["check_fail_closed"](baseline)
    data = json.loads(baseline.read_text(encoding="utf-8"))
    data["gate"]["verdict"] = "pass"
    changed = tmp_path / "changed.json"
    changed.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        GATE["check_fail_closed"](changed)


@pytest.mark.parametrize(
    "module",
    [
        "scripts.run_evaluation",
        "scripts.run_detection_evaluation",
        "scripts.run_detection_production_comparison",
        "scripts.bootstrap_detection_production_promotions",
    ],
)
def test_evaluation_cli_rejects_site_database_before_io(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], module: str
) -> None:
    import sys

    command = importlib.import_module(module)
    url = "postgresql+asyncpg://test:hidden-test-value@127.0.0.1:55432/shadowtrace"
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setattr(sys, "argv", [module, "--database-url", url])
    with pytest.raises(SystemExit) as error:
        command.main()
    assert error.value.code == 2
    report = capsys.readouterr().err
    assert "shadowtrace_ci" in report
    assert "hidden-test-value" not in report


def test_evaluation_target_names_ports_and_query_overrides() -> None:
    from argparse import ArgumentTypeError

    from scripts.evaluation_targets import evaluation_database_url, evaluation_redis_url

    url = "postgresql+asyncpg://test@127.0.0.1:55432/shadowtrace_ci"
    assert evaluation_database_url(url) == url
    for invalid in (
        url.replace("55432", "5432"),
        url.replace("127.0.0.1", "remote.invalid"),
        url + "?database=shadowtrace",
        url + "?host=remote.invalid",
        url.replace("55432", "invalid"),
    ):
        with pytest.raises(ArgumentTypeError):
            evaluation_database_url(invalid)
    redis = "redis://127.0.0.1:56379/0"
    assert evaluation_redis_url(redis) == redis
    for invalid in (redis.replace("56379", "6379"), redis + "?db=1"):
        with pytest.raises(ArgumentTypeError):
            evaluation_redis_url(invalid)


def test_fixture_must_not_reuse_application_database() -> None:
    from tests.unit.core_db_fixtures import validate_test_database_url

    url = "postgresql+asyncpg://test@127.0.0.1:55432/ci_test"
    assert validate_test_database_url(url) == url
    with pytest.raises(pytest.fail.Exception):
        validate_test_database_url(url.replace("ci_test", "shadowtrace"))
