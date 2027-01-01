"""在提交前校验 Core 的 CI 入口、回归报告及故障样本。"""

from __future__ import annotations

import argparse
import ast
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
TEST_PATH = re.compile(r"(?<![\w./-])(?:\./)?((?:backend/)?tests/[\w./-]+)(?:::(\w+(?:::\w+)*))?")


def check_paths(root: Path, cwd: Path, command: str) -> int:
    count = 0
    for match in TEST_PATH.finditer(command):
        relative, node = match.groups()
        path = (cwd / relative).resolve()
        if not path.is_relative_to((root / "backend/tests").resolve()):
            raise ValueError(f"测试路径与工作目录不匹配 {cwd} {relative}")
        if path.is_dir() and any(path.rglob("test_*.py")) and not node:
            count += 1
            continue
        if not path.is_file() or not path.match("test_*.py"):
            raise ValueError(f"测试入口不存在或未包含测试 {relative}")
        body = ast.parse(path.read_text(encoding="utf-8")).body
        for name in node.split("::") if node else ():
            target = next((item for item in body if getattr(item, "name", None) == name), None)
            if not isinstance(target, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                raise ValueError(f"测试节点不存在 {relative}::{node}")
            body = target.body
        count += 1
    return count


def check_workflows(root: Path = ROOT) -> int:
    path = root / ".github/workflows"
    checks = 0
    main = {}
    for workflow in sorted(path.glob("*.y*ml")):
        data = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        if workflow.name == "ci.yml":
            main = data["jobs"]
        for job in data["jobs"].values():
            default = job.get("defaults", {}).get("run", {}).get("working-directory", ".")
            for step in job.get("steps", []):
                command = step.get("run", "")
                if "pytest" in command:
                    cwd = root / step.get("working-directory", default)
                    checks += check_paths(root, cwd, command)
    makefile = (root / "Makefile").read_text(encoding="utf-8")
    for recipe in makefile.replace("\\\n", " ").splitlines():
        if recipe.startswith("\t") and "pytest" in recipe:
            checks += check_paths(root, root / "backend", recipe)
    gates = {
        "contract-drift": (
            "check_contract_drift.py",
            "check_migration_revisions.py",
            "release_baseline.py --verify-head",
            "check_core_ci.py",
            "test_dynamic_eval_approve.py",
            "release_migration --check",
        ),
        "backend-lint": ("ruff check app tests", "ruff format --check app tests", "mypy app"),
        "backend-closure-gates": (
            "test_response_tools.py",
            "test_rollback_tools.py",
            "test_verify_tools.py",
            "test_workflow_graph.py",
            "test_writeback_recovery.py",
            "test_core_release.py",
            "test_execution_recovery.py",
            "test_demo_seed.py",
            "test_adapter_sdk.py",
            "test_auto_admission.py",
            "test_production_adapter.py",
            "test_sdk_correlation.py",
            "test_sdk_outbound.py",
            "test_platform_identity.py",
            "--junit junit-closure.xml",
        ),
        "backend-system-test": ("tests/test_tasks", "test_graph_resume.py"),
        "backend-regression-test": (
            "test_cross_session_regression.py",
            "test_business_audit_export.py",
            "test_correlation_release_b3.py",
            "test_correlation_history.py",
            "test_correlation_fairness.py",
            "test_correlation_disconnect.py",
            "test_site_model_recovery.py",
            "test_site_receipt_recovery.py",
            "test_sqlite_audit_site.py",
            "test_core_endurance.py",
            "test_sequence_metering.py",
            "test_sequence_selection.py",
        ),
        "backend-test": ("release_migration --upgrade", "pytest tests -o addopts=", "--junit "),
        "backend-test-gates": ("--fail-under=75", "SHADOWTRACE_TEST_SHUFFLE_SEED"),
        "backend-evaluation": (
            "scripts.run_evaluation",
            "scripts.run_detection_evaluation",
            "--compare-baseline",
            "--fail-closed",
        ),
        "frontend-build": (
            "pnpm lint",
            "pnpm typecheck",
            "pnpm test",
            "pnpm build",
            "pnpm run verify:production-build",
        ),
        "docker-build": (
            "bash scripts/check_release_image.sh --build",
            "--seed-dirty",
            "backend/tests/soak/run.py --profile smoke",
            "grep '^SOC_ENDURANCE_PASS '",
        ),
        "frontend-e2e": ("playwright install", "pnpm test:e2e"),
    }
    for job_id, required in gates.items():
        job = main.get(job_id, {})
        if not job or job.get("continue-on-error") or job.get("if"):
            raise ValueError(f"必要作业丢失或允许跳过 {job_id}")
        commands = "\n".join(
            step.get("run", "")
            for step in job["steps"]
            if not step.get("continue-on-error")
            and step.get("if") in {None, "success() || failure()"}
        )
        for gate in required:
            if gate == "SHADOWTRACE_TEST_SHUFFLE_SEED":
                if any(gate in step.get("env", {}) for step in job["steps"]):
                    continue
            if not any(
                gate in line and "||" not in line and not line.lstrip().startswith("#")
                for line in commands.splitlines()
            ):
                raise ValueError(f"必要检查未执行 {job_id} {gate}")
    return checks


def check_junit(path: Path) -> int:
    cases = ET.parse(path).findall(".//testcase")
    if not cases:
        raise ValueError("测试结果为空")
    for case in cases:
        if any(case.find(node) is not None for node in ("skipped", "error", "failure")):
            raise ValueError(f"禁止跳过或忽略失败 {case.get('classname')}::{case.get('name')}")
    return len(cases)


def check_fail_closed(path: Path) -> None:
    result: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    if (
        result["dataset_id"] != "detection_shadow_v1_fail_closed"
        or result["status"] != "failed"
        or result["gate"]["verdict"] != "fail_closed"
        or result["aggregates"]["required_scorer_error_count"] != 2
        or len(result["case_results"]) != 2
        or not all(case["case_status"] == "failed" for case in result["case_results"])
    ):
        raise ValueError("故障样本未按预期拒绝")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--junit", type=Path)
    parser.add_argument("--fail-closed", type=Path)
    args = parser.parse_args()
    if args.junit:
        print(f"Core CI: {check_junit(args.junit)} passed, 0 skipped")
    elif args.fail_closed:
        check_fail_closed(args.fail_closed)
        print("Core CI: fail_closed verified")
    else:
        print(f"Core CI: {check_workflows()} test paths verified")


if __name__ == "__main__":
    main()
