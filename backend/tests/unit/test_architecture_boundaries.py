"""AST architecture boundary guards for Batch 3A.

Enforces that core layers (``app.services``, ``app.orchestration``,
``app.agents``, ``app.core``) remain isolated from vendor-specific probe
adapters and hardcoded product-name close-gate patches.
"""

from __future__ import annotations

import ast
from pathlib import Path

BACKEND_APP = Path(__file__).resolve().parents[2] / "app"
CORE_PACKAGES = ("services", "orchestration", "agents", "core")

# Target achieved in Batch 3A: zero transitional exceptions.
ALLOWED_TRANSITIONAL_IMPORTS: frozenset[tuple[str, str]] = frozenset()


def _iter_core_python_files() -> list[Path]:
    files: list[Path] = []
    for pkg in CORE_PACKAGES:
        files.extend(sorted((BACKEND_APP / pkg).rglob("*.py")))
    return files


def _import_targets(tree: ast.AST) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module:
                found.append((node.lineno, module))
            for alias in node.names:
                qualified = f"{module}.{alias.name}" if module else alias.name
                found.append((node.lineno, qualified))
    return found


def test_core_layers_do_not_import_ohos_probe_adapter() -> None:
    violations: list[str] = []
    for path in _iter_core_python_files():
        rel = path.relative_to(BACKEND_APP).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for lineno, target in _import_targets(tree):
            if target == "app.adapters.ohos_probe" or target.startswith(
                "app.adapters.ohos_probe."
            ):
                if (rel, target) not in ALLOWED_TRANSITIONAL_IMPORTS:
                    violations.append(f"{rel}:{lineno}: forbidden import {target!r}")
    assert not violations, "Direct ohos_probe imports found in core layers:\n" + "\n".join(
        violations
    )


def test_core_layers_use_parameter_view_port() -> None:
    violations: list[str] = []
    for path in _iter_core_python_files():
        if path.name == "parameter_view.py":
            continue
        rel = path.relative_to(BACKEND_APP).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for lineno, target in _import_targets(tree):
            if target == "app.services.parameter_view" or target.startswith(
                "app.services.parameter_view."
            ):
                violations.append(f"{rel}:{lineno}: forbidden direct import {target!r}")
    assert not violations, (
        "Direct parameter_view imports found in core layers (use ParameterViewPort):\n"
        + "\n".join(violations)
    )


def test_close_gate_has_no_hardcoded_probe_product_names() -> None:
    forbidden = frozenset({"ohos_edr_probe", "ohos_probe"})
    guarded_files = (
        BACKEND_APP / "services" / "state_machine_service.py",
        BACKEND_APP / "services" / "writeback_close_gate.py",
        BACKEND_APP / "orchestration" / "workflow_graph.py",
        BACKEND_APP / "orchestration" / "graph" / "nodes_replan_close.py",
    )
    violations: list[str] = []
    for path in guarded_files:
        rel = path.relative_to(BACKEND_APP).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value in forbidden:
                    violations.append(
                        f"{rel}:{node.lineno}: hardcoded product literal {node.value!r}"
                    )
    assert not violations, (
        "Close gate / workflow graph must use adapter close_strategy contracts:\n"
        + "\n".join(violations)
    )


def test_contracts_module_is_vendor_neutral() -> None:
    path = BACKEND_APP / "adapters" / "contracts.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    violations = [
        f"adapters/contracts.py:{lineno}: forbidden import {target!r}"
        for lineno, target in _import_targets(tree)
        if target == "app.adapters.ohos_probe" or target.startswith("app.adapters.ohos_probe.")
    ]
    assert not violations, "\n".join(violations)
