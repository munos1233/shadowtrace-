"""只读解析发行输入中的 Alembic 字面量，CI 和冻结门禁都不导入待审核迁移。"""

from __future__ import annotations

import ast
import sys
from collections.abc import Iterable
from graphlib import TopologicalSorter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
# 0032_alembic_version_widen 将版本列由 32 扩到 64。
ALEMBIC_VERSION_NUM_WIDTH = 64


def _revision(path: Path) -> tuple[str, tuple[str, ...]]:
    fields = {}
    for node in ast.parse(path.read_text(encoding="utf-8"), filename=str(path)).body:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name) and target.id in (
                "revision",
                "down_revision",
            ):
                if target.id in fields or node.value is None:
                    raise ValueError(f"{path.name} 迁移字段重复或为空")
                fields[target.id] = ast.literal_eval(node.value)
    revision = fields.get("revision")
    if (
        not isinstance(revision, str)
        or not 0 < len(revision) <= ALEMBIC_VERSION_NUM_WIDTH
    ):
        raise ValueError(f"{path.name} 缺少有效迁移编号或超出版本列宽度")
    if "down_revision" not in fields:
        raise ValueError(f"{path.name} 未声明父节点")
    parent = fields["down_revision"]
    parents = () if parent is None else (parent,) if isinstance(parent, str) else parent
    if not isinstance(parents, tuple) or not all(
        isinstance(p, str) and p for p in parents
    ):
        raise ValueError(f"{path.name} 父节点格式无效")
    return revision, parents


def check_revisions(root: Path, files: Iterable[str] | None = None) -> str:
    folder = root / "backend/migrations"
    target = (folder / "release-head").read_text().strip()
    paths = (
        (folder / "versions").glob("*.py")
        if files is None
        else (
            root / name
            for name in files
            if Path(name).match("backend/migrations/versions/*.py")
        )
    )
    graph = {}
    for path in sorted(paths):
        key, direct_parents = _revision(path)
        if key in graph:
            raise ValueError(f"迁移编号重复 {key}")
        graph[key] = direct_parents
    parents = {parent for refs in graph.values() for parent in refs}
    if parents - graph.keys():
        raise ValueError(f"迁移缺少父节点 {sorted(parents - graph.keys())}")
    heads = graph.keys() - parents
    if heads != {target} or sum(not refs for refs in graph.values()) != 1:
        raise ValueError(
            f"发行目标 {target} 与迁移图不一致，实际迁移头 {sorted(heads)}"
        )
    # 还要检查不影响主链头尾数量的孤立环。
    list(TopologicalSorter(graph).static_order())
    return target


if __name__ == "__main__":
    try:
        print("Migration revision gate passed", check_revisions(REPO_ROOT))
    except (OSError, SyntaxError, ValueError) as exc:
        sys.exit(str(exc))
