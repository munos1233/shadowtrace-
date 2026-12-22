"""发行目标、迁移图和数据库版本必须各自独立通过验证。"""

from pathlib import Path
from unittest.mock import Mock

import pytest
from alembic.config import Config

from app.db.release_migration import release_target, verify_schema


@pytest.fixture
def graph(tmp_path):
    folder = tmp_path / "versions"
    folder.mkdir()
    cfg = Config()
    cfg.set_main_option("script_location", str(tmp_path))
    pin = tmp_path / "release-head"
    pin.write_text("0002_reviewed\n")
    (folder / "one.py").write_text("revision='0001_first'\ndown_revision=None\n")
    (folder / "two.py").write_text("revision='0002_reviewed'\ndown_revision='0001_first'\n")
    return cfg, folder, pin


def test_real_graph():
    root = Path(__file__).resolve().parents[2]
    # 镜像测试单独只读挂载测试源，迁移必须取自被测镜像。
    if not (root / "alembic.ini").is_file():
        root = Path.cwd()
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    assert release_target(cfg) == (root / "migrations/release-head").read_text().strip()


@pytest.mark.parametrize("invalid", ["", "head", "0001_first", "0002_reviewed\n0001_first"])
def test_stale_or_ambiguous_pin(graph, invalid):
    cfg, _, pin = graph
    assert release_target(cfg) == "0002_reviewed"
    pin.write_text(invalid)
    with pytest.raises(ValueError):
        release_target(cfg)


@pytest.mark.parametrize("revision", ["0002_other", "0002_reviewed", "0003_unreviewed"])
def test_unreviewed_branch_duplicate_and_new_head(graph, revision):
    cfg, folder, _ = graph
    parent = "0002_reviewed" if revision == "0003_unreviewed" else "0001_first"
    (folder / "extra.py").write_text(f"revision={revision!r}\ndown_revision={parent!r}\n")
    with pytest.raises((ValueError, UserWarning)):
        release_target(cfg)


@pytest.mark.parametrize("heads", [(), ("old",), ("expected", "other")])
def test_database_head_must_match_exactly(heads):
    conn = Mock()
    with pytest.raises(ValueError, match="数据库版本"):
        verify_schema(conn, heads, "expected")
    conn.execute.assert_not_called()


def test_version_alone_is_not_enough():
    conn = Mock()
    conn.scalar.return_value = False
    with pytest.raises(ValueError, match="索引"):
        verify_schema(conn, ("expected",), "expected")
