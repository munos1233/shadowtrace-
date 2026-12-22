"""临时 Git 仓模拟两棵同提交但未跟踪文件不同的中控工作树。"""

import subprocess
import tempfile
import unittest
from pathlib import Path

import release_baseline as gate
from check_migration_revisions import check_revisions


class ReleaseBaselineTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve() / "soc"
        self.root.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        for name in gate.REQUIRED | {"infra/docker-compose.production.yml"}:
            self.add(name)
        self.before = gate.inventory(self.root)

    def add(self, name, data="fixture"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return path

    def test_untracked_and_mode_drift(self):
        name = "backend/app/other.py"
        new = self.add(name)
        after = gate.inventory(self.root)
        with self.assertRaisesRegex(ValueError, name):
            gate.compare(after, self.before)
        new.chmod(0o755)
        self.assertNotEqual(gate.digest(after), gate.digest(gate.inventory(self.root)))

    def test_missing_migration_or_assets(self):
        for name in ("backend/migrations/versions/0064_cross_session.py", *gate.ASSETS):
            with self.subTest(name=name):
                (self.root / name).unlink()
                with self.assertRaisesRegex(ValueError, name):
                    gate.inventory(self.root)
                self.add(name)

    def test_only_approved_assets_are_frozen(self):
        for name in (
            "data/probe-state/private.json",
            "data/knowledge/site.json",
            ".env",
        ):
            self.add(name)
        target = self.root.parent / "stage"
        gate.freeze(self.root, self.before, target)
        files = {str(f.relative_to(target)) for f in target.rglob("*") if f.is_file()}
        self.assertEqual(files, self.before.keys() | {gate.LOCK})
        self.assertEqual(
            (target / gate.LOCK).read_text().strip(), gate.digest(self.before)
        )
        with self.assertRaises(ValueError):
            gate.freeze(self.root, self.before, target)

    def test_changes_during_freeze_do_not_publish(self):
        target = self.root.parent / "candidate"
        self.add("frontend/Dockerfile", "new version")
        with self.assertRaisesRegex(ValueError, "frontend/Dockerfile"):
            gate.freeze(self.root, self.before, target)
        self.assertFalse(target.exists())

    def test_frozen_migration_graph(self):
        prefix = "backend/migrations/versions/"
        first, last = prefix + "base.py", prefix + "last.py"
        self.add(first, "revision: str = '0001_base'\ndown_revision: str | None = None")
        self.add(last, "revision = '0002_last'\ndown_revision = '0001_base'")
        pin = self.add("backend/migrations/release-head", "0002_last")
        files = [first, last]
        self.assertEqual(check_revisions(self.root, files), "0002_last")
        with self.assertRaisesRegex(ValueError, "缺少父节点"):
            check_revisions(self.root, [last])
        pin.write_text("0001_base")
        with self.assertRaisesRegex(ValueError, "目标"):
            check_revisions(self.root, files)
        pin.write_text("0002_last")
        extra = prefix + "other.py"
        for revision in ("0002_last", "0002_other", "x" * 65):
            self.add(
                extra, f"revision: str = {revision!r}\ndown_revision = '0001_base'"
            )
            with self.subTest(revision=revision), self.assertRaises(ValueError):
                check_revisions(self.root, [*files, extra])

    def test_no_symlink_or_credentials(self):
        link = self.root / "backend/link"
        link.symlink_to(self.root / "frontend/Dockerfile")
        with self.assertRaisesRegex(ValueError, "backend/link"):
            gate.inventory(self.root)
        link.unlink()
        self.add("backend/secret.key")
        subprocess.run(
            ["git", "add", "-f", "backend/secret.key"], cwd=self.root, check=True
        )
        with self.assertRaisesRegex(ValueError, "secret.key"):
            gate.inventory(self.root)


if __name__ == "__main__":
    unittest.main()
