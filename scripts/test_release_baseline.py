"""临时 Git 仓模拟两棵同提交但未跟踪文件不同的中控工作树。"""

import json
import os
import subprocess
import sys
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

    def git(self, *args):
        return subprocess.run(
            [
                "git",
                "-c",
                "user.name=Core QA",
                "-c",
                "user.email=ci@example.invalid",
                *args,
            ],
            cwd=self.root,
            check=True,
            capture_output=True,
        )

    def commit_inputs(self):
        self.git("add", ".")
        gate.write_lock(self.root, gate.inventory(self.root))
        self.git("add", gate.INDEX, gate.LOCK)
        self.git("commit", "-qm", "fixture")

    def test_untracked_required_and_optional_cannot_be_relocked(self):
        self.commit_inputs()
        name = "backend/app/adapters/sdk.py"
        self.git("rm", "--cached", name)
        self.git("commit", "-qm", "missing SDK")
        # 本机文件和锁仍然相符，但别人检出后缺文件。
        current = gate.inventory(self.root)
        self.assertEqual(current, self.before)
        for check in (gate.verify_head, gate.write_lock):
            with self.assertRaisesRegex(ValueError, name):
                check(self.root, current)
        self.git("add", name)
        self.add("frontend/src/extra.ts")
        with self.assertRaisesRegex(ValueError, "extra.ts"):
            gate.write_lock(self.root, gate.inventory(self.root))

    def test_clean_clone_modes_and_staged_drift(self):
        self.commit_inputs()
        clone = self.root.parent / "fresh"
        self.git("clone", "--quiet", "--no-local", ".", str(clone))
        gate.verify_head(clone, gate.inventory(clone))
        name = "scripts/check_release_image.sh"
        self.git("config", "core.filemode", "false")
        (self.root / name).chmod(0o755)
        changed = gate.inventory(self.root)
        with self.assertRaisesRegex(ValueError, name):
            gate.write_lock(self.root, changed)
        (self.root / name).chmod(0o644)
        self.add(name, "staged only")
        self.git("add", name)
        self.add(name)
        with self.assertRaises(subprocess.CalledProcessError):
            gate.verify_head(self.root, gate.inventory(self.root))

    def test_staged_relock_cannot_approve_uncommitted_release(self):
        self.commit_inputs()
        self.add("backend/app/adapters/sdk.py", "changed")
        self.git("add", "backend")
        files = gate.inventory(self.root)
        gate.write_lock(self.root, files)
        self.git("add", gate.INDEX, gate.LOCK)
        with self.assertRaisesRegex(ValueError, "sdk.py"):
            gate.verify_head(self.root, files)
        self.git("commit", "-qm", "sdk revision")
        gate.verify_head(self.root, files)
        for name in (gate.INDEX, gate.LOCK):
            path = self.root / name
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            with self.assertRaisesRegex(ValueError, name):
                gate.verify_head(self.root, files)
            path.write_bytes(original)

    def test_browser_inputs_and_publication_are_locked(self):
        self.commit_inputs()
        sample = "data/mock/insider_data_exfiltration.scenario.json"
        records = {
            row["path"]: row for row in json.loads(gate.delivery_index(self.before))
        }
        self.assertEqual(records[sample]["group"], "test_data")
        for name in (
            sample,
            "frontend/e2e/fixtures/seed.ts",
            "LICENSE",
            "NOTICE",
            "docs/CORE_SUPPORT.md",
        ):
            with self.subTest(name=name):
                path = self.root / name
                path.unlink()
                with self.assertRaisesRegex(ValueError, name):
                    gate.inventory(self.root)
                self.add(name, "changed")
                self.assertNotEqual(
                    gate.digest(self.before), gate.digest(gate.inventory(self.root))
                )
                self.add(name)
        self.add("data/mock/unpublished.json")
        self.add("data/scenarios/private/events.json")
        self.assertEqual(self.before, gate.inventory(self.root))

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
        self.assertEqual(files, self.before.keys() | {gate.LOCK, gate.INDEX})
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

    def test_packaging_and_workflow_changes_invalidate_inventory(self):
        for name in gate.DEPLOYMENT:
            with self.subTest(name=name):
                self.add(name, "changed")
                with self.assertRaisesRegex(ValueError, name):
                    gate.compare(self.before, gate.inventory(self.root))
                self.add(name)

    def test_only_the_example_is_allowed(self):
        self.add("backend/.env.production.example")
        with self.assertRaisesRegex(ValueError, "backend/.env.production.example"):
            gate.inventory(self.root)

    def test_contract_rejects_type_changes_duplicates_and_missing_routes(self):
        from contract_export_lib import compare_contract_trees

        expected = self.root / "contracts"
        actual = self.root / "fresh"
        actual.mkdir()
        for path in expected.rglob("*.json"):
            path.unlink()
        self.add("contracts/openapi/openapi.json", '{"paths":{}, "enabled":true}')
        self.add("fresh/openapi/openapi.json", '{"enabled":true, "paths":{}}')
        self.assertFalse(compare_contract_trees(expected, actual))
        for value, kind in (
            ('{"paths":{}, "enabled":1}', "content_mismatch"),
            ('{"paths":{}, "enabled":true,"enabled":true}', "invalid_json"),
            ('{"paths":{"/obsolete":{}},"enabled":true}', "content_mismatch"),
        ):
            self.add("fresh/openapi/openapi.json", value)
            self.assertEqual(compare_contract_trees(expected, actual)[0].kind, kind)
        self.add("fresh/schemas/SecurityEvent.json")
        self.assertIn(
            "missing_committed",
            {d.kind for d in compare_contract_trees(expected, actual)},
        )

    def test_image_gate_rejects_incomplete_shell(self):
        # 在进入 Docker 之前截断脚本。macOS 的 Bash 3.2 对后半段语法错误可能返回零。
        source = Path(__file__).with_name("check_release_image.sh").read_text()
        header, marker, _ = source.partition("trap cleanup EXIT\n")
        self.assertTrue(marker)
        for tail in ("exit 0\n", 'echo "truncated\n', "exit 17\n"):
            with self.subTest(tail=tail):
                script = self.add("scripts/truncated.sh", header + marker + tail)
                result = subprocess.run(
                    ["bash", str(script)],
                    env={**os.environ, "SOC_TEST_PYTHON": sys.executable},
                    capture_output=True,
                    check=False,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("SOC_IMAGE_PASS", result.stdout)
                if tail.startswith("exit 17"):
                    self.assertEqual(result.returncode, 17)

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
