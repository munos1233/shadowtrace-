"""核对中控发行输入并冻结构建上下文。只读源码，无需读取站点配置和运行状态。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = "infra/release-baseline.sha256"
INDEX = "infra/release-manifest.json"
PUBLICATION = (
    "LICENSE",
    "NOTICE",
    "LICENSES/MITRE-ATTACK.txt",
    "THIRD_PARTY_NOTICES.md",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "README.md",
    "CHANGELOG.md",
    "docs/CORE_RELEASE.md",
    "docs/CORE_SUPPORT.md",
    "docs/CORE_EVENT_PUBLICATION.md",
    "docs/CORE_CORRELATION_REVISIONS.md",
    "docs/deployment.md",
    "docs/product-contract.md",
    "docs/SOC_CORE_RELEASE_BATCH_ZERO.md",
    "docs/SOC_CORE_ADAPTER_BATCH_ONE.md",
    "docs/SOC_CORE_CASE_REVIEW_BATCH_TWO.md",
    "docs/SOC_CORE_INVESTIGATION_BATCH_THREE.md",
    "docs/SOC_CORE_CORRELATION_BATCH_THREE.csv",
    "docs/SOC_CORE_REPLAY_BATCH_FOUR.md",
    "docs/SOC_CORE_PRODUCTION_BATCH_FIVE.md",
    "docs/SOC_CORE_B4_B5.md",
    "docs/SOC_CORE_B7_B8_B9.md",
    "docs/CORE_ENDURANCE.md",
)
# 只枚举仓库演示输入，禁止把现场目录或临时导出整体纳入发行。
_SCENARIOS = {
    "data/mock": "insider_data_exfiltration",
    **{
        f"data/scenarios/{name}": name
        for name in (
            "host_compromise",
            "insider_privilege_abuse",
            "lateral_movement",
            "malicious_process",
            "other_unclassified",
        )
    },
}
TEST_ASSETS = tuple(
    f"{folder}/{filename}.json"
    for folder, scenario in _SCENARIOS.items()
    for filename in (
        f"{scenario}.scenario",
        "asset_data",
        "dlp_logs",
        "dns_logs",
        "endpoint_logs",
        "identity_logs",
        "network_logs",
        "threat_intel",
    )
)
DEPLOYMENT = (
    ".github/workflows/ci.yml",
    ".github/workflows/celery-worker-nightly.yml",
    ".github/workflows/demo-smoke-nightly.yml",
    "Makefile",
    ".env.example",
    "infra/docker-compose.celery-sigkill.yml",
    "infra/production.md",
    "infra/docker-compose.worker.yml",
    "infra/.env.production.example",
    "infra/runtime.production.env.example",
    "infra/nginx.core.production.conf.template",
    "infra/docker-compose.production.yml",
    "infra/docker-compose.audit.yml",
    "infra/docker-compose.yml",
    "infra/postgres/init-vector.sql",
)
INPUTS = (
    *PUBLICATION,
    *TEST_ASSETS,
    *DEPLOYMENT,
    ".github/workflows",
    ".dockerignore",
    ".gitignore",
    "backend",
    "examples/sqlite_audit",
    "data/evaluation",
    "contracts",
    "scripts",
    "frontend",
)
ASSETS = (
    "data/knowledge/attack_techniques.json",
    "data/knowledge/fp_cases.json",
    "data/knowledge/history_cases.json",
    "data/knowledge/playbooks.json",
    "data/knowledge/policy_controls.json",
    "data/knowledge/stix/attack_enterprise_v15_1.bundle.json",
    "data/governance/detection_governance_policy_v1.json",
    "data/organization/change_windows.json",
)
REQUIRED = {
    *PUBLICATION,
    *TEST_ASSETS,
    "scripts/release_baseline.py",
    "frontend/e2e/fixtures/seed.ts",
    "frontend/e2e/playwright.config.ts",
    "frontend/.dockerignore",
    ".dockerignore",
    ".gitignore",
    *ASSETS,
    *DEPLOYMENT,
    "backend/migrations/versions/0079_preview_clock.py",
    "backend/migrations/versions/0080_case_model_review.py",
    "backend/migrations/versions/0081_auto_admission.py",
    "backend/migrations/versions/0082_investigation_progress.py",
    "backend/migrations/versions/0083_session_coverage.py",
    "backend/migrations/versions/0084_event_publication.py",
    "backend/app/services/event_evidence.py",
    "backend/app/services/event_publication.py",
    "backend/app/services/response_targets.py",
    "backend/tests/unit/test_response_targets.py",
    "frontend/e2e/tests/approval.spec.ts",
    "frontend/e2e/tests/investigate-mode.spec.ts",
    "backend/app/services/effect_review.py",
    "backend/app/db/backfill_event_publications.py",
    "backend/app/db/backfill_action_effects.py",
    "backend/app/db/backfill_correlation.py",
    "backend/tests/unit/test_correlation_release_b3.py",
    "backend/app/tools/demo_evidence.py",
    "backend/tests/test_tools/test_demo_evidence.py",
    "backend/tests/unit/test_correlation_history.py",
    "frontend/src/pages/IncidentHistory.test.tsx",
    "backend/tests/unit/test_sequence_metering.py",
    "backend/tests/unit/test_sequence_selection.py",
    "backend/tests/unit/test_event_publication.py",
    "backend/tests/unit/test_publication_recovery.py",
    "backend/tests/unit/test_approval_evidence.py",
    "backend/tests/unit/test_action_outcomes.py",
    "frontend/src/components/approval/EffectReviewQueue.tsx",
    "frontend/src/components/event/ActionOutcome.tsx",
    "frontend/tests/components/EffectReviewQueue.test.tsx",
    "backend/app/services/investigation_progress.py",
    "backend/app/services/analysis_only_pipeline.py",
    "backend/app/orchestration/workflow_graph.py",
    "backend/tests/test_orchestration/test_workflow_graph.py",
    "backend/app/services/correlation_worker.py",
    "backend/app/services/cross_domain_case.py",
    "backend/app/api/v1/execution_jobs.py",
    "backend/app/services/investigation_capability.py",
    "backend/tests/unit/test_investigation_progress.py",
    "backend/tests/unit/test_dispatch_lifecycle.py",
    "backend/tests/unit/test_correlation_capacity.py",
    "backend/tests/soak/__init__.py",
    "backend/tests/soak/run.py",
    "backend/tests/soak/workload.py",
    "backend/tests/unit/test_site_model_recovery.py",
    "backend/tests/unit/test_site_receipt_recovery.py",
    "backend/tests/unit/test_sqlite_audit_site.py",
    "backend/tests/unit/test_correlation_disconnect.py",
    "backend/tests/unit/test_correlation_fairness.py",
    "backend/tests/unit/test_core_endurance.py",
    "examples/sqlite_audit/LICENSE",
    "examples/sqlite_audit/README.md",
    "examples/sqlite_audit/_wheel.py",
    "examples/sqlite_audit/demo_snapshot.py",
    "examples/sqlite_audit/pyproject.toml",
    "examples/sqlite_audit/st_sqlite_audit.py",
    "backend/tests/unit/test_baseline_batch.py",
    "backend/tests/unit/test_session_coverage.py",
    "backend/tests/test_api/test_celery_investigation.py",
    "scripts/celery_worker_smoke.sh",
    "scripts/check_celery_investigation.py",
    "scripts/test_celery_investigation.py",
    "scripts/check_investigation_runtime.py",
    "frontend/tests/fixtures/investigation.json",
    "frontend/tests/pages/InvestigationContract.test.tsx",
    "frontend/src/hooks/useCeleryInvestigationTasks.ts",
    "frontend/src/components/event/InvestigationTaskBadge.tsx",
    "backend/app/services/incident_model_review.py",
    "backend/app/services/incident_review_evidence.py",
    "backend/app/services/incident_assessment.py",
    "backend/app/api/v1/incident_reviews.py",
    "backend/app/services/analysis_admission.py",
    "backend/app/services/auto_investigate_policy.py",
    "backend/app/services/investigation_intent_service.py",
    "backend/app/services/budget_service.py",
    "backend/app/tasks/investigation_tasks.py",
    "backend/app/core/llm/golden/incident_model_review_v2/default.json",
    "backend/tests/unit/test_incident_review.py",
    "backend/tests/unit/test_review_evidence.py",
    "backend/tests/unit/test_review_assessment.py",
    "backend/tests/unit/test_auto_admission.py",
    "frontend/src/components/IncidentModelReviewPanel.tsx",
    "frontend/tests/pages/IncidentModelReview.test.tsx",
    "scripts/check_core_ci.py",
    "scripts/check_docker_build_context.py",
    "scripts/contract_export_lib.py",
    "backend/scripts/evaluation_targets.py",
    "contracts/schemas/SecurityEvent.json",
    "contracts/adapters/v1.json",
    "backend/tests/unit/test_core_ci.py",
    "data/evaluation/detection_shadow_v1_fail_closed/baseline_artifact.json",
    "data/evaluation/detection_shadow_v1/baseline_artifact.json",
    "data/evaluation/detection_production_v1/baseline_comparison_artifact.json",
    "data/evaluation/agentic_coordination_v1/baseline_artifact.json",
    "data/evaluation/security_knowledge_v1/baseline_artifact.json",
    "data/evaluation/shadowtrace_demo_v1/baseline_artifact.json",
    "backend/docker-entrypoint.sh",
    "backend/tests/unit/test_core_deployment.py",
    "scripts/bootstrap.sh",
    "scripts/bootstrap_events.py",
    "scripts/seed_mock_xdr_and_ingest.py",
    "scripts/dynamic_eval_approve.py",
    "scripts/dynamic_eval_full_loop.py",
    "scripts/test_dynamic_eval_approve.py",
    "backend/app/services/evidence_signals.py",
    "backend/tests/unit/test_execution_recovery.py",
    "backend/tests/unit/test_demo_seed.py",
    "backend/tests/unit/test_core_release.py",
    "backend/app/adapters/sdk.py",
    "backend/app/adapters/evidence.py",
    "backend/app/tools/fixed_evidence.py",
    "backend/app/services/business_scope.py",
    "backend/app/api/v1/business_access.py",
    "backend/app/api/v1/dashboard_scope.py",
    "backend/tests/unit/test_adapter_evidence.py",
    "backend/tests/unit/test_live_evidence_b4.py",
    "backend/tests/unit/test_published_capability.py",
    "backend/tests/unit/test_business_scope_b5.py",
    "backend/tests/unit/test_stats_scope_b5.py",
    "backend/app/ingestion/poll_progress.py",
    "backend/app/ingestion/telemetry_page.py",
    "backend/tests/unit/test_incident_handoff_b7.py",
    "backend/tests/unit/test_event_board_b8.py",
    "backend/tests/unit/test_governance_paging_b8.py",
    "backend/tests/unit/test_poll_progress_b9.py",
    "backend/tests/unit/test_telemetry_b9.py",
    "frontend/src/hooks/useEventBoard.ts",
    "frontend/src/hooks/useGovernancePage.ts",
    "frontend/tests/components/IncidentHandoff.test.tsx",
    "frontend/tests/pages/EventBoardRealtime.test.tsx",
    "frontend/tests/pages/DetectionGovernancePage.test.tsx",
    "backend/tests/unit/fixtures/live_runtime.py",
    "frontend/tests/pages/SocDashboardScope.test.tsx",
    "docs/SOC_CORE_B4_B5.md",
    "docs/SOC_CORE_B7_B8_B9.md",
    "docs/CORE_ENDURANCE.md",
    "backend/app/adapters/extension.py",
    "backend/app/adapters/catalog.py",
    "backend/app/adapters/bound_disposition.py",
    "backend/app/audit_export/identity.py",
    "backend/app/audit_export/legacy_identity_v1.py",
    "backend/tests/unit/test_adapter_sdk.py",
    "backend/tests/unit/test_sdk_correlation.py",
    "backend/tests/unit/fixtures/portlab.py",
    "backend/tests/unit/fixtures/package_adapter.py",
    "backend/tests/unit/test_production_adapter.py",
    "scripts/check_production_adapter.py",
    "backend/tests/unit/test_sdk_outbound.py",
    "backend/tests/unit/test_platform_identity.py",
    "backend/tests/unit/test_core_main_sync.py",
    "backend/tests/unit/core_db_fixtures.py",
    "frontend/Dockerfile.demo",
    "frontend/src/utils/approvalDecision.ts",
    "frontend/src/hooks/useApprovalFeedback.ts",
    "frontend/tests/hooks/useApprovalFeedback.test.ts",
    "frontend/src/stores/approvalStore.ts",
    "frontend/tests/stores/approvalStore.test.ts",
    "frontend/tests/pages/ApprovalCenterPage.test.tsx",
    "frontend/tests/pages/EventDetailPage.test.tsx",
    "frontend/e2e/tests/event-detail-approval.spec.ts",
    "scripts/check_contract_drift.py",
    "scripts/check_core_production.py",
    "contracts/openapi/openapi.json",
    "backend/Dockerfile",
    "backend/uv.lock",
    "backend/alembic.ini",
    "backend/migrations/env.py",
    "backend/migrations/release-head",
    "backend/app/db/release_migration.py",
    "backend/tests/unit/test_release_migration.py",
    "backend/tests/release_legacy.sql",
    "scripts/check_release_image.sh",
    "scripts/check_migration_revisions.py",
    "scripts/test_release_baseline.py",
    "infra/docker-compose.production.yml",
    "backend/migrations/versions/0064_cross_session.py",
    "backend/migrations/versions/0065_probe_chain_verdict.py",
    "backend/migrations/versions/0066_cross_identity_inventory.py",
    "backend/migrations/versions/0067_cross_case_identity_scope.py",
    "backend/migrations/versions/0068_cross_case_risk_projection.py",
    "backend/migrations/versions/0069_investigation_queue.py",
    "backend/migrations/versions/0070_drop_probe_adaptation.py",
    "backend/migrations/versions/0071_ordered_evidence.py",
    "backend/migrations/versions/0072_case_continuity.py",
    "backend/migrations/versions/0073_behavior_coverage.py",
    "backend/migrations/versions/0074_soc_operations.py",
    "backend/migrations/versions/0075_investigation.py",
    "backend/migrations/versions/0076_transfer_scope.py",
    "backend/migrations/versions/0077_privilege_proof.py",
    "backend/migrations/versions/0078_shadow_coverage.py",
    "backend/app/services/incident_work.py",
    "backend/app/services/case_risk.py",
    "frontend/src/components/IncidentWorkPanel.tsx",
    "frontend/tests/pages/IncidentPublication.test.tsx",
    "backend/tests/unit/test_cross_session_regression.py",
    "backend/tests/unit/test_p1_4_case_workbench.py",
    "frontend/Dockerfile",
    "frontend/pnpm-lock.yaml",
}
Manifest = dict[str, tuple[str, int]]


def inventory(root: Path) -> Manifest:
    # 两个工作树可能同一提交却含不同的未跟踪模块。删除项也必须反映在指纹里。
    result = subprocess.run(
        [
            "git",
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            *INPUTS,
            *ASSETS,
        ],
        cwd=root,
        check=True,
        stdout=subprocess.PIPE,
    )
    files: Manifest = {}
    for name in sorted(set(os.fsdecode(result.stdout).split("\0")) - {""}):
        source = root / name
        if source.is_symlink() or source.resolve() != source:
            raise ValueError(f"发行输入不能使用符号链接 {name}")
        if not source.exists():
            continue
        if (
            not source.is_file()
            or (
                source.name.startswith(".env")
                and name not in {".env.example", "infra/.env.production.example"}
            )
            or source.suffix in {".pem", ".key", ".p12", ".pfx", ".jks", ".local"}
        ):
            raise ValueError(f"检查未预期的发行输入 {name}")
        mode = 0o755 if source.stat().st_mode & stat.S_IXUSR else 0o644
        files[name] = hashlib.sha256(source.read_bytes()).hexdigest(), mode
    missing = REQUIRED - files.keys()
    if missing:
        raise ValueError(f"缺失发行文件 {sorted(missing)}")
    return files


def digest(files: Manifest) -> str:
    payload = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def compare(files: Manifest, peer: Manifest) -> None:
    if files != peer:
        diff = sorted(
            k for k in files.keys() | peer.keys() if files.get(k) != peer.get(k)
        )
        raise ValueError(f"{len(diff)} 项发行输入不同\n" + "\n".join(diff))


def delivery_index(files: Manifest) -> bytes:
    def category(path: str) -> str:
        if path in TEST_ASSETS:
            return "test_data"
        if path in PUBLICATION:
            return "publication"
        if path.startswith(("backend/tests/", "frontend/tests/", "frontend/e2e/")):
            return "tests"
        if path in DEPLOYMENT or path.startswith(".github/"):
            return "deployment"
        return "source"

    # 逐文件一行，便于审阅差异。两个派生文件独立比对，避免自引用。
    rows = [
        json.dumps(
            {"path": name, "sha256": sha, "mode": oct(mode), "group": category(name)},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        for name, (sha, mode) in sorted(files.items())
    ]
    return ("[\n  " + ",\n  ".join(rows) + "\n]\n").encode()


def derived(files: Manifest) -> dict[str, bytes]:
    return {LOCK: (digest(files) + "\n").encode(), INDEX: delivery_index(files)}


def _git(root: Path, *args: str, stdin: bytes | None = None) -> bytes:
    return subprocess.run(
        ["git", *args], cwd=root, input=stdin, check=True, stdout=subprocess.PIPE
    ).stdout


def committed_files(root: Path, *, staged: bool = False) -> Manifest:
    # 直接读 Git 内的对象，避免改过的索引、忽略规则、文件模式或 stat 缓存掩盖差异。
    args = ("ls-files", "--stage", "-z") if staged else ("ls-tree", "-rz", "HEAD")
    records = _git(root, *args, "--", *INPUTS, *ASSETS, LOCK, INDEX)
    entries: list[tuple[str, int, bytes]] = []
    for record in records.split(b"\0"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        mode, middle, last = meta.split()
        if mode not in (b"100644", b"100755") or (staged and last != b"0"):
            raise ValueError(f"发行项类型或合并状态异常 {os.fsdecode(path)}")
        entries.append(
            (os.fsdecode(path), int(mode[-3:], 8), middle if staged else last)
        )
    # 一次批量读取得到精确字节，路径中的制表符、换行和非 ASCII 字符不参与协议。
    requests = b"".join(oid + b"\n" for _, _, oid in entries)
    blobs = _git(root, "cat-file", "--batch", stdin=requests)
    pos = 0
    result: Manifest = {}
    for name, mode, oid in entries:
        start = blobs.index(b"\n", pos) + 1
        actual, kind, length = blobs[pos : start - 1].split()
        end = start + int(length)
        if actual != oid or kind != b"blob" or blobs[end : end + 1] != b"\n":
            raise ValueError(f"读取发行对象失败 {name}")
        result[name] = hashlib.sha256(blobs[start:end]).hexdigest(), mode
        pos = end + 1
    return result


def verify_head(root: Path, files: Manifest) -> None:
    expected = dict(files)
    for path, content in derived(files).items():
        src = root / path
        if src.resolve() != src or not src.is_file() or src.read_bytes() != content:
            raise ValueError(f"发行派生文件缺失或漂移 {path}，候选摘要 {digest(files)}")
        if src.stat().st_mode & stat.S_IXUSR:
            raise ValueError(f"发行派生文件不应可执行 {path}")
        expected[path] = hashlib.sha256(content).hexdigest(), 0o644
    compare(expected, committed_files(root))
    # 即使工作树又恢复为 HEAD，暂存区里也可能正准备提交不同内容。
    _git(
        root, "diff", "--quiet", "--cached", "HEAD", "--", *INPUTS, *ASSETS, LOCK, INDEX
    )


def write_lock(root: Path, files: Manifest) -> None:
    staged = committed_files(root, staged=True)
    for name in (LOCK, INDEX):
        staged.pop(name, None)
        if (root / name).resolve() != root / name:
            raise ValueError(f"禁止写入链接 {name}")
    compare(files, staged)
    with tempfile.TemporaryDirectory(dir=root / "infra") as tmp:
        for name, content in derived(files).items():
            target = Path(tmp) / Path(name).name
            target.write_bytes(content)
            target.chmod(0o644)
            target.replace(root / name)


def freeze(root: Path, files: Manifest, target: Path) -> None:
    if target.exists() or target.is_symlink() or target.resolve().is_relative_to(root):
        raise ValueError("选择源码树外尚不存在的暂存目录")
    with tempfile.TemporaryDirectory(dir=target.parent) as folder:
        stage = Path(folder) / "soc"
        for name, (expected, mode) in files.items():
            src = root / name
            data = src.read_bytes()
            if src.resolve() != src or hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"冻结时源码变化 {name}")
            dest = stage / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            dest.chmod(mode)
        compare(files, inventory(root))
        for name, content in derived(files).items():
            (stage / name).write_bytes(content)
        stage.rename(target)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, help="另一工作树的 soc 目录")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--candidate", action="store_true", help="只显示候选摘要，供审核")
    mode.add_argument(
        "--write-lock", action="store_true", help="仅为已完整暂存的输入更新清单和锁"
    )
    mode.add_argument(
        "--verify-head",
        action="store_true",
        help="核对提交、暂存区和工作树并拒绝其他已跟踪改动",
    )
    mode.add_argument("--stage", type=Path, help="校验通过后生成干净构建目录")
    args = parser.parse_args()
    from check_migration_revisions import check_revisions

    files = inventory(ROOT)
    # 静态核对实际打包的脚本集合，旧目标或缺少祖先时不允许生成候选摘要。
    check_revisions(ROOT, files)
    value = digest(files)
    roots = [ROOT]
    if args.peer:
        roots.append(args.peer.resolve())
        compare(files, inventory(roots[-1]))
    if args.write_lock:
        if args.peer:
            parser.error("--write-lock 只能用于当前工作树")
        write_lock(ROOT, files)
    elif not args.candidate:
        for root in roots:
            verify_head(root, files)
            if args.verify_head:
                _git(root, "diff", "--quiet", "HEAD", "--")
                _git(root, "diff", "--quiet", "--cached", "HEAD", "--")
    if args.stage:
        freeze(ROOT, files, args.stage.absolute())
    print(value)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
