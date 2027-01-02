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
INPUTS = (
    ".dockerignore",
    ".gitignore",
    "infra/openeuler",
    "infra/docker-compose.openeuler.audit.yml",
    "docs/openeuler.md",
    "backend",
    "contracts",
    "scripts",
    "infra/docker-compose.openeuler.override.yml",
    "docs/RK3568_E2E_ACCEPTANCE.md",
    "docs/probe-autonomy.md",
    "docs/CORE_ENDURANCE.md",
    "frontend",
    "infra/docker-compose.audit.yml",
    "infra/docker-compose.production.yml",
    "infra/nginx.probe.production.conf.template",
    "infra/postgres/init-vector.sql",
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
    *ASSETS,
    "infra/openeuler/postgres.Dockerfile",
    "infra/openeuler/postgres-entrypoint.sh",
    "infra/openeuler/redis.Dockerfile",
    "infra/openeuler/redis-entrypoint.sh",
    "frontend/Dockerfile.openeuler",
    "frontend/openeuler/entrypoint.sh",
    "frontend/openeuler/nginx.conf",
    "infra/docker-compose.openeuler.audit.yml",
    "scripts/check_openeuler_stack.py",
    "scripts/openeuler.sh",
    "backend/wheelhouse/.gitignore",
    "backend/tests/unit/test_openeuler_deploy.py",
    "docs/openeuler.md",
    "scripts/loadtest_ohos_fleet.py",
    "scripts/fleet_lab.py",
    "scripts/verify_rk3568_e2e.py",
    "scripts/seed_probe_demo.py",
    "scripts/check_contract_drift.py",
    "docs/RK3568_E2E_ACCEPTANCE.md",
    "infra/docker-compose.openeuler.override.yml",
    "backend/tests/unit/test_batch3a_architecture_unification.py",
    "backend/tests/unit/test_service_role_decoupling.py",
    "contracts/openapi/openapi.json",
    "contracts/schemas/EventContext.json",
    "backend/app/main.py",
    "backend/app/core/container.py",
    "backend/app/core/event_bus.py",
    "backend/app/contracts/socketio/events.schema.json",
    "contracts/socketio/events.schema.json",
    "backend/app/services/disposition/service.py",
    "backend/app/core/context_compressor.py",
    "backend/app/core/probe_access.py",
    "backend/app/adapters/contracts.py",
    "backend/app/adapters/registry.py",
    "backend/app/adapters/ohos_probe/ports.py",
    "backend/app/adapters/ohos_probe/agent_review.py",
    "backend/app/adapters/ohos_probe/gateway_bus.py",
    "backend/app/adapters/ohos_probe/runtime.py",
    "backend/app/adapters/ohos_probe/dispatch.py",
    "backend/app/adapters/ohos_probe/server.py",
    "backend/app/adapters/ohos_probe/approval_scope.py",
    "backend/app/adapters/ohos_probe/ioc_state.py",
    "backend/app/adapters/ohos_probe/command.py",
    "backend/app/adapters/ohos_probe/command_contract.py",
    "scripts/probe_command_inventory.py",
    "backend/app/adapters/ohos_probe/operation_catalog.py",
    "backend/app/adapters/ohos_probe/evidence_transfer.py",
    "backend/app/api/v1/connectors.py",
    "backend/tests/unit/test_phase2a_gateway.py",
    "backend/tests/unit/test_ohos_probe_command_contract.py",
    "backend/tests/unit/test_probe_command_inventory.py",
    "backend/app/adapters/ohos_probe/protocol.py",
    "backend/app/db/models/actions.py",
    "backend/app/db/models/events.py",
    "backend/app/db/models/observations.py",
    "backend/app/db/models/governance.py",
    "backend/app/db/models/incidents.py",
    "backend/app/orchestration/graph/builder.py",
    "backend/app/orchestration/graph/nodes_execute_verify.py",
    "backend/app/orchestration/graph/nodes_plan_approve.py",
    "backend/app/orchestration/lease.py",
    "backend/app/orchestration/checkpointer.py",
    "backend/app/orchestration/react_engine.py",
    "backend/app/services/cmu_scheduler.py",
    "backend/app/services/approval_engine.py",
    "backend/app/services/auto_response_policy.py",
    "backend/app/services/rollback_service.py",
    "backend/app/services/correlation_worker.py",
    "backend/app/services/events/ingest.py",
    "backend/app/services/events/service.py",
    "backend/app/services/disposition/dispatcher.py",
    "backend/app/services/disposition/reconciler.py",
    "backend/app/services/disposition/outbox_store.py",
    "backend/app/services/behavior_observation_service.py",
    "backend/app/services/decision_record_service.py",
    "backend/app/services/probe_delivery_health.py",
    "backend/Dockerfile",
    "backend/Dockerfile.openeuler",
    "backend/uv.lock",
    "backend/alembic.ini",
    "backend/migrations/env.py",
    "backend/migrations/release-head",
    "backend/app/db/release_migration.py",
    "backend/app/adapters/ohos_probe/file_writer.py",
    "backend/tests/unit/test_ohos_file_audit.py",
    "backend/tests/unit/test_ohos_probe_writer_continuity.py",
    "backend/tests/unit/test_ohos_probe_observations.py",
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
    "backend/migrations/versions/0070_ordered_evidence.py",
    "backend/migrations/versions/0071_case_continuity.py",
    "backend/migrations/versions/0072_behavior_coverage.py",
    "backend/migrations/versions/0073_soc_operations.py",
    "backend/migrations/versions/0074_receipt_consensus.py",
    "backend/migrations/versions/0075_investigation.py",
    "backend/migrations/versions/0076_transfer_scope.py",
    "backend/migrations/versions/0077_privilege_proof.py",
    "backend/migrations/versions/0078_probe_file_activity.py",
    "backend/migrations/versions/0079_shadow_coverage.py",
    "backend/migrations/versions/0080_file_activity_evidence.py",
    "backend/migrations/versions/0081_readonly_review.py",
    "backend/migrations/versions/0082_telemetry_board_index.py",
    "backend/migrations/versions/0083_telemetry_board_columns.py",
    "backend/migrations/versions/0084_investigation_closure.py",
    "backend/migrations/versions/0085_query_performance_batch4.py",
    "backend/migrations/versions/0086_review_closure.py",
    "backend/migrations/versions/0087_audit_closure.py",
    "backend/migrations/versions/0088_probe_autonomy.py",
    "backend/migrations/versions/0089_event_publication.py",
    "backend/migrations/versions/0090_session_coverage.py",
    "backend/tests/soak/__init__.py",
    "backend/tests/soak/run.py",
    "backend/tests/soak/workload.py",
    "backend/tests/unit/test_orchestration_imports.py",
    "backend/tests/unit/test_correlation_capacity.py",
    "backend/tests/unit/test_session_coverage.py",
    "backend/tests/unit/test_correlation_fairness.py",
    "backend/tests/unit/test_correlation_disconnect.py",
    "backend/tests/unit/test_site_model_recovery_b5.py",
    "backend/tests/unit/test_core_endurance.py",
    "docs/CORE_ENDURANCE.md",
    "backend/app/db/models/autonomy.py",
    "backend/app/api/v1/autonomy.py",
    "backend/app/services/fleet_circuit_breaker.py",
    "backend/app/services/probe_autonomy.py",
    "backend/app/services/autonomy_work.py",
    "backend/app/services/probe_compensation.py",
    "backend/tests/unit/test_batch4_autonomy.py",
    "backend/tests/unit/test_batch5_fleet_tools.py",
    "docs/probe-autonomy.md",
    "frontend/src/components/event/RollbackPanel.tsx",
    "frontend/tests/pages/RollbackPanel.test.tsx",
    "backend/app/db/investigation_group_schema.py",
    "backend/tests/unit/test_audit_closure_201daf7.py",
    "backend/tests/unit/test_cross_device_alert_link.py",
    "backend/tests/unit/test_late_evidence_ack.py",
    "backend/tests/unit/test_readonly_queue_batch3.py",
    "backend/tests/unit/test_batch2_pagination.py",
    "backend/tests/unit/test_batch4_health_writer.py",
    "backend/tests/unit/test_batch5_query_health.py",
    "backend/tests/unit/test_file_activity_published_members.py",
    "backend/tests/unit/test_file_source_record_id.py",
    "backend/tests/unit/test_final_release_closure.py",
    "backend/app/db/telemetry_schema.py",
    "backend/tests/unit/test_query_performance_batch4.py",
    "frontend/tests/pages/QueryPerformanceBatch4.test.tsx",
    "backend/app/services/investigation_group.py",
    "backend/tests/unit/test_investigation_closure_batch3.py",
    "backend/app/services/telemetry_board.py",
    "backend/app/services/event_alert_groups.py",
    "backend/app/services/behavior_coverage.py",
    "backend/tests/unit/test_ops_batch5.py",
    "frontend/src/components/fleet/BehaviorCoveragePanel.tsx",
    "frontend/tests/components/BehaviorCoveragePanel.test.tsx",
    "backend/app/services/readonly_review.py",
    "backend/tests/unit/test_readonly_review_batch4.py",
    "backend/app/services/file_activity_backfill.py",
    "backend/tests/unit/test_file_activity_batch1.py",
    "backend/app/services/investigation_capability.py",
    "backend/tests/unit/test_investigation_batch2.py",
    "frontend/tests/pages/IncidentFileActivity.test.tsx",
    "backend/tests/unit/test_model_cost_batch3.py",
    "backend/app/services/budget_service.py",
    "backend/app/services/shadow_weak.py",
    "frontend/src/components/fleet/AuditSourcePanel.tsx",
    "backend/tests/unit/test_file_activity_case.py",
    "backend/tests/unit/test_shadow_coverage.py",
    "backend/tests/unit/test_asset_identity.py",
    "backend/tests/unit/test_release_consistency.py",
    "backend/tests/unit/test_ohos_probe_risk_calibration.py",
    "backend/app/detection/sequences/privileges.py",
    "backend/tests/unit/test_privilege_evidence.py",
    "backend/app/detection/sequences/volume.py",
    "backend/tests/unit/test_transfer_scope.py",
    "backend/app/db/investigation_schema.py",
    "backend/app/services/repair_investigations.py",
    "backend/tests/unit/test_p0_2_p0_4_rework.py",
    "backend/app/adapters/ohos_probe/receipt_consensus.py",
    "backend/app/adapters/ohos_probe/receipt_correction.py",
    "backend/app/adapters/ohos_probe/repair_receipts.py",
    "backend/app/adapters/ohos_probe/network_evidence.py",
    "backend/tests/unit/test_receipt_consensus.py",
    "backend/app/services/correlation_health.py",
    "backend/app/services/asset_identity.py",
    "backend/app/services/shadow_governance.py",
    "backend/app/ingestion/trusted_audit.py",
    "scripts/check_release_consistency.py",
    "backend/app/services/receipt_page.py",
    "frontend/src/components/fleet/CorrelationHealth.tsx",
    "frontend/src/components/event/ReviewClock.tsx",
    "frontend/tests/components/SocOperations.test.tsx",
    "backend/tests/unit/test_soc_operations.py",
    "backend/tests/unit/test_behavior_coverage.py",
    "backend/app/detection/sequences/selection.py",
    "backend/app/detection/sequences/risk.py",
    "backend/tests/unit/test_ordered_evidence.py",
    "backend/app/services/investigation_queue.py",
    "backend/app/services/investigation_search.py",
    "frontend/src/utils/assessment.ts",
    "backend/tests/unit/test_case_continuity.py",
    "backend/app/services/incident_work.py",
    "backend/app/services/case_risk.py",
    "frontend/src/components/IncidentWorkPanel.tsx",
    "frontend/tests/pages/IncidentPublication.test.tsx",
    "backend/app/adapters/ohos_probe/execution_evidence.py",
    "backend/tests/unit/test_probe_chain_verdict.py",
    "backend/app/adapters/ohos_probe/event_clock.py",
    "backend/app/adapters/ohos_probe/telemetry_rollup.py",
    "backend/tests/unit/test_cross_session_regression.py",
    "backend/tests/unit/test_p1_4_case_workbench.py",
    "backend/tests/unit/test_ohos_probe_dual_calibration.py",
    "backend/tests/unit/test_ohos_probe_fifth.py",
    "backend/tests/unit/test_soc_unified_release.py",
    "frontend/Dockerfile",
    "frontend/pnpm-lock.yaml",
    "frontend/src/components/fleet/CollectionCoveragePanel.tsx",
    "frontend/src/pages/DeviceFleetPage.tsx",
    "frontend/src/services/fleetApi.ts",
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
            or source.name.startswith(".env")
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
        diff = sorted(k for k in files.keys() | peer.keys() if files.get(k) != peer.get(k))
        raise ValueError(f"{len(diff)} 项发行输入不同\n" + "\n".join(diff))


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
        (stage / LOCK).write_text(digest(files) + "\n")
        stage.rename(target)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, help="另一工作树的 soc 目录")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--candidate", action="store_true", help="只显示候选摘要，供审核")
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
    if not args.candidate:
        for root in roots:
            if (root / LOCK).read_text().strip() != value:
                raise ValueError(f"源码与发行摘要不同 {root}，候选摘要 {value}")
            if args.verify_head:
                subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=root, check=True)
                subprocess.run(
                    ["git", "diff", "--quiet", "--cached", "HEAD", "--"], cwd=root, check=True
                )
    if args.stage:
        freeze(ROOT, files, args.stage.absolute())
    print(value)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
