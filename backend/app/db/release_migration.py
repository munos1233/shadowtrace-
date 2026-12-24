"""发行库仅升级到随镜像审核的唯一迁移头。预检不读取站点配置或连接数据库。"""

import argparse
import re
import warnings
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, text


def release_target(config: Config) -> str:
    script = ScriptDirectory.from_config(config)
    pin = (Path(script.dir) / "release-head").read_text().strip()
    if not re.fullmatch(r"[0-9]{4}_[a-z0-9_]{1,59}", pin):
        raise ValueError("发行迁移目标格式无效")
    # 重复的 revision 可能被 Alembic 以警告形式覆盖。此时也必须拒绝发行。
    with warnings.catch_warnings():
        warnings.simplefilter("error", UserWarning)
        heads = script.get_heads()
        if heads != [pin] or len(script.get_bases()) != 1:
            raise ValueError(f"迁移图与发行目标不一致，预期 {pin}，实际 {heads}")
        # 完整解析祖先，拒绝断链或游离的迁移。
        list(script.walk_revisions())
    return pin


def verify_schema(connection: Connection, heads: tuple[str, ...], target: str) -> None:
    if heads != (target,):
        raise ValueError(f"数据库版本不一致，预期 {target}，实际 {heads}")
    # 已盖章的旧库也要读回关键结构，防止只改版本号就被视作成功。
    connection.execute(
        text("""
        SELECT identity_scope, risk_score, risk_level, risk_reasons, baseline_state,
               context_version, context_hash, work_owner, work_due_at, work_floor
        FROM cross_domain_incident LIMIT 0
    """)
    )
    connection.execute(
        text("""
        SELECT source_tenant_id, incident_id, publication_version, revision, actor, owner,
               operation, state, reason, details, created_at FROM incident_work_log LIMIT 0
    """)
    )
    for columns, table in (
        ("activity_id, device_id, writer, assessment, state", "probe_file_activity_case"),
        ("shadow_cursor_id, retry_at, resolved_at", "detection_rule_runtime_error"),
        ("last_success, weak_windows", "sequence_shadow_cursor"),
        ("reference_count, first_seen, last_seen", "sequence_weak_context"),
        ("cursor_id, note_id, observation_id, observed_at, user_key", "sequence_weak_member"),
        ("observation_id, queued_at, rebuild", "correlation_entry"),
        ("source_tenant_id, sampled_at, completed_at, stats", "correlation_progress"),
        ("observation_id, source_tenant_id, queued_at", "shadow_retry"),
        ("work_owner, work_due_at, work_floor, recheck_pending", "probe_incident"),
        ("investigation_version", "security_event"),
        (
            "source_tenant_id, command_id, event_id, incident_ids, binding, actor, pending",
            "incident_obligation",
        ),
        ("incident_id, observation_id", "incident_background"),
        (
            "token, actor, scope, expires_at, ordered_ids, family_counts, signature",
            "queue_snapshot",
        ),
    ):
        connection.execute(text(f"SELECT {columns} FROM {table} LIMIT 0"))
    for table, name in (
        ("probe_file_activity_case", "ix_probe_file_activity_scope"),
        ("probe_file_activity_case", "ix_probe_file_activity_directory"),
        ("detection_rule_runtime_error", "ix_shadow_gap_due"),
        ("sequence_weak_member", "ix_weak_page"),
        ("sequence_weak_member", "ix_weak_changed"),
        ("incident_obligation", "ix_obligation_cases"),
        ("incident_obligation", "ix_obligation_event"),
        ("incident_work_log", "ix_work_other_responses"),
        ("incident_work_log", "ix_work_response_command"),
        ("source_object", "ix_ops_source_object"),
        ("source_object", "ix_ops_probe_history"),
        ("probe_incident", "ix_ops_probe_incident"),
        ("cross_domain_incident", "ix_ops_cross_domain_incident"),
        ("shadow_retry", "ix_shadow_retry_queue"),
        ("behavior_observation", "ix_ops_behavior_observation"),
        ("behavior_observation", "ix_audit_session_window"),
        ("behavior_observation", "ix_audit_read_history"),
        ("behavior_observation", "ix_audit_health_observed_at"),
        ("behavior_observation", "ix_audit_health_ingested_at"),
    ):
        if not connection.scalar(
            text("""
            SELECT indisvalid AND indisready FROM pg_index
            WHERE indrelid = to_regclass(:tbl) AND indexrelid = to_regclass(:idx)
        """),
            {"idx": name, "tbl": table},
        ):
            raise ValueError(f"历史关联索引缺失或无效 {name}")
    if not connection.scalar(
        text("""
        SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='security_event'::regclass
        AND tgname='soc_evidence_version' AND tgenabled IN ('O','A'))
    """)
    ):
        raise ValueError("调查证据版本触发器不可用")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="仅核对发行目标和迁移图")
    mode.add_argument("--upgrade", action="store_true", help="升级并在提交前读回版本和关键结构")
    args = parser.parse_args()
    cfg = Config("alembic.ini")
    target = release_target(cfg)
    if args.upgrade:
        cfg.attributes["release_target"] = target
        command.upgrade(cfg, target)
        if not cfg.attributes.get("release_verified"):
            raise RuntimeError("迁移环境未完成发行读回")
    print(target)


if __name__ == "__main__":
    main()
