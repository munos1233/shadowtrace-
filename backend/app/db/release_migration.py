"""发行库仅升级到随镜像审核的唯一迁移头。预检不读取站点配置或连接数据库。"""

import argparse
import re
import warnings
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, text

from app.db.investigation_schema import EVIDENCE_CLOCK_0084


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
        (
            "review_id, source_tenant_id, incident_id, publication_version, evidence_fingerprint, "
            "dedupe_key, actor, reason, evidence, simulated, state, error_code, result, "
            "created_at, lease_until, finished_at",
            "incident_model_review",
        ),
        ("shadow_cursor_id, retry_at, resolved_at", "detection_rule_runtime_error"),
        ("last_success, weak_windows", "sequence_shadow_cursor"),
        ("reference_count, first_seen, last_seen", "sequence_weak_context"),
        ("cursor_id, note_id, observation_id, observed_at, user_key", "sequence_weak_member"),
        ("observation_id, queued_at, rebuild, covered_revision", "correlation_entry"),
        ("source_tenant_id, sampled_at, completed_at, stats", "correlation_progress"),
        ("observation_id, source_tenant_id, queued_at", "shadow_retry"),
        (
            "investigation_version, published_source_version, evidence_digest, primary_conflict",
            "security_event",
        ),
        (
            "admission_version, admission_fingerprint, task_mode, requested_tenant_id",
            "investigation_intent",
        ),
        ("auto_checked_at", "source_event_link"),
        ("incident_id, observation_id", "incident_background"),
        (
            "token, actor, scope, expires_at, ordered_ids, family_counts, signature",
            "queue_snapshot",
        ),
    ):
        connection.execute(text(f"SELECT {columns} FROM {table} LIMIT 0"))
    for table, name in (
        ("detection_rule_runtime_error", "ix_shadow_gap_due"),
        ("investigation_intent", "uq_investigation_intent_broker_task_id"),
        ("investigation_intent", "ix_investigation_inline_due"),
        ("source_event_link", "ix_provisional_auto_due"),
        ("incident_model_review", "ix_incident_review_history"),
        ("sequence_weak_member", "ix_weak_page"),
        ("sequence_weak_member", "ix_weak_changed"),
        ("source_object", "ix_ops_source_object"),
        ("source_object", "ix_source_object_lookup"),
        ("source_object", "ix_supporting_parent"),
        ("behavior_observation", "ix_ops_behavior_observation"),
        ("cross_domain_incident", "ix_ops_cross_domain_incident"),
    ):
        if not connection.scalar(
            text("""
            SELECT indisvalid AND indisready FROM pg_index
            WHERE indrelid = cast(:table AS regclass) AND indexrelid = to_regclass(:idx)
        """),
            {"table": table, "idx": name},
        ):
            raise ValueError(f"历史关联索引缺失或无效 {name}")

    if not connection.scalar(
        text("""
        SELECT indisvalid AND indisready AND indisunique AND indnkeyatts=1
            AND pg_get_indexdef(indexrelid,1,true)='dedupe_key'
            AND pg_get_expr(indpred,indrelid) = '(state <> ''failed''::text)'
        FROM pg_index WHERE indrelid='incident_model_review'::regclass
          AND indexrelid=to_regclass('uq_incident_review_active')
    """)
    ):
        raise ValueError("案件研判去重索引缺失或无效")

    if not connection.scalar(
        text("""
        SELECT indisvalid AND indisready AND indisunique AND indnkeyatts=1
            AND pg_get_indexdef(indexrelid,1,true)='event_id'
            AND pg_get_expr(indpred,indrelid) = '((role)::text = ''primary''::text)'
        FROM pg_index WHERE indrelid='source_event_link'::regclass
          AND indexrelid=to_regclass('uq_current_primary')
    """)
    ):
        raise ValueError("事件当前主来源唯一索引缺失或无效")

    for name in (
        "ix_audit_session_window",
        "ix_audit_read_history",
        "ix_audit_health_observed_at",
        "ix_audit_health_ingested_at",
    ):
        if not connection.scalar(
            text("""
            SELECT indisvalid AND indisready FROM pg_index
            WHERE indrelid = 'behavior_observation'::regclass AND indexrelid = to_regclass(:idx)
        """),
            {"idx": name},
        ):
            raise ValueError(f"历史关联索引缺失或无效 {name}")

    if not connection.scalar(
        text("""
        SELECT EXISTS (
            SELECT FROM pg_trigger JOIN pg_proc ON pg_proc.oid=tgfoid
            WHERE tgrelid='security_event'::regclass AND tgname='soc_evidence_version'
              AND tgenabled IN ('O','A') AND NOT tgisinternal
              AND tgfoid='soc_evidence_clock()'::regprocedure
              AND tgtype=19 AND prosrc=:clock
        )
    """),
        {"clock": EVIDENCE_CLOCK_0084.split("$$")[1]},
    ):
        raise ValueError("调查证据版本触发器缺失、停用或未升级")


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
