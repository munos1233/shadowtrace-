"""Application settings (pydantic-settings)."""

import json
import os
from enum import StrEnum
from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.errors import ConfigurationError
from app.models.workflow import AUTO_APPROVABLE_ACTION_LEVELS, parse_action_level_label

_ModeField = Literal[
    "source_mode",
    "tool_mode",
    "disposition_mode",
    "disposition_adapter_kind",
    "llm_mode",
    "embedding_mode",
]

# Documented mock runtime modes (README / 工程实施拆解方案). Substring checks like
# ``"mock" in value`` are forbidden — they false-positive on values such as
# ``not_mock`` or ``mockish`` (ISSUE-344 / #987).
_MOCK_MODE_VALUES: dict[_ModeField, frozenset[str]] = {
    "source_mode": frozenset({"mock", "mock_xdr"}),
    "tool_mode": frozenset({"mock"}),
    "disposition_mode": frozenset({"mock", "mock_xdr"}),
    "disposition_adapter_kind": frozenset({"mock"}),
    "llm_mode": frozenset({"mock"}),
    "embedding_mode": frozenset({"mock"}),
}


def _normalize_mode_value(value: str) -> str:
    return value.strip().lower()


def is_mock_disposition_mode(value: str) -> bool:
    """Return True when *value* is an explicit mock disposition mode."""
    return _normalize_mode_value(value) in _MOCK_MODE_VALUES["disposition_mode"]


def is_mock_source_mode(value: str) -> bool:
    """Return True when *value* is an explicit mock source mode or product."""
    return _normalize_mode_value(value) in _MOCK_MODE_VALUES["source_mode"]


def is_mock_tool_mode(value: str) -> bool:
    """Return True when *value* is an explicit mock tool mode."""
    return _normalize_mode_value(value) in _MOCK_MODE_VALUES["tool_mode"]


def _looks_mock(value: str, field: _ModeField) -> bool:
    """Return True when *value* is a documented mock mode for *field*."""
    return _normalize_mode_value(value) in _MOCK_MODE_VALUES[field]


class TaskMode(StrEnum):
    """Investigation execution mode; volatile mode is non-production only."""

    BACKGROUND = "background"
    CELERY = "celery"


class SiteModelPrice(BaseModel):
    """运营方按部署模型声明的每千 token 美元单价。"""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, allow_inf_nan=False)
    prompt_per_1k: float = Field(gt=0, le=1_000_000)
    completion_per_1k: float = Field(gt=0, le=1_000_000)
    price_version: str = Field(pattern=r"^[a-zA-Z0-9_.-]{1,64}$")


def _acl_table(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if not _acl_key(key) or key in result:
            raise ValueError("SOC_DEVICE_GRANTS 不允许重复键或无效标识")
        result[key] = value
    return result


def _acl_key(value: object) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= 256
        and value == value.strip()
        and value != "*"
        and value.isprintable()
    )


@lru_cache(maxsize=4)
def configured_grants(raw: str) -> dict[tuple[str, str], frozenset[str]]:
    """仅由站点配置授予。配置缺失与显式空授权的含义不同。"""
    data = json.loads(raw, object_pairs_hook=_acl_table)
    if not isinstance(data, dict):
        raise ValueError("SOC_DEVICE_GRANTS 必须是组织到账号的授权表")
    grants = {}
    for tenant, users in data.items():
        if not isinstance(users, dict):
            raise ValueError("SOC_DEVICE_GRANTS 必须按账号授权")
        for subject, ids in users.items():
            if not isinstance(ids, list) or len(ids) > 10000 or not all(_acl_key(k) for k in ids):
                raise ValueError("SOC_DEVICE_GRANTS 必须提供明确的设备列表")
            grants[(tenant, subject)] = frozenset(ids)
    return grants


def _directory_key(value: object) -> bool:
    return (
        isinstance(value, str)
        and _acl_key(value)
        and not any(ch.isspace() or ch in "*?" for ch in value)
    )


@lru_cache(maxsize=4)
def configured_investigators(raw: str) -> dict[str, frozenset[str]]:
    """可信值班名册按组织封闭，不能从请求携带的显示名或历史操作推导。"""

    def checked(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for tenant, users in pairs:
            if not _directory_key(tenant) or tenant in result:
                raise ValueError("SOC_INVESTIGATORS 组织无效或重复")
            result[tenant] = users
        return result

    if len(raw) > 1_048_576:
        raise ValueError("SOC_INVESTIGATORS 名册过大")
    data = json.loads(raw, object_pairs_hook=checked)
    if not isinstance(data, dict):
        raise ValueError("SOC_INVESTIGATORS 必须按组织提供名册")
    result = {}
    for tenant, users in data.items():
        if (
            not isinstance(users, list)
            or len(users) > 10000
            or not all(_directory_key(user) for user in users)
            or len(set(users)) != len(users)
        ):
            raise ValueError("SOC_INVESTIGATORS 调查员无效或重复")
        result[tenant] = frozenset(users)
    return result


class Settings(BaseSettings):
    """Runtime configuration. Defaults target Docker Compose service names."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    app_version: str = Field(default="0.1.0", alias="APP_VERSION")
    app_env: str = Field(default="development", alias="APP_ENV")
    trusted_auth_proxy_enabled: bool = Field(
        default=False,
        alias="TRUSTED_AUTH_PROXY_ENABLED",
    )
    trusted_proxy_allowlist: str = Field(default="", alias="TRUSTED_PROXY_ALLOWLIST")
    soc_device_grants: str | None = Field(default=None, alias="SOC_DEVICE_GRANTS", repr=False)

    soc_investigators: str | None = Field(default=None, alias="SOC_INVESTIGATORS", repr=False)

    @field_validator("soc_investigators")
    @classmethod
    def _check_investigators(cls, raw: str | None) -> str | None:
        if raw is not None:
            configured_investigators(raw)
        return raw

    @field_validator("soc_device_grants")
    @classmethod
    def _check_device_grants(cls, raw: str | None) -> str | None:
        if raw is not None:
            configured_grants(raw)
        return raw

    socketio_cors_allowed_origins: str = Field(
        default="",
        alias="SOCKETIO_CORS_ALLOWED_ORIGINS",
        description=(
            "Comma-separated Origin allowlist for Socket.IO handshakes (ISSUE-258). "
            "Non-production defaults to local dev origins when unset; production "
            "requires an explicit non-wildcard list."
        ),
    )

    database_url: str = Field(
        default="postgresql+asyncpg://shadowtrace:shadowtrace@postgres:5432/shadowtrace",
        alias="DATABASE_URL",
    )
    redis_url: str = Field(default="redis://redis:6379/0", alias="REDIS_URL")

    opensearch_enabled: bool = Field(default=False, alias="OPENSEARCH_ENABLED")
    opensearch_url: str = Field(default="http://opensearch:9200", alias="OPENSEARCH_URL")
    opensearch_index_prefix: str = Field(default="shadowtrace", alias="OPENSEARCH_INDEX_PREFIX")

    source_mode: str = Field(default="mock_xdr", alias="SOURCE_MODE")
    adapter_name: str = Field(default="", alias="SOC_ADAPTER_NAME")
    adapter_version: str = Field(default="", alias="SOC_ADAPTER_VERSION")
    adapter_tenant: str = Field(default="", alias="SOC_ADAPTER_TENANT")
    adapter_connector: str = Field(default="", alias="SOC_ADAPTER_CONNECTOR")
    adapter_operations: str = Field(default="", alias="SOC_ADAPTER_OPERATIONS")

    source_read_only: bool = Field(default=True, alias="SOURCE_READ_ONLY")

    tool_mode: str = Field(default="mock", alias="TOOL_MODE")

    disposition_mode: str = Field(default="mock_xdr", alias="DISPOSITION_MODE")
    disposition_adapter_kind: str = Field(default="mock", alias="DISPOSITION_ADAPTER_KIND")
    disposition_base_url: str = Field(default="", alias="DISPOSITION_BASE_URL")
    disposition_credential_ref: str = Field(default="", alias="DISPOSITION_CREDENTIAL_REF")

    shared_credential_scope_verified: bool = Field(
        default=False,
        alias="SHARED_CREDENTIAL_SCOPE_VERIFIED",
    )

    allow_xdr_writeback: bool = Field(default=False, alias="ALLOW_XDR_WRITEBACK")
    allow_live_side_effects: bool = Field(
        default=False,
        alias="ALLOW_LIVE_SIDE_EFFECTS",
        description=(
            "When true, permits registering non-simulated ToolProvider adapters "
            "(TOOL_MODE live/mixed). Does not unblock ActionExecution; see "
            "BLOCK_LIVE_ACTION_EXECUTION."
        ),
    )
    block_live_action_execution: bool = Field(
        default=False,
        alias="BLOCK_LIVE_ACTION_EXECUTION",
        description=(
            "ISSUE-059 P0 freeze: when true, ActionExecution.execute_plan and "
            "writeback side-effect delivery are fail-closed. Independent of "
            "ALLOW_LIVE_SIDE_EFFECTS (tool adapter registration gate)."
        ),
    )
    writeback_field_allowlist: str = Field(
        default="status,disposition,comment",
        alias="WRITEBACK_FIELD_ALLOWLIST",
    )
    writeback_max_retries: int = Field(default=5, alias="WRITEBACK_MAX_RETRIES")
    writeback_lookup_poll_interval_s: float = Field(
        default=1.0, alias="WRITEBACK_LOOKUP_POLL_INTERVAL_S"
    )
    outbox_delivery_reconcile_enabled: bool = Field(
        default=True,
        alias="OUTBOX_DELIVERY_RECONCILE_ENABLED",
        description="Periodically deliver READY/retryable disposition outboxes in Celery mode.",
    )
    outbox_delivery_reconcile_interval_s: float = Field(
        default=5.0,
        ge=1.0,
        alias="OUTBOX_DELIVERY_RECONCILE_INTERVAL_S",
    )
    outbox_delivery_batch_size: int = Field(
        default=50,
        ge=1,
        le=1000,
        alias="OUTBOX_DELIVERY_BATCH_SIZE",
    )
    simulation_enabled: bool = Field(default=True, alias="SIMULATION_ENABLED")

    llm_mode: str = Field(default="mock", alias="LLM_MODE")
    llm_api_base_url: str = Field(default="", alias="LLM_API_BASE_URL")
    llm_api_key: str = Field(default="", alias="LLM_API_KEY")
    llm_primary_model: str = Field(default="mock-model", alias="LLM_PRIMARY_MODEL")
    llm_fallback_models: str = Field(default="", alias="LLM_FALLBACK_MODELS")
    llm_timeout_seconds: int = Field(default=90, alias="LLM_TIMEOUT_SECONDS")
    llm_model_prices: dict[str, SiteModelPrice] = Field(
        default_factory=dict, max_length=64, alias="LLM_MODEL_PRICES"
    )

    @field_validator("llm_model_prices")
    @classmethod
    def validate_site_prices(cls, prices: dict[str, SiteModelPrice]) -> dict[str, SiteModelPrice]:
        for name in prices:
            if (
                not name
                or len(name) > 256
                or name.strip() != name
                or "," in name
                or name.lower() in {"mock", "mock-model", "fixture-model"}
            ):
                raise ValueError("模型定价必须指定独立、非模拟的部署名")
        return prices

    tenant_daily_token_budget: int = Field(default=5_000_000, alias="TENANT_DAILY_TOKEN_BUDGET")
    device_burst_token_budget: int = Field(default=200_000, alias="DEVICE_BURST_TOKEN_BUDGET")
    manual_review_reserve_tokens: int = Field(default=20_000, alias="MANUAL_REVIEW_RESERVE_TOKENS")
    structured_prompt_fast_fail: bool = Field(
        default=False,
        alias="STRUCTURED_PROMPT_FAST_FAIL",
        description=(
            "ISSUE-251: when true, all structured prompt_keys use the short "
            "demo/eval timeout (15s). When false, only triage_extract / "
            "query_rewrite keep 15s; plan/risk/response/storyline inherit "
            "LLM_TIMEOUT_SECONDS."
        ),
    )
    llm_probe_enabled: bool = Field(default=False, alias="LLM_PROBE_ENABLED")
    llm_probe_ttl_seconds: int = Field(default=60, alias="LLM_PROBE_TTL_SECONDS")
    llm_probe_method: str = Field(default="chat", alias="LLM_PROBE_METHOD")
    llm_required: bool = Field(default=False, alias="LLM_REQUIRED")
    triage_llm_event_type_fallback: bool = Field(
        default=False,
        alias="TRIAGE_LLM_EVENT_TYPE_FALLBACK",
        description=(
            "When true, adopt validated LLM event_type only if source+heuristic "
            "both resolve to OTHER (ISSUE-197)."
        ),
    )
    triage_rewrite_event_type: bool = Field(
        default=True,
        alias="TRIAGE_REWRITE_EVENT_TYPE",
        description=(
            "When true, after triage persists triage_result, rewrite "
            "SecurityEvent.event_type so list/detail match (ISSUE-211). "
            "Skipped during EXECUTING_RESPONSE/VERIFYING without 409."
        ),
    )
    report_quality_gate_enforced: bool = Field(
        default=True,
        alias="REPORT_QUALITY_GATE_ENFORCED",
        description=(
            "When true, POST /events/{id}/report rejects incomplete_placeholder "
            "reports unless force=true (ISSUE-212). When false, warn only."
        ),
    )
    llm_audit_window_minutes: int = Field(default=60, alias="LLM_AUDIT_WINDOW_MINUTES")
    event_chat_enabled: bool = Field(default=True, alias="EVENT_CHAT_ENABLED")
    decision_rationale_mode: str = Field(
        default="structured",
        alias="DECISION_RATIONALE_MODE",
        description=(
            "ISSUE-243: off|structured|short_text. Structured decision briefs are "
            "always synthesized; short_text may add a bounded redacted fallback "
            "into decision basis (never restores CoT keys). Production forbids "
            "short_text."
        ),
    )

    @field_validator("llm_probe_method", mode="before")
    @classmethod
    def validate_llm_probe_method(cls, value: object) -> str:
        normalized = str(value or "chat").strip().lower()
        if normalized not in {"chat", "models"}:
            raise ValueError("LLM_PROBE_METHOD must be 'chat' or 'models'")
        return normalized

    @field_validator("decision_rationale_mode", mode="before")
    @classmethod
    def validate_decision_rationale_mode(cls, value: object) -> str:
        normalized = str(value or "structured").strip().lower()
        if normalized not in {"off", "structured", "short_text"}:
            raise ValueError("DECISION_RATIONALE_MODE must be 'off', 'structured', or 'short_text'")
        return normalized

    embedding_mode: str = Field(default="mock", alias="EMBEDDING_MODE")
    embedding_api_base_url: str = Field(default="", alias="EMBEDDING_API_BASE_URL")
    embedding_api_key: str = Field(default="", alias="EMBEDDING_API_KEY")
    embedding_model_id: str = Field(default="mock-embedder", alias="EMBEDDING_MODEL_ID")
    embedding_release_id: str = Field(default="mock-v1", alias="EMBEDDING_RELEASE_ID")
    embedding_dimension: int = Field(default=1024, alias="EMBEDDING_DIMENSION")
    embedding_distance_metric: str = Field(default="cosine", alias="EMBEDDING_DISTANCE_METRIC")
    embedding_normalization: str = Field(default="unit_l2", alias="EMBEDDING_NORMALIZATION")
    embedding_content_schema_version: str = Field(
        default="1", alias="EMBEDDING_CONTENT_SCHEMA_VERSION"
    )
    embedding_preprocess_schema_version: str = Field(
        default="1",
        alias="EMBEDDING_PREPROCESS_SCHEMA_VERSION",
    )
    embedding_config_hash: str = Field(default="", alias="EMBEDDING_CONFIG_HASH")
    embedding_max_batch_size: int = Field(default=64, alias="EMBEDDING_MAX_BATCH_SIZE")
    embedding_timeout_seconds: float = Field(default=30.0, alias="EMBEDDING_TIMEOUT_SECONDS")

    rerank_mode: str = Field(default="mock", alias="RERANK_MODE")
    rerank_api_base_url: str = Field(default="", alias="RERANK_API_BASE_URL")
    rerank_api_key: str = Field(default="", alias="RERANK_API_KEY")
    rerank_model_id: str = Field(default="", alias="RERANK_MODEL_ID")
    rerank_timeout_seconds: float = Field(default=15.0, alias="RERANK_TIMEOUT_SECONDS")
    rerank_min_score: float = Field(default=0.0, alias="RERANK_MIN_SCORE")

    @field_validator("rerank_mode", mode="before")
    @classmethod
    def validate_rerank_mode(cls, value: object) -> str:
        normalized = str(value or "mock").strip().lower()
        if normalized not in {"mock", "remote", "off"}:
            raise ValueError("RERANK_MODE must be 'mock', 'remote', or 'off'")
        return normalized

    @model_validator(mode="after")
    def coerce_remote_rerank_when_embedding_is_mock(self) -> "Settings":
        """Hash vectors + Cross-Encoder has no precision (plan §4). Gold path stays mock."""
        if self.embedding_mode.strip().lower() == "mock" and self.rerank_mode == "remote":
            self.rerank_mode = "mock"
        return self

    retrieval_default_tenant_id: str = Field(default="local", alias="RETRIEVAL_DEFAULT_TENANT_ID")
    retrieval_fixture_fallback: bool = Field(default=False, alias="RETRIEVAL_FIXTURE_FALLBACK")
    playbook_fixture_fallback: bool = Field(default=False, alias="PLAYBOOK_FIXTURE_FALLBACK")
    execution_job_fixture_enabled: bool = Field(
        default=False,
        alias="EXECUTION_JOB_FIXTURE_ENABLED",
        description=(
            "When true, GET /execution-jobs/{job_id} may serve the explicit "
            "demo fixture job-0a1b2c3d for contract/demo tests. Forbidden in production."
        ),
    )
    playbook_release_require_active: bool = Field(
        default=False,
        alias="PLAYBOOK_RELEASE_REQUIRE_ACTIVE",
        description="When true, playbook_kb retrieval requires an active playbook release",
    )
    playbook_required: bool = Field(
        default=False,
        alias="PLAYBOOK_REQUIRED",
        description=(
            "Demo/ops health gate: when true, /health returns 503 if "
            "playbook_resources.status != ready. Does not refuse investigations "
            "(investigation stack stays fail-soft)."
        ),
    )
    org_context_seed_path: str = Field(
        default="",
        alias="ORG_CONTEXT_SEED_PATH",
        description=(
            "Optional JSON file of tenant org_context records. Production default "
            "seed stays empty; set this to load customer allowlists/windows."
        ),
    )
    change_window_baseline_path: str = Field(
        default="",
        alias="CHANGE_WINDOW_BASELINE_PATH",
        description=(
            "ISSUE-313: explicit path to change_windows.json. When empty, "
            "resolve via container default (/app/data/organization/...) or "
            "repository data/organization/... walk-up."
        ),
    )
    change_window_baseline_required: bool = Field(
        default=False,
        alias="CHANGE_WINDOW_BASELINE_REQUIRED",
        description=(
            "When true in production, missing/invalid baseline or required tenant "
            "entries fail startup and may surface as HTTP 503 on /health."
        ),
    )
    change_window_baseline_required_tenants: str = Field(
        default="",
        alias="CHANGE_WINDOW_BASELINE_REQUIRED_TENANTS",
        description=(
            "Comma-separated tenant_ids that must exist in the baseline when "
            "CHANGE_WINDOW_BASELINE_REQUIRED=true (e.g. tenant-demo)."
        ),
    )
    knowledge_release_require_active: bool = Field(
        default=False,
        alias="KNOWLEDGE_RELEASE_REQUIRE_ACTIVE",
        description="When true, attack_kb retrieval requires an active knowledge release",
    )

    tool_call_compatibility_path_enabled: bool = Field(
        default=True,
        alias="TOOL_CALL_COMPATIBILITY_PATH_ENABLED",
        description="Enable named compatibility path for fixed Evidence queries",
    )
    tool_call_grant_required: bool = Field(
        default=False,
        alias="TOOL_CALL_GRANT_REQUIRED",
        description="When true, ReAct dynamic tool calls require BoundToolExecutor",
    )
    tool_call_grant_policy_version: str = Field(
        default="tool-grant-v1",
        alias="TOOL_CALL_GRANT_POLICY_VERSION",
    )
    tool_call_compatibility_sunset: str = Field(
        default="2026-12-31",
        alias="TOOL_CALL_COMPATIBILITY_SUNSET",
    )

    budget_enabled: bool = Field(default=True, alias="BUDGET_ENABLED")
    global_token_budget: int = Field(default=1_000_000, alias="GLOBAL_TOKEN_BUDGET")
    event_token_budget: int = Field(default=100_000, alias="EVENT_TOKEN_BUDGET")
    event_cost_budget_usd: float = Field(default=5.0, alias="EVENT_COST_BUDGET_USD")
    per_agent_token_cap: int = Field(default=20_000, alias="PER_AGENT_TOKEN_CAP")
    quality_judge_enabled: bool = Field(
        default=False,
        alias="QUALITY_JUDGE_ENABLED",
        description=(
            "Optional LLM-judge calibration for OutputQualityEvaluator (ISSUE-065). "
            "Default false for cost; enable only in eval / Live audit profiles."
        ),
    )
    output_quality_blocking: bool = Field(
        default=False,
        alias="OUTPUT_QUALITY_BLOCKING",
        description=(
            "When true, OutputQualityEvaluator failures block downstream investigation "
            "nodes. Default false — P0 must not halt on evaluator outages (ISSUE-309). "
            "Adversarial / demo-full-loop CI keeps this false and surfaces scores via "
            "the adversarial audit unscored bucket; opt in locally for blocking drills "
            "(ISSUE-347)."
        ),
    )
    guardrail_mode: str = Field(default="enforce", alias="GUARDRAIL_MODE")
    wm_strict: bool = Field(default=True, alias="WM_STRICT")

    orchestration_mode: str = Field(default="graph", alias="ORCHESTRATION_MODE")
    react_enabled: bool = Field(default=False, alias="REACT_ENABLED")
    react_shadow_pivot_enabled: bool = Field(
        default=False,
        alias="REACT_SHADOW_PIVOT_ENABLED",
        description="Enable shadow-isolated ReAct mock query pivot (ISSUE-135)",
    )
    react_shadow_max_steps: int = Field(
        default=5,
        alias="REACT_SHADOW_MAX_STEPS",
        ge=1,
        le=20,
    )
    react_shadow_max_tool_calls: int = Field(
        default=5,
        alias="REACT_SHADOW_MAX_TOOL_CALLS",
        ge=0,
        le=50,
    )
    super_agent_transition_max_retries: int = Field(
        default=3,
        alias="SUPER_AGENT_TRANSITION_MAX_RETRIES",
        ge=0,
        le=10,
        description="Bounded retries for transient SuperAgent EventStatus transitions (ISSUE-234)",
    )
    super_agent_transition_retry_backoff_seconds: float = Field(
        default=0.2,
        alias="SUPER_AGENT_TRANSITION_RETRY_BACKOFF_SECONDS",
        ge=0.0,
        le=60.0,
        description="Initial backoff seconds between SuperAgent transition retries (ISSUE-234)",
    )
    react_shadow_retention_hours: int = Field(
        default=168,
        alias="REACT_SHADOW_RETENTION_HOURS",
        ge=1,
        le=720,
    )
    checkpoint_attempt_redis_recovery: bool = Field(
        default=False,
        alias="CHECKPOINT_ATTEMPT_REDIS_RECOVERY",
        description=(
            "When true, periodically probe Redis after checkpoint memory fallback; "
            "only new thread_ids resume Redis persistence (pinned threads stay in-memory)."
        ),
    )
    checkpoint_redis_recovery_interval_seconds: float = Field(
        default=30.0,
        alias="CHECKPOINT_REDIS_RECOVERY_INTERVAL_SECONDS",
        ge=5.0,
        le=600.0,
    )
    checkpoint_fallback_reminder_interval_seconds: float = Field(
        default=300.0,
        alias="CHECKPOINT_FALLBACK_REMINDER_INTERVAL_SECONDS",
        ge=60.0,
        le=3600.0,
    )
    budget_attempt_redis_recovery: bool = Field(
        default=True,
        alias="BUDGET_ATTEMPT_REDIS_RECOVERY",
        description=(
            "When true, probe Redis after budget/reservation memory fallback; "
            "new events/grants resume Redis counters (pinned ones stay in-memory)."
        ),
    )
    budget_redis_recovery_interval_seconds: float = Field(
        default=5.0,
        alias="BUDGET_REDIS_RECOVERY_INTERVAL_SECONDS",
        ge=0.0,
        le=600.0,
    )
    action_execution_lease_seconds: float = Field(
        default=300.0,
        alias="ACTION_EXECUTION_LEASE_SECONDS",
        ge=30.0,
        le=3600.0,
    )
    # 受理后的效果读回时限独立于执行租约。超期只进入复核，不重新下发。
    entity_effect_timeout_seconds: int = Field(
        default=900, ge=1, le=604800, alias="ENTITY_EFFECT_TIMEOUT_SECONDS"
    )
    action_execution_max_attempts: int = Field(
        default=5,
        alias="ACTION_EXECUTION_MAX_ATTEMPTS",
        ge=1,
        le=20,
    )
    action_execution_reconcile_enabled: bool = Field(
        default=True,
        alias="ACTION_EXECUTION_RECONCILE_ENABLED",
    )
    action_execution_reconcile_interval_s: float = Field(
        default=60.0,
        alias="ACTION_EXECUTION_RECONCILE_INTERVAL_S",
        ge=10.0,
        le=600.0,
    )
    outbox_max_attempts: int = Field(
        default=5,
        alias="OUTBOX_MAX_ATTEMPTS",
        ge=1,
        le=50,
    )
    outbox_retry_backoff_seconds: float = Field(
        default=30.0,
        alias="OUTBOX_RETRY_BACKOFF_SECONDS",
        ge=1.0,
        le=3600.0,
    )
    outbox_retry_backoff_max_seconds: float = Field(
        default=900.0,
        alias="OUTBOX_RETRY_BACKOFF_MAX_SECONDS",
        ge=30.0,
        le=86400.0,
    )
    task_mode: TaskMode = Field(default=TaskMode.BACKGROUND, alias="TASK_MODE")

    @field_validator("task_mode", mode="before")
    @classmethod
    def normalize_task_mode(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    celery_broker_url: str = Field(default="", alias="CELERY_BROKER_URL")
    approval_timeout_minutes: int = Field(default=30, alias="APPROVAL_TIMEOUT_MINUTES")

    ingestion_scheduler_enabled: bool = Field(default=False, alias="INGESTION_SCHEDULER_ENABLED")
    ingestion_poll_interval_s: int = Field(default=60, alias="INGESTION_POLL_INTERVAL_S", ge=1)

    ingestion_max_pages: int = Field(default=64, alias="INGESTION_MAX_PAGES", ge=1, le=4096)
    ingestion_poll_budget_s: float = Field(default=30, alias="INGESTION_POLL_BUDGET_S", gt=0, le=90)
    ingestion_overlap_s: int = Field(default=0, alias="INGESTION_OVERLAP_S", ge=0, le=86400)

    behavior_observation_retry_enabled: bool = Field(
        default=False,
        alias="BEHAVIOR_OBSERVATION_RETRY_ENABLED",
    )
    behavior_observation_retry_interval_s: int = Field(
        default=120,
        alias="BEHAVIOR_OBSERVATION_RETRY_INTERVAL_S",
        ge=60,
        le=300,
    )
    behavior_observation_retry_batch_limit: int = Field(
        default=50,
        alias="BEHAVIOR_OBSERVATION_RETRY_BATCH_LIMIT",
        ge=1,
        le=200,
    )

    detection_governance_expire_enabled: bool = Field(
        default=True,
        alias="DETECTION_GOVERNANCE_EXPIRE_ENABLED",
    )
    detection_governance_expire_interval_s: int = Field(
        default=3600,
        alias="DETECTION_GOVERNANCE_EXPIRE_INTERVAL_S",
        ge=300,
        le=86400,
    )

    auto_investigate_enabled: bool = Field(default=True, alias="AUTO_INVESTIGATE_ENABLED")
    auto_investigate_min_severity: str = Field(
        default="medium",
        alias="AUTO_INVESTIGATE_MIN_SEVERITY",
    )
    auto_investigate_event_types: str = Field(default="", alias="AUTO_INVESTIGATE_EVENT_TYPES")
    auto_investigate_provisional_window_s: int = Field(
        default=300,
        alias="AUTO_INVESTIGATE_PROVISIONAL_WINDOW_S",
        ge=0,
    )
    auto_investigate_claim_lease_s: int = Field(
        default=30,
        alias="AUTO_INVESTIGATE_CLAIM_LEASE_S",
        ge=5,
    )
    auto_investigate_max_attempts: int = Field(
        default=5,
        alias="AUTO_INVESTIGATE_MAX_ATTEMPTS",
        ge=1,
    )
    auto_investigate_dispatch_interval_s: int = Field(
        default=15,
        alias="AUTO_INVESTIGATE_DISPATCH_INTERVAL_S",
        ge=5,
    )
    auto_investigate_reconcile_interval_s: int = Field(
        default=60,
        alias="AUTO_INVESTIGATE_RECONCILE_INTERVAL_S",
        ge=10,
    )
    auto_investigate_materialize_batch_size: int = Field(
        default=20,
        alias="AUTO_INVESTIGATE_MATERIALIZE_BATCH_SIZE",
        ge=1,
    )
    graph_resume_intent_dispatch_interval_s: int = Field(
        default=15,
        alias="GRAPH_RESUME_INTENT_DISPATCH_INTERVAL_S",
        ge=5,
    )
    graph_resume_intent_reconcile_interval_s: int = Field(
        default=60,
        alias="GRAPH_RESUME_INTENT_RECONCILE_INTERVAL_S",
        ge=10,
    )

    auto_response_enabled: bool = Field(default=False, alias="AUTO_RESPONSE_ENABLED")
    auto_response_min_severity: str = Field(
        default="high",
        alias="AUTO_RESPONSE_MIN_SEVERITY",
    )
    auto_response_max_auto_level: str = Field(
        default="L1",
        alias="AUTO_RESPONSE_MAX_AUTO_LEVEL",
    )
    auto_response_event_types: str = Field(default="", alias="AUTO_RESPONSE_EVENT_TYPES")

    memory_enqueue_after_analysis: bool = Field(
        default=True,
        alias="MEMORY_ENQUEUE_AFTER_ANALYSIS",
        description=(
            "When true, MemoryAgent may enqueue profile candidates after "
            "analysis-only completion (REPORTING + analysis_only_complete or "
            "generated report). fp_rule / history_case candidates still require "
            "CLOSED. Set false to fall back to CLOSED-only scheduling (ISSUE-208)."
        ),
    )

    neo4j_enabled: bool = Field(default=False, alias="NEO4J_ENABLED")
    neo4j_uri: str = Field(default="bolt://localhost:7687", alias="NEO4J_URI")
    neo4j_user: str = Field(default="neo4j", alias="NEO4J_USER")
    neo4j_password: str = Field(default="shadowtrace", alias="NEO4J_PASSWORD")

    otel_enabled: bool = Field(default=False, alias="OTEL_ENABLED")
    otel_exporter_otlp_endpoint: str = Field(
        default="http://127.0.0.1:4318",
        alias="OTEL_EXPORTER_OTLP_ENDPOINT",
    )
    otel_service_name: str = Field(default="shadowtrace-backend", alias="OTEL_SERVICE_NAME")

    def model_post_init(self, __context: object) -> None:
        if not (self.celery_broker_url or "").strip():
            object.__setattr__(self, "celery_broker_url", self.redis_url)
        auto_response_violations = self.auto_response_fail_closed_violations()
        if auto_response_violations:
            raise ConfigurationError(
                "AUTO_RESPONSE_ENABLED requires mock-only runtime modes: "
                + ", ".join(auto_response_violations),
                error_code="configuration_error",
                details={"violations": auto_response_violations},
            )
        runtime_violations = self.runtime_adapter_fail_closed_violations()
        if runtime_violations:
            raise ConfigurationError(
                "unregistered or unsafe adapter combination: " + ", ".join(runtime_violations),
                error_code="configuration_error",
                details={"violations": runtime_violations},
            )
        violations = self.production_fail_closed_violations()
        if violations:
            raise ConfigurationError(
                "app_env=production forbids unsafe runtime configuration: " + ", ".join(violations),
                error_code="configuration_error",
                details={"app_env": self.app_env, "violations": violations},
            )
        proxy_violations = self.trusted_proxy_fail_closed_violations()
        if proxy_violations:
            raise ConfigurationError(
                "app_env=production forbids unsafe trusted-proxy configuration: "
                + ", ".join(proxy_violations),
                error_code="configuration_error",
                details={"app_env": self.app_env, "violations": proxy_violations},
            )
        socketio_violations = self.socketio_fail_closed_violations()
        if socketio_violations:
            raise ConfigurationError(
                "app_env=production forbids unsafe Socket.IO configuration: "
                + ", ".join(socketio_violations),
                error_code="configuration_error",
                details={"app_env": self.app_env, "violations": socketio_violations},
            )

    def auto_response_fail_closed_violations(self) -> list[str]:
        """Reject live connector/provider combinations when auto-response is on."""
        if not self.auto_response_enabled:
            return []
        violations: list[str] = []
        if not is_mock_source_mode(self.source_mode):
            violations.append(f"source_mode={self.source_mode}")
        if not _looks_mock(self.tool_mode, "tool_mode"):
            violations.append(f"tool_mode={self.tool_mode}")
        if not _looks_mock(self.disposition_mode, "disposition_mode"):
            violations.append(f"disposition_mode={self.disposition_mode}")
        if not _looks_mock(self.disposition_adapter_kind, "disposition_adapter_kind"):
            violations.append(f"disposition_adapter_kind={self.disposition_adapter_kind}")
        raw_level = (self.auto_response_max_auto_level or "L1").strip()
        level = parse_action_level_label(raw_level)
        if level is None:
            violations.append(f"auto_response_max_auto_level={raw_level}")
        elif level not in AUTO_APPROVABLE_ACTION_LEVELS:
            violations.append(
                f"auto_response_max_auto_level={level.value} exceeds L1 auto-approve gate"
            )
        return violations

    def is_production(self) -> bool:
        """Whether ``APP_ENV`` denotes production (strip + case-insensitive).

        Shared by auth, CORS, and fail-closed gates so padded values like
        ``" production"`` cannot diverge across subsystems (ISSUE-217).
        """
        return self.app_env.strip().lower() == "production"

    def runtime_adapter_fail_closed_violations(self) -> list[str]:
        """Reject unregistered adapter combinations in every APP_ENV."""
        violations: list[str] = []
        if _normalize_mode_value(self.disposition_mode) == "live":
            violations.append("disposition_mode=live: unregistered adapter")
        mode = _normalize_mode_value(self.disposition_mode)
        kind = _normalize_mode_value(self.disposition_adapter_kind)
        source = _normalize_mode_value(self.source_mode)
        if source == "adapter" or kind == "adapter":
            if source != "adapter" or (mode, kind) not in {
                ("disabled", "disabled"),
                ("live_xdr", "adapter"),
            }:
                violations.append("SDK requires an explicitly paired source and disposition")
            if (
                not self.source_read_only
                or self.simulation_enabled
                or self.auto_response_enabled
                or _normalize_mode_value(self.tool_mode) != "live"
            ):
                violations.append("SDK requires read-only source, live tools and manual approval")
            if kind == "adapter" and not self.adapter_operations.strip():
                violations.append("SDK writes require an explicit operation allowlist")
            if not violations:
                from app.adapters.disposition.base import BaseDispositionAdapter
                from app.adapters.extension import installed

                plugin = installed(self)
                if kind == "adapter" and (
                    not isinstance(plugin.disposition, BaseDispositionAdapter)
                    or plugin.disposition.name != self.adapter_name
                ):
                    violations.append("SDK disposition is not registered")
        if (mode == "disabled") != (kind == "disabled"):
            violations.append("disabled disposition requires matching mode and adapter")
        if mode == "disabled" and (
            self.allow_live_side_effects or self.allow_xdr_writeback or self.auto_response_enabled
        ):
            violations.append("disabled disposition forbids live effects and automatic response")
        return violations

    def production_fail_closed_violations(self) -> list[str]:
        """Runtime modes that must never be active when ``app_env=production``.

        Fail-closed (ISSUE-093 §5): a production deployment that is silently
        running mock sources/tools/disposition or simulation mode is a
        security incident, not a warning — construction must raise.
        """
        if not self.is_production():
            return []
        violations: list[str] = []
        if os.environ.get("DEV_AUTH_TOKENS", "").strip():
            # ISSUE-217: dev-token auth is a debugging backdoor that must never
            # survive into a real production deployment. Fail closed at startup
            # instead of letting _principal_from_dev_token authorize requests.
            violations.append("DEV_AUTH_TOKENS set: dev-token auth forbidden in production")
        if self.simulation_enabled:
            violations.append("simulation_enabled=true")
        if _normalize_mode_value(self.source_mode) not in {"trusted_audit", "adapter"}:
            violations.append("production requires a registered source")
        pair = (
            _normalize_mode_value(self.disposition_mode),
            _normalize_mode_value(self.disposition_adapter_kind),
        )
        if pair not in {("disabled", "disabled"), ("live_xdr", "http"), ("live_xdr", "adapter")}:
            violations.append("unregistered production disposition")
        if pair == ("live_xdr", "http") and (
            not self.disposition_base_url.startswith("https://")
            or not self.disposition_credential_ref
            or not os.environ.get(self.disposition_credential_ref)
        ):
            violations.append("production HTTP requires an HTTPS endpoint and credential reference")
        if _normalize_mode_value(self.tool_mode) != "live":
            violations.append("production requires live tools")
        if not self.trusted_auth_proxy_enabled:
            violations.append("production requires a trusted identity proxy")
        if _looks_mock(self.source_mode, "source_mode"):
            violations.append(f"source_mode={self.source_mode}")
        if _looks_mock(self.tool_mode, "tool_mode"):
            violations.append(f"tool_mode={self.tool_mode}")
        if _looks_mock(self.disposition_mode, "disposition_mode"):
            violations.append(f"disposition_mode={self.disposition_mode}")
        if _normalize_mode_value(self.disposition_mode) == "live":
            violations.append("disposition_mode=live")
        if _looks_mock(self.disposition_adapter_kind, "disposition_adapter_kind"):
            violations.append(f"disposition_adapter_kind={self.disposition_adapter_kind}")
        if _looks_mock(self.llm_mode, "llm_mode"):
            violations.append(f"llm_mode={self.llm_mode}")
        if _looks_mock(self.embedding_mode, "embedding_mode"):
            violations.append(f"embedding_mode={self.embedding_mode}")
        if self.retrieval_fixture_fallback:
            violations.append("retrieval_fixture_fallback=true")
        if self.playbook_fixture_fallback:
            violations.append("playbook_fixture_fallback=true")
        if self.execution_job_fixture_enabled:
            violations.append("execution_job_fixture_enabled=true")
        if self.task_mode is TaskMode.BACKGROUND:
            violations.append("task_mode=background: volatile execution forbidden in production")
        if self.react_enabled and not self.tool_call_grant_required:
            violations.append("react_enabled=true requires tool_call_grant_required=true")
        if self.react_shadow_pivot_enabled and not self.tool_call_grant_required:
            violations.append(
                "react_shadow_pivot_enabled=true requires tool_call_grant_required=true"
            )
        if self.react_shadow_pivot_enabled and not self.knowledge_release_require_active:
            violations.append(
                "react_shadow_pivot_enabled=true requires knowledge_release_require_active=true"
            )
        if self.react_shadow_pivot_enabled and self.retrieval_fixture_fallback:
            violations.append(
                "react_shadow_pivot_enabled=true forbids retrieval_fixture_fallback=true"
            )
        if self.decision_rationale_mode.strip().lower() == "short_text":
            # ISSUE-243: production may only use off|structured (no free short_text path).
            violations.append("decision_rationale_mode=short_text")
        if self.change_window_baseline_required:
            from app.services.change_window_baseline_loader import probe_change_window_baseline

            probe = probe_change_window_baseline(self)
            if probe.get("status") != "ready":
                path = probe.get("resolved_path", "")
                reasons = probe.get("reasons") or []
                detail = ", ".join(str(item) for item in reasons) or "baseline unavailable"
                violations.append(
                    f"CHANGE_WINDOW_BASELINE_REQUIRED: baseline not ready at {path} ({detail})"
                )
        return violations

    def trusted_proxy_allowlist_hosts(self) -> frozenset[str]:
        """Parse ``TRUSTED_PROXY_ALLOWLIST`` into normalized host entries."""
        return frozenset(
            host.strip() for host in self.trusted_proxy_allowlist.split(",") if host.strip()
        )

    def trusted_proxy_fail_closed_violations(self) -> list[str]:
        """Unsafe trusted-proxy settings when ``app_env=production`` (ISSUE-180)."""
        if not self.is_production():
            return []
        if not self.trusted_auth_proxy_enabled:
            return []
        hosts = self.trusted_proxy_allowlist_hosts()
        violations: list[str] = []
        if not hosts:
            violations.append(
                "trusted_auth_proxy_enabled=true requires non-empty TRUSTED_PROXY_ALLOWLIST"
            )
        if "*" in hosts:
            violations.append("TRUSTED_PROXY_ALLOWLIST must not contain wildcard '*'")
        return violations

    def configured_socketio_cors_origins(self) -> list[str]:
        """Parse ``SOCKETIO_CORS_ALLOWED_ORIGINS`` into a deduplicated list."""
        return [
            origin.strip()
            for origin in self.socketio_cors_allowed_origins.split(",")
            if origin.strip()
        ]

    def resolved_socketio_cors_origins(self) -> list[str]:
        """Effective Socket.IO CORS allowlist for the running environment."""
        configured = self.configured_socketio_cors_origins()
        if configured:
            return configured
        if not self.is_production():
            return [
                "http://localhost:5173",
                "http://127.0.0.1:5173",
                "http://localhost:3000",
                "http://127.0.0.1:3000",
                "http://localhost:8000",
                "http://127.0.0.1:8000",
            ]
        return []

    def socketio_fail_closed_violations(self) -> list[str]:
        """Unsafe Socket.IO settings when ``app_env=production`` (ISSUE-258)."""
        if not self.is_production():
            return []
        origins = self.configured_socketio_cors_origins()
        violations: list[str] = []
        if not origins:
            violations.append("SOCKETIO_CORS_ALLOWED_ORIGINS must be non-empty in production")
        if "*" in origins:
            violations.append("SOCKETIO_CORS_ALLOWED_ORIGINS must not contain wildcard '*'")
        return violations


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings singleton for FastAPI dependency injection."""
    return Settings()
