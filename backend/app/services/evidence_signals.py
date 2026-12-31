"""证据自身的反证。关联查询和模型准入共用，独立于是否开启自动研判。"""

SOURCE_CLOSED_FLAGS = ("withdrawn", "revoked", "superseded")
IDENTITY_CONFLICT_FLAGS = ("identity_conflict", "attribution_conflict")
WEAK_REASONS = frozenset(
    {
        "weak_attribution",
        "exec_attempt_only",
        "identity_conflict",
        "insufficient_evidence",
        "evidence_unavailable",
        "encoded_argument_only",
        "package_lifecycle_only",
        "aggregate_without_attribution",
        "ioc_without_verified_identity",
        "rule_without_verified_identity",
    }
)
WEAK_VALUES = {
    "subject_observation": ("candidate", "fd_candidate", "audit_open_candidate"),
    "timing": ("live_lookup",),
    "process_identity_timing": ("live_lookup",),
    "evidence_reason": tuple(sorted(WEAK_REASONS)),
    "attribution": ("weak", "candidate", "conflict", "unknown"),
}
