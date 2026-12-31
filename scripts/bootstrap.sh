#!/usr/bin/env bash
# ============================================================================
# ShadowTrace bootstrap — one-command demo setup (ISSUE-088)
#
# Usage:
#   make bootstrap               # migrate + seed 3 demo scenarios + playbook release
#   LOAD_KB=true make bootstrap  # also load attack/case knowledge bases (P1, slower)
#   BOOTSTRAP_GENERATE_REPORT=true make bootstrap          # ISSUE-256 demo report profile
#   BOOTSTRAP_INCLUDE_RESPONSE=true make bootstrap         # full_loop (needs scripted approve)
#
# Demo Makefile targets (ISSUE-304 / ISSUE-352):
#   make bootstrap-demo              # analysis seed only (INCLUDE_RESPONSE=false, NOT CLOSED)
#   make bootstrap-demo-analysis     # alias of bootstrap-demo
#   make bootstrap-demo-full-loop    # response + report; stops at waiting_approval
#   make demo-full-loop              # official single-scenario CLOSED gold path
#
# Prerequisites:
#   - Docker Compose core services must be healthy (make up).
#   - ``python3`` available on host for the API trigger script.
#
# What this does:
#   1. Wait for backend + mock-xdr health endpoints.
#   2. Run alembic upgrade head inside the backend container (idempotent).
#   3. Ensure playbook release is staged+activated (ISSUE-245; idempotent).
#   4. Seed the demo bundle once, then read and validate a scoped snapshot via
#      SourceAdapter (keeps PostgreSQL + mock-xdr writeback objects aligned).
#   5. Trigger investigation on ingested events via API with evidence and policy versions.
#   6. Optionally load attack/case knowledge bases.
#   7. Verify health.playbook_resources.status=ready (demo gate).
#   8. Print access URLs.
# ============================================================================

set -euo pipefail

# --------------------------------------------------------------------------
# 0. Prerequisite checks
# --------------------------------------------------------------------------
if ! command -v docker &> /dev/null; then
  echo -e "\033[0;31m[bootstrap] ERROR: 'docker' not found in PATH — please install Docker 24+\033[0m" >&2
  exit 1
fi
if ! docker info > /dev/null 2>&1; then
  echo -e "\033[0;31m[bootstrap] ERROR: Docker daemon is not running or not accessible\033[0m" >&2
  exit 1
fi
if ! command -v python3 &> /dev/null; then
  echo -e "\033[0;31m[bootstrap] ERROR: 'python3' not found in PATH — Python 3.11+ is required on the host\033[0m" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
COMPOSE_FILE="$ROOT_DIR/infra/docker-compose.yml"

# Resolve the compose project name the same way the Makefile does.
WORKTREE_ID="$(printf '%s' "$ROOT_DIR" | cksum | cut -d ' ' -f 1)"
COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-shadowtrace-${WORKTREE_ID}}"

COMPOSE_CMD=(docker compose --project-name "${COMPOSE_PROJECT_NAME}" -f "${COMPOSE_FILE}")

# Ports — match infra/.env.example defaults.
BACKEND_PORT="${BACKEND_PORT:-8000}"
FRONTEND_PORT="${FRONTEND_PORT:-3000}"
MOCK_XDR_PORT="${MOCK_XDR_PORT:-8100}"
MOCK_XDR_URL="${MOCK_XDR_URL:-http://mock-xdr:8100}"
BACKEND_HEALTH="http://127.0.0.1:${BACKEND_PORT}/api/v1/health"
OPS_HEALTH="http://127.0.0.1:${BACKEND_PORT}/api/v1/ops/health"
MOCK_XDR_HEALTH="http://127.0.0.1:${MOCK_XDR_PORT}/mock-xdr/v1/health"
FRONTEND_URL="http://127.0.0.1:${FRONTEND_PORT}"

# Auth token — must match DEV_AUTH_TOKENS in docker-compose.yml.
AUTH_TOKEN="${BOOTSTRAP_AUTH_TOKEN:-bootstrap-token}"

# ISSUE-256 demo/eval profile knobs (defaults preserve ISSUE-088 behaviour).
# - BOOTSTRAP_GENERATE_REPORT=true  → investigate with generate_report=true
# - BOOTSTRAP_INCLUDE_RESPONSE=true → include_response_execution=true (needs
#   scripted approve via scripts/dynamic_eval_approve.py — do NOT wait for
#   production APPROVAL_TIMEOUT_MINUTES=30).
BOOTSTRAP_GENERATE_REPORT="${BOOTSTRAP_GENERATE_REPORT:-false}"
BOOTSTRAP_INCLUDE_RESPONSE="${BOOTSTRAP_INCLUDE_RESPONSE:-false}"

# Color helpers for terminal output.
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

# --------------------------------------------------------------------------
# 1. Wait for backend + mock-xdr health
# --------------------------------------------------------------------------
echo "[bootstrap] waiting for backend health at ${BACKEND_HEALTH} ..."
for i in $(seq 1 90); do
  if curl -sf "${BACKEND_HEALTH}" > /dev/null 2>&1; then
    echo "[bootstrap] backend healthy (attempt ${i})"
    break
  fi
  if [ "$i" -eq 90 ]; then
    echo -e "${RED}[bootstrap] ERROR: backend did not become healthy within 180 s${NC}" >&2
    exit 1
  fi
  sleep 2
done

echo "[bootstrap] waiting for mock-xdr health at ${MOCK_XDR_HEALTH} ..."
for i in $(seq 1 60); do
  if curl -sf "${MOCK_XDR_HEALTH}" > /dev/null 2>&1; then
    echo "[bootstrap] mock-xdr healthy (attempt ${i})"
    break
  fi
  if [ "$i" -eq 60 ]; then
    echo -e "${RED}[bootstrap] ERROR: mock-xdr did not become healthy within 120 s${NC}" >&2
    exit 1
  fi
  sleep 2
done

# --------------------------------------------------------------------------
# 2. Run database migrations (inside backend container)
# --------------------------------------------------------------------------
echo "[bootstrap] verifying and applying the pinned core migration ..."
"${COMPOSE_CMD[@]}" exec -T backend python3 -m app.db.release_migration --upgrade
echo "[bootstrap] migrations complete"

# --------------------------------------------------------------------------
# 2a. Ensure playbook release is active (ISSUE-245 / #820)
#     Compose backend entrypoint also seeds when SEED_PLAYBOOK_RELEASE=true;
#     bootstrap re-runs for older images / FORCE paths (idempotent).
# --------------------------------------------------------------------------
echo "[bootstrap] ensuring playbook release is active ..."
if ! "${COMPOSE_CMD[@]}" exec -T backend bash -c "cd /app/backend && python3 -m scripts.load_playbook_release"; then
  echo -e "${RED}[bootstrap] ERROR: playbook release seed failed${NC}" >&2
  echo -e "${RED}[bootstrap] Response/Playbook binding will silently degrade without an active release${NC}" >&2
  exit 1
fi
echo "[bootstrap] playbook release ready"

# --------------------------------------------------------------------------
# 3. 一次布置三个演示场景。服务端已有同一场景时保留回执，其他场景须显式重置。
# --------------------------------------------------------------------------
curl -fsS -H "Authorization: Bearer ${AUTH_TOKEN}" "${OPS_HEALTH}" >/dev/null
args=(--bootstrap --mock-xdr-url "${MOCK_XDR_URL}" --seed 42)
if [ "${FORCE_BOOTSTRAP:-false}" = true ]; then
  args+=(--force)
fi
"${COMPOSE_CMD[@]}" exec -T backend python3 scripts/seed_mock_xdr_and_ingest.py "${args[@]}" |
  BOOTSTRAP_AUTH_TOKEN="${AUTH_TOKEN}" python3 "${SCRIPT_DIR}/bootstrap_events.py" \
    "${BACKEND_PORT}" "${BOOTSTRAP_GENERATE_REPORT}" "${BOOTSTRAP_INCLUDE_RESPONSE}"

# --------------------------------------------------------------------------
# 5. Optional: load attack/case knowledge bases (P1 — slower, ~30–60 s extra)
#     Playbook release is always loaded in step 2a (not optional).
# --------------------------------------------------------------------------
if [ "${LOAD_KB:-false}" = "true" ]; then
  echo "[bootstrap] LOAD_KB=true — loading attack/case knowledge bases ..."
  kb_failed=0
  for loader in load_attack_kb load_case_kb load_org_context_kb; do
    if ! "${COMPOSE_CMD[@]}" exec -T backend bash -c "cd /app/backend && python3 -m scripts.${loader}"; then
      echo -e "${RED}[bootstrap] ERROR: ${loader} failed${NC}" >&2
      kb_failed=1
    fi
  done
  if [ "${kb_failed}" -ne 0 ]; then
    exit 1
  fi
  echo "[bootstrap] knowledge bases loaded"
else
  echo "[bootstrap] attack/case knowledge bases skipped (set LOAD_KB=true to load)"
fi

# --------------------------------------------------------------------------
# 6. Demo gate: playbook_resources must be ready (ISSUE-245)
# --------------------------------------------------------------------------
echo "[bootstrap] verifying health.playbook_resources.status=ready ..."
# Use curl without -f so PLAYBOOK_REQUIRED=503 still yields a JSON body for diagnostics.
if ! curl -sS -H "Authorization: Bearer ${AUTH_TOKEN}" "${OPS_HEALTH}" | python3 -c "
import json, sys
raw = sys.stdin.read()
try:
    data = json.loads(raw)
except json.JSONDecodeError as exc:
    raise SystemExit(f'health endpoint returned non-JSON: {exc}: {raw[:200]!r}') from exc
pb = data.get('playbook_resources') or {}
status = pb.get('status')
release_id = pb.get('active_release_id') or ''
print(f\"  playbook_resources.status={status} active_release_id={release_id or '(none)'}\")
if status != 'ready':
    raise SystemExit(
        'playbook_resources not ready — demo Response/Playbook binding is degraded. '
        'Re-run bootstrap or check SEED_PLAYBOOK_RELEASE on backend.'
    )
if not release_id:
    raise SystemExit('playbook_resources ready but active_release_id is empty')
"; then
  echo -e "${RED}[bootstrap] ERROR: playbook readiness gate failed${NC}" >&2
  exit 1
fi

# --------------------------------------------------------------------------
# 7. Print access URLs
# --------------------------------------------------------------------------
echo ""
echo -e "${GREEN}============================================${NC}"
echo -e "${GREEN}  ShadowTrace 演示环境已就绪${NC}"
echo -e "${GREEN}============================================${NC}"
echo ""
echo -e "  前端看板:  ${YELLOW}${FRONTEND_URL}${NC}"
echo -e "  API 文档:  ${YELLOW}http://127.0.0.1:${BACKEND_PORT}/docs${NC}"
echo -e "  健康检查:  ${YELLOW}${BACKEND_HEALTH}${NC}"
echo -e "  Mock XDR:  ${YELLOW}${MOCK_XDR_HEALTH}${NC}"
echo ""
echo -e "  演示门禁:  ${OPS_HEALTH} 需要管理员授权"
echo -e "  金标全闭环: make demo-full-loop     # ISSUE-256/304（seed + 脚本审批 → CLOSED）"
echo -e "  冒烟验证:  make smoke-demo          # compat 分析终态，非 CLOSED"
echo -e "  短路径冒烟: bash scripts/smoke_bootstrap.sh   # 默认不含终态门禁"
echo -e "  分析种子:   make bootstrap-demo      # 不含 response，非 CLOSED（别名 bootstrap-demo-analysis）"
echo -e "  Matrix:     EVAL_MATRIX_REQUIRE_CLOSED=1 make eval-full-loop-matrix"
echo -e "  查看日志:  ${COMPOSE_CMD[*]} logs -f backend"
echo -e "  make down  停止并移除容器（数据卷保留）"
echo ""
echo -e "  剖面开关: BOOTSTRAP_GENERATE_REPORT=true make bootstrap"
echo -e "           BOOTSTRAP_INCLUDE_RESPONSE=true make bootstrap  # 需脚本审批，勿空等 30min"
echo ""
