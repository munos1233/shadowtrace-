#!/usr/bin/env bash
# ISSUE-117 / #622 — Celery worker + broker smoke (Phase A) and redelivery gate hook (Phase B).
# Requires: make up WORKER=1 or make up-demo (backend TASK_MODE=celery, worker profile healthy)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_PORT="${BACKEND_PORT:-8000}"
BASE="http://127.0.0.1:${BACKEND_PORT}/api/v1"
COMPOSE_FILE="${ROOT}/infra/docker-compose.yml"
OBS_COMPOSE_FILE="${OBS_COMPOSE_FILE:-}"
COMPOSE_PROFILE="${COMPOSE_PROFILE:-}"
COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-}"
AUTH_TOKEN="${BOOTSTRAP_AUTH_TOKEN:-bootstrap-token}"

# 由当前项目容器提交任务，始终使用与该 worker 一致的 broker 和结果库。
run_backend_python() {
  docker exec -i "${worker_id}" python -
}

compose_ps_worker() {
  local args=(compose)
  if [[ -n "${COMPOSE_PROJECT_NAME}" ]]; then
    args+=(--project-name "${COMPOSE_PROJECT_NAME}")
  fi
  args+=(-f "${COMPOSE_FILE}")
  if [[ -n "${OBS_COMPOSE_FILE}" && -f "${OBS_COMPOSE_FILE}" ]]; then
    args+=(-f "${OBS_COMPOSE_FILE}")
  fi
  if [[ -n "${COMPOSE_PROFILE}" ]]; then
    args+=(--profile "${COMPOSE_PROFILE}")
  fi
  args+=(ps -q worker)
  docker "${args[@]}"
}

echo "==> health (expect celery.worker ok when worker profile is up)"
curl -fsS -H "Authorization: Bearer ${AUTH_TOKEN}" "${BASE}/ops/health" | python3 -c "
import json, sys
celery = json.load(sys.stdin)['celery']
if (celery['task_mode'] != 'celery' or celery['broker'] != 'ok'
        or celery['worker']['status'] != 'ok' or celery['worker']['workers'] < 1):
    raise SystemExit(f'worker or broker unhealthy: {celery}')
print('  ok: celery worker and broker')
"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker is required for worker smoke (inspect + enqueue need a running worker)"
  echo "Run: make up WORKER=1  or  make up-demo"
  exit 1
fi

worker_id="$(compose_ps_worker 2>/dev/null | head -1 || true)"
if [[ -z "${worker_id}" ]]; then
  echo "ERROR: worker container not found — enqueue smoke requires a healthy worker"
  echo "Run: make up WORKER=1  or  make up-demo"
  exit 1
fi

echo "==> worker ping via celery inspect (destination=investigation@hostname)"
worker_host="$(docker exec "${worker_id}" hostname)"
if ! docker exec "${worker_id}" python -m celery -A app.core.celery_app inspect ping \
  -d "investigation@${worker_host}" -t 5; then
  echo "ERROR: worker inspect ping failed — worker may still be starting"
  echo "Retry after: docker compose -f ${COMPOSE_FILE} --profile ${COMPOSE_PROFILE:-worker} ps worker"
  exit 1
fi

echo "==> enqueue worker_ping inside the worker project"
run_backend_python <<'PY'
from app.tasks.worker_tasks import worker_ping

async_result = worker_ping.apply_async(queue="investigation")
print("task_id", async_result.id)
receipt = async_result.get(timeout=30)
if receipt != {"status": "ok", "task": "shadowtrace.worker_ping"}:
    raise SystemExit(f"unexpected worker receipt: {receipt}")
print("state", receipt)
PY

if [[ -n "${SMOKE_EVENT_ID:-}" ]]; then
  echo "==> checking authorized investigation from preview through event readback"
  # 走分析员入口生成持久意图。无意图直接派发会被 worker 跳过，不能据此判定成功。
  BACKEND_PORT="$BACKEND_PORT" SMOKE_ANALYST_TOKEN="${SMOKE_ANALYST_TOKEN:-$AUTH_TOKEN}" \
    python3 -B "${ROOT}/scripts/check_celery_investigation.py"
fi

echo "OK: celery worker smoke completed"
