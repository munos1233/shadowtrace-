#!/usr/bin/env bash
# Lightweight post-bootstrap smoke check (ISSUE-088 / ISSUE-304).
#
# Usage (host, after ``make bootstrap`` or ``make bootstrap-demo``):
#   bash scripts/smoke_bootstrap.sh
#
# Exits 0 when health is OK, at least three demo events are visible, and
# (when SMOKE_TERMINAL_MODE != off) each event reaches the agreed terminal
# profile within SMOKE_TERMINAL_TIMEOUT_S.
#
# Terminal profiles (ISSUE-304):
#   off    — health + event count only (legacy short-path analysis demo)
#   compat — analysis_only_complete or closed/contained; never failed
#   strict — CLOSED + report + writeback gate (full-loop / eval profile)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_PORT="${BACKEND_PORT:-8000}"
FRONTEND_PORT="${FRONTEND_PORT:-3000}"
MOCK_XDR_PORT="${MOCK_XDR_PORT:-8100}"
AUTH_TOKEN="${BOOTSTRAP_AUTH_TOKEN:-bootstrap-token}"
SMOKE_TERMINAL_MODE="${SMOKE_TERMINAL_MODE:-off}"
SMOKE_TERMINAL_TIMEOUT_S="${SMOKE_TERMINAL_TIMEOUT_S:-600}"
SMOKE_TERMINAL_MIN_EVENTS="${SMOKE_TERMINAL_MIN_EVENTS:-3}"
SMOKE_TERMINAL_POLL_S="${SMOKE_TERMINAL_POLL_S:-5}"

BACKEND_HEALTH="http://127.0.0.1:${BACKEND_PORT}/api/v1/health"
OPS_HEALTH="http://127.0.0.1:${BACKEND_PORT}/api/v1/ops/health"
EVENTS_URL="http://127.0.0.1:${BACKEND_PORT}/api/v1/events?page_size=50"
FRONTEND_HEALTH="http://127.0.0.1:${FRONTEND_PORT}/health"
PROXY_HEALTH="http://127.0.0.1:${FRONTEND_PORT}/api/v1/health"
MOCK_XDR_HEALTH="http://127.0.0.1:${MOCK_XDR_PORT}/mock-xdr/v1/health"

echo "[smoke] backend health ..."
curl -sf "${BACKEND_HEALTH}" | python3 -c "
import json, sys
data = json.load(sys.stdin)
if data != {'status': 'ok'}:
    raise SystemExit('unexpected public health response')
"
echo "[smoke] authenticated runtime diagnostics ..."
curl -fsS -H "Authorization: Bearer ${AUTH_TOKEN}" "${OPS_HEALTH}" | python3 -c "
import json, sys
data = json.load(sys.stdin)
assert data.get('status') == 'ok', data
assert data.get('simulation_enabled') is True, data
assert data.get('source_adapter', {}).get('mode') == 'mock_xdr', data
print('  ok: simulation_enabled=true source_mode=mock_xdr')
"

# ISSUE-245 / #820 — demo gate: playbook release must be active (not silent degrade).
echo "[smoke] playbook_resources ready ..."
curl -sS -H "Authorization: Bearer ${AUTH_TOKEN}" "${OPS_HEALTH}" | python3 -c "
import json, sys
data = json.load(sys.stdin)
pb = data.get('playbook_resources') or {}
status = pb.get('status')
release_id = pb.get('active_release_id') or ''
print(f'  playbook_resources={json.dumps(pb, ensure_ascii=False)}')
if status != 'ready':
    raise SystemExit(
        f'playbook_resources.status={status!r} (expected ready). '
        'Run make bootstrap / ensure SEED_PLAYBOOK_RELEASE=true on backend.'
    )
if not release_id:
    raise SystemExit('playbook_resources.active_release_id is empty')
print(f'  ok: status=ready active_release_id={release_id}')
"

echo "[smoke] mock-xdr health ..."
curl -sf "${MOCK_XDR_HEALTH}" >/dev/null
echo "  ok"

echo "[smoke] frontend nginx health + API proxy ..."
curl -sf "${FRONTEND_HEALTH}" >/dev/null
curl -sf "${PROXY_HEALTH}" >/dev/null
echo "  ok"

echo "[smoke] demo events count ..."
event_count="$(
  curl -sf -H "Authorization: Bearer ${AUTH_TOKEN}" "${EVENTS_URL}" \
    | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('items', [])))"
)"
if [ "${event_count}" -lt "${SMOKE_TERMINAL_MIN_EVENTS}" ]; then
  echo "[smoke] ERROR: expected >=${SMOKE_TERMINAL_MIN_EVENTS} events, got ${event_count}" >&2
  exit 1
fi
echo "  ok: ${event_count} event(s)"

if [[ "${SMOKE_TERMINAL_MODE}" != "off" ]]; then
  echo "[smoke] terminal profile=${SMOKE_TERMINAL_MODE} timeout=${SMOKE_TERMINAL_TIMEOUT_S}s ..."
  if ! python3 "${ROOT}/scripts/smoke_event_terminal.py" \
    --base-url "http://127.0.0.1:${BACKEND_PORT}" \
    --token "${AUTH_TOKEN}" \
    --mode "${SMOKE_TERMINAL_MODE}" \
    --timeout-s "${SMOKE_TERMINAL_TIMEOUT_S}" \
    --min-events "${SMOKE_TERMINAL_MIN_EVENTS}" \
    --poll-s "${SMOKE_TERMINAL_POLL_S}"; then
    echo "[smoke] ERROR: terminal acceptance failed (mode=${SMOKE_TERMINAL_MODE})" >&2
    echo "[smoke] Hint: analysis+compat smoke (NOT CLOSED) requires Celery worker — use:" >&2
    echo "[smoke]   make up-demo && make bootstrap-demo-analysis && make smoke-demo" >&2
    echo "[smoke] Strict CLOSED gold path:" >&2
    echo "[smoke]   make demo-full-loop   # EVAL_REQUIRE_CLOSED=1 make eval-full-loop" >&2
    exit 1
  fi
fi

echo "[smoke] bootstrap smoke passed"
