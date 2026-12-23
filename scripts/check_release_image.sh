#!/usr/bin/env bash
# 对唯一镜像 ID 做回归。容器共用一次性数据库的网络空间，不发布端口，不挂载宿主应用。
set -euo pipefail
cd "$(dirname "$0")/.."
py=${SOC_TEST_PYTHON:-backend/.venv/bin/python}
py=$(command -v "$py")
[[ "$py" == /* ]] || py="$PWD/$py"
# macOS Bash 3.2 的 set -e 无法保证裸 [[ ... ]] 失败时退出。
require_equal() {
  if [[ -z "$2" || "$2" != "$3" ]]; then
    echo "SOC_GATE_ERROR $1 expected=$2 actual=$3" >&2
    exit 1
  fi
}
work=$(mktemp -d)
pg=
cleanup() {
  if [[ -n "$pg" ]]; then docker stop -t 2 "$pg" >/dev/null; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
"$py" -B scripts/test_release_baseline.py
baseline=("$py" -B scripts/release_baseline.py)
if [[ -n ${SOC_PEER:-} ]]; then baseline+=(--peer "$SOC_PEER"); fi
tag=$("${baseline[@]}" --stage "$work/src")
target=$(cd "$work/src/backend" && "$py" -B -m app.db.release_migration --check)
PYTHONDONTWRITEBYTECODE=1 "$py" -B "$work/src/scripts/check_contract_drift.py"
if [[ $# -eq 1 && ${1:-} == --build ]]; then
  docker build --pull=false --label "org.openharmony.soc.baseline=$tag" \
    -t "ohos-probe-soc-backend:$tag" -f "$work/src/backend/Dockerfile" "$work/src"
  docker build --pull=false --label "org.openharmony.soc.baseline=$tag" \
    --build-arg VITE_PROBE_SCOPED=true --build-arg VITE_EVENT_CHAT_ENABLED=false \
    --build-arg VITE_DEV_AUTH_TOKEN= -t "ohos-probe-soc-frontend:$tag" "$work/src/frontend"
elif [[ $# -ne 0 ]]; then
  echo "Usage: bash scripts/check_release_image.sh [--build]" >&2
  exit 2
fi
image_id() {
  local name="ohos-probe-soc-$1:$tag" id label
  id=$(docker image inspect "$name" -f '{{.Id}}') || exit 1
  label=$(docker image inspect "$id" -f '{{index .Config.Labels "org.openharmony.soc.baseline"}}') || exit 1
  require_equal "$1.label" "$tag" "$label"
  echo "$id"
}
backend=$(image_id backend)
frontend=$(image_id frontend)
echo "SOC_BASELINE=$tag backend=$backend frontend=$frontend"
image_target=$(docker run --pull=never --rm --network none --entrypoint python \
  "$backend" -B -m app.db.release_migration --check)
require_equal migration.target "$target" "$image_target"
# 只提供纯 Python 的测试工具。生产依赖、应用、迁移和数据须全部来自镜像。
"$py" -B - "$work" <<'PY'
import hashlib
import importlib.metadata
from pathlib import Path
import shutil
import sys

work = Path(sys.argv[1])
for package in ("pytest", "pytest-asyncio", "pluggy", "iniconfig", "pygments", "packaging"):
    dist = importlib.metadata.distribution(package)
    for path in dist.files:
        if ".." in path.parts or path.suffix == ".pyc":
            continue
        dest = work / "dev" / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(dist.locate_file(path), dest)
root = work / "src"
with (work / "verify.sha256").open("w") as checks:
    for name, dest in (("backend/alembic.ini", "/app/alembic.ini"),
                       ("backend/docker-entrypoint.sh", "/docker-entrypoint.sh")):
        print(f"{hashlib.sha256((root / name).read_bytes()).hexdigest()}  {dest}", file=checks)
    for prefix, dest in [
        ("backend/app", "/app/app"), ("backend/migrations", "/app/migrations"),
        ("backend/scripts", "/app/backend/scripts"), ("data", "/app/data"),
        ("contracts", "/contracts"), ("scripts", "/app/scripts"),
    ]:
        for src in (root / prefix).rglob("*"):
            if src.is_file():
                fingerprint = hashlib.sha256(src.read_bytes()).hexdigest()
                print(f"{fingerprint}  {dest}/{src.relative_to(root / prefix)}", file=checks)
PY
docker run --pull=never --rm --network none --entrypoint sha256sum \
  -v "$work/verify.sha256:/verify.sha256:ro" "$backend" -c --quiet /verify.sha256
docker run --pull=never --rm --network none --entrypoint sh "$frontend" \
  -ec 'test -s /usr/share/nginx/html/index.html && test -d /usr/share/nginx/html/assets'
# 从实际产物检查开发令牌，宿主机的 dist 不参与验证。
docker run --pull=never --rm --network none --entrypoint tar "$frontend" \
  -C /usr/share/nginx/html -cf - . > "$work/ui.tar"
mkdir "$work/dist"
tar -xf "$work/ui.tar" -C "$work/dist"
node "$work/src/frontend/scripts/verify-no-dev-auth-token-in-build.mjs" "$work/dist"
pg=$(docker run --pull=never --rm -d --network none --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_PASSWORD=board_test_only pgvector/pgvector:pg16)
for attempt in {1..80}; do
  if docker exec "$pg" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then break; fi
  sleep .25
done
for db in board_test migration_test release_test; do
  docker exec "$pg" createdb -U postgres "$db"
  docker exec "$pg" psql -U postgres -d "$db" -v ON_ERROR_STOP=1 -c 'CREATE EXTENSION vector'
done
uri=postgresql+asyncpg://postgres:board_test_only@127.0.0.1:5432
run=(docker run --pull=never --rm --network "container:$pg" --entrypoint python)
migration_sql() {
  docker exec -i "$pg" psql -X -v ON_ERROR_STOP=1 -At -U postgres -d migration_test "$@"
}
check_version() {
  local actual
  actual=$(migration_sql -c 'SELECT version_num FROM alembic_version')
  require_equal migration.version "$1" "$actual"
  echo "SOC_MIGRATION_OK $actual"
}
migrate() {
  "${run[@]}" -e DATABASE_URL="$uri/migration_test" "$backend" -m "$@"
}
check_upgrade() {
  migrate app.db.release_migration --upgrade
  check_version "$target"
  # 同会话只有一个重算项，旧游标重放，保留原回执，不允许产生处置。
  local result
  result=$(migration_sql <<'SQL'
SELECT (SELECT count(*) FROM behavior_observation),
       (SELECT count(*) FROM correlation_entry),
       (SELECT count(*) FROM correlation_entry WHERE observation_id='old-a'
            AND ready_at IS NOT NULL AND attempts=0),
       (SELECT count(*) FROM sequence_shadow_cursor WHERE cursor_id='old'
            AND consumed_ingested_at IS NULL AND consumed_observation_id IS NULL
            AND event_watermark IS NULL AND late_watermark IS NULL),
       (SELECT count(*) FROM probe_uplink_receipt WHERE command_id='old-cmd'
            AND receipt='{"evidence":"retained","rollbackSupported":false}'::jsonb),
       (SELECT count(*) FROM action), (SELECT count(*) FROM disposition_outbox);
SQL
)
  if [[ "$result" != '2|1|1|1|1|0|0' ]]; then
    echo "SOC_MIGRATION_DATA_ERROR $result" >&2
    exit 1
  fi
}
migrate alembic upgrade 0063_probe_file_path
check_version 0063_probe_file_path
migration_sql < "$work/src/backend/tests/release_legacy.sql"
for revision in 0064_cross_session 0065_probe_chain_verdict 0069_investigation_queue; do
  migrate alembic upgrade "$revision"
  check_version "$revision"
done
migration_sql -c "UPDATE correlation_entry SET attempts=3, ready_at=NULL;
UPDATE sequence_shadow_cursor SET consumed_ingested_at=now(), consumed_observation_id='old-b',
event_watermark=now(),late_watermark=now() WHERE cursor_id='old'"
# 只在一次性数据库做结构回退。生产回退必须恢复同一时间点的备份。
migrate alembic upgrade 0070_ordered_evidence
check_version 0070_ordered_evidence
migrate alembic upgrade 0071_case_continuity
check_version 0071_case_continuity
migration_sql -c "UPDATE correlation_entry SET attempts=3, ready_at=NULL"
migrate alembic upgrade 0072_behavior_coverage
check_version 0072_behavior_coverage
migrate alembic upgrade 0073_soc_operations
check_version 0073_soc_operations
check_upgrade
check_upgrade
migrate alembic downgrade 0063_probe_file_path
check_version 0063_probe_file_path
check_upgrade
# 旧档只有孤立回执，单独运行预览及纠正都不得制造动作或发件箱。
migrate app.adapters.ohos_probe.repair_receipts --all
migrate app.adapters.ohos_probe.repair_receipts --all --apply
require_equal receipt.repair "0|0|1" "$(migration_sql -c 'SELECT (SELECT count(*) FROM action), (SELECT count(*) FROM disposition_outbox), (SELECT count(*) FROM probe_uplink_receipt)')"
url=$uri/release_test
"${run[@]}" -e DATABASE_URL="$url" -e EDR_PROBE_TIMELINE_PG_URL="$url" \
  -e EDR_OBSERVATION_PG_URL="$url" -e EDR_PROBE_DISPATCH_PG_URL="$url" \
  -e ALERT_GROUP_TEST_PORT=5432 -e PYTHONPATH=/app:/app/backend:/qa:/qa/tests/unit:/devtools \
  -v "$work/dev:/devtools:ro" -v "$work/src/backend/tests:/qa/tests:ro" \
  "$backend" -B -m pytest --rootdir=/qa -p no:cacheprovider --asyncio-mode=auto -q -rs --tb=short \
  /qa/tests/unit/test_{cross_session_regression,soc_unified_release,event_alert_groups,probe_chain_verdict}.py \
  /qa/tests/unit/test_ohos_probe_{coverage,dual_calibration,fifth,observations}.py \
  /qa/tests/unit/test_{receipt_consensus,soc_operations,behavior_coverage,case_continuity,ordered_evidence,release_migration,p1_3_sequence_shadow,p1_4_case_workbench,p1_4_incidents,p2_cross_domain}.py \
  /qa/tests/unit/test_ohos_file_audit.py \
  --deselect=tests/unit/test_ohos_probe_observations.py::test_inventory_host_restart_tls_api \
  --deselect=tests/unit/test_ohos_file_audit.py::test_file_audit_replay \
  | tee "$work/results"
grep -Eq '[0-9]+ passed' "$work/results"
if grep -Eq '[0-9]+ skipped' "$work/results"; then exit 1; fi
# 重新核对两份输入及锁，避免标签或文件在测试期间被替换。
final_tag=$("${baseline[@]}") || { echo "SOC_GATE_ERROR baseline.recheck" >&2; exit 1; }
require_equal baseline "$tag" "$final_tag"
final_backend=$(image_id backend) || exit 1
final_frontend=$(image_id frontend) || exit 1
require_equal backend.id "$backend" "$final_backend"
require_equal frontend.id "$frontend" "$final_frontend"
echo "SOC_IMAGE_PASS $tag"
