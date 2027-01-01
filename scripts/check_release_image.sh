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
redis=
gate_completed=0
cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n "$redis" ]]; then docker stop -t 2 "$redis" >/dev/null || status=1; fi
  if [[ -n "$pg" ]]; then docker stop -t 2 "$pg" >/dev/null || status=1; fi
  rm -rf -- "$work" || status=1
  # Bash 3.2 遇到脚本尾部截断有时会带零状态进入 EXIT。只有完整走到终点才放行。
  if [[ "$gate_completed" != 1 && "$status" == 0 ]]; then
    echo "SOC_GATE_ERROR incomplete" >&2
    status=1
  fi
  if [[ "$status" == 0 ]]; then echo "SOC_IMAGE_PASS $tag"; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"$py" -B scripts/test_release_baseline.py
"$py" -B scripts/test_celery_investigation.py
baseline=("$py" -B scripts/release_baseline.py)
if [[ -n ${SOC_PEER:-} ]]; then baseline+=(--peer "$SOC_PEER"); fi
revision=$(git rev-parse --verify HEAD)
tag=$("${baseline[@]}" --verify-head)
staged=$("${baseline[@]}" --stage "$work/src")
require_equal staged "$tag" "$staged"
# 从已核验的快照分离测试专用样本，镜像内对其余 data 仍逐文件校验。
mkdir "$work/test-data"
mv "$work/src/data/mock" "$work/src/data/scenarios" "$work/test-data/"
scenario="$work/test-data/mock/insider_data_exfiltration.scenario.json"
if [[ ! -f "$scenario" || ! -s "$scenario" ]]; then
  echo "SOC_GATE_ERROR missing response scenario" >&2
  exit 1
fi
# 前端构建上下文是独立目录。仅向临时 Vite public 目录注入已锁定声明。
legal="$work/src/frontend/public/shadowtrace-notices"
mkdir -p "$legal/LICENSES"
cp "$work/src/LICENSE" "$work/src/NOTICE" "$work/src/THIRD_PARTY_NOTICES.md" "$legal/"
cp "$work/src/LICENSES/MITRE-ATTACK.txt" "$legal/LICENSES/"
"$py" -B "$work/src/scripts/check_core_ci.py"
"$py" -B "$work/src/scripts/test_dynamic_eval_approve.py"
bash -n "$work/src/scripts/bootstrap.sh"
target=$(cd "$work/src/backend" && "$py" -B -m app.db.release_migration --check)
PYTHONDONTWRITEBYTECODE=1 "$py" -B "$work/src/scripts/check_contract_drift.py"
if [[ $# -eq 1 && ${1:-} == --build ]]; then
  docker build --pull=false --label "org.shadowtrace.core.baseline=$tag" \
    --label "org.opencontainers.image.revision=$revision" \
    -t "shadowtrace-core-backend:$tag" -f "$work/src/backend/Dockerfile" "$work/src"
  docker build --pull=false --label "org.shadowtrace.core.baseline=$tag" \
    --label "org.opencontainers.image.revision=$revision" \
    -t "shadowtrace-core-frontend:$tag" "$work/src/frontend"
elif [[ $# -ne 0 ]]; then
  echo "Usage: bash scripts/check_release_image.sh [--build]" >&2
  exit 2
fi
image_id() {
  local name="shadowtrace-core-$1:$tag" id label
  id=$(docker image inspect "$name" -f '{{.Id}}') || exit 1
  label=$(docker image inspect "$id" -f '{{index .Config.Labels "org.shadowtrace.core.baseline"}}') || exit 1
  require_equal "$1.label" "$tag" "$label"
  local commit
  commit=$(docker image inspect "$id" -f '{{index .Config.Labels "org.opencontainers.image.revision"}}') || exit 1
  require_equal "$1.commit" "$revision" "$commit"
  echo "$id"
}
backend=$(image_id backend)
frontend=$(image_id frontend)
echo "SOC_BASELINE=$tag backend=$backend frontend=$frontend"
"$py" -B "$work/src/scripts/check_docker_build_context.py" --inspect-image "$backend"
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
    for name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "LICENSES/MITRE-ATTACK.txt"):
        checksum = hashlib.sha256((root / name).read_bytes()).hexdigest()
        print(f"{checksum}  /usr/share/doc/shadowtrace/{name}", file=checks)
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
docker run --pull=never --rm --network none --entrypoint sh "$backend" \
  -ec 'test ! -e /app/data/mock && test ! -e /app/data/scenarios'
docker run --pull=never --rm --network none --entrypoint sh "$frontend" \
  -ec 'test -s /usr/share/nginx/html/index.html && test -d /usr/share/nginx/html/assets'
# 从实际产物检查开发令牌，宿主机的 dist 不参与验证。
docker run --pull=never --rm --network none --entrypoint tar "$frontend" \
  -C /usr/share/nginx/html -cf - . > "$work/ui.tar"
mkdir "$work/dist"
tar -xf "$work/ui.tar" -C "$work/dist"
for file in LICENSE NOTICE THIRD_PARTY_NOTICES.md LICENSES/MITRE-ATTACK.txt; do
  cmp "$work/src/$file" "$work/dist/shadowtrace-notices/$file"
done
node "$work/src/frontend/scripts/verify-no-dev-auth-token-in-build.mjs" "$work/dist"
pg=$(docker run --pull=never --rm -d --network none --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_PASSWORD=core_test_only pgvector/pgvector:pg16)
for attempt in {1..80}; do
  if docker exec "$pg" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then break; fi
  sleep .25
done
for db in migration_test release_test progress_test evidence_test; do
  docker exec "$pg" createdb -U postgres "$db"
  docker exec "$pg" psql -U postgres -d "$db" -v ON_ERROR_STOP=1 -c 'CREATE EXTENSION vector'
done
uri=postgresql+asyncpg://postgres:core%5Ftest_only@127.0.0.1:5432
run=(docker run --pull=never --rm --network "container:$pg" --entrypoint python)
migration_db=migration_test
migration_sql() {
  docker exec -i "$pg" psql -X -v ON_ERROR_STOP=1 -At -U postgres -d "$migration_db" "$@"
}
check_version() {
  local actual
  actual=$(migration_sql -c 'SELECT version_num FROM alembic_version')
  require_equal migration.version "$1" "$actual"
  echo "SOC_MIGRATION_OK $actual"
}
migrate() {
  "${run[@]}" -e DATABASE_URL="$uri/$migration_db" "$backend" -m "$@"
}
check_upgrade() {
  migrate app.db.release_migration --upgrade
  check_version "$target"
  # 同会话只有一个重算项，旧游标重放，不允许产生处置或残留已移除的适配器。
  local result
  result=$(migration_sql <<'SQL'
SELECT (SELECT count(*) FROM behavior_observation),
       (SELECT count(*) FROM correlation_entry),
       (SELECT count(*) FROM correlation_entry WHERE observation_id='old-a'
            AND ready_at IS NOT NULL AND attempts=0),
       (SELECT count(*) FROM sequence_shadow_cursor WHERE cursor_id='old'
            AND consumed_ingested_at IS NULL AND consumed_observation_id IS NULL),
       (SELECT count(*) FROM action), (SELECT count(*) FROM disposition_outbox),
       (SELECT count(*) FROM information_schema.columns WHERE table_name='disposition_outbox'
          AND column_name='probe_dispatch_state'),
       to_regclass('probe_uplink_receipt') IS NULL;

SQL
)
  if [[ "$result" != '2|1|1|1|0|0|0|t' ]]; then
    echo "SOC_MIGRATION_DATA_ERROR $result" >&2
    exit 1
  fi
}
migrate alembic upgrade 0063_probe_file_path
check_version 0063_probe_file_path
migration_sql < "$work/src/backend/tests/release_legacy.sql"
for legacy_revision in 0064_cross_session 0065_probe_chain_verdict; do
  migrate alembic upgrade "$legacy_revision"
  check_version "$legacy_revision"
done
migration_sql -c "UPDATE correlation_entry SET attempts=3, ready_at=NULL"
# 数据库回退必须验证恢复后的旧证据，不能把不可逆 0070 的 downgrade 当作备份。
check_legacy() {
  local result
  check_version 0065_probe_chain_verdict
  result=$(migration_sql <<'SQL'
SELECT (SELECT count(*) FROM behavior_observation),
       (SELECT count(*) FROM correlation_entry WHERE ready_at IS NULL AND attempts=3),
       (SELECT count(*) FROM sequence_shadow_cursor WHERE consumed_observation_id='old-b'),
       (SELECT count(*) FROM probe_uplink_receipt WHERE command_id='old-cmd'
          AND receipt->>'evidence'='retained' AND receipt->>'rollbackSupported'='false'),
       (SELECT count(*) FROM action), (SELECT count(*) FROM disposition_outbox);
SQL
)
  require_equal legacy.evidence '2|1|1|1|0|0' "$result"
}
check_legacy
docker exec "$pg" pg_dump -U postgres -Fc "$migration_db" > "$work/legacy.dump"
if migrate app.db.release_migration --upgrade > "$work/legacy-refusal" 2>&1; then
  echo "SOC_GATE_ERROR migration accepted legacy device evidence" >&2
  exit 1
fi
grep -q 'CORE_LEGACY_EVIDENCE' "$work/legacy-refusal" || { cat "$work/legacy-refusal" >&2; exit 1; }
check_legacy
echo "SOC_LEGACY_REFUSAL_OK"
# 仅在新建的恢复副本上移除门禁自己注入的那一行。含回执的原库一直保留至销毁。
for migration_db in restore_a restore_b; do
  docker exec "$pg" createdb -U postgres "$migration_db"
  docker exec -i "$pg" pg_restore --exit-on-error --single-transaction -U postgres \
    -d "$migration_db" < "$work/legacy.dump"
  check_legacy
  echo "SOC_RESTORE_OK $migration_db"
  migration_sql -c "DELETE FROM probe_uplink_receipt WHERE command_id='old-cmd' AND device_id='lab'"
  check_upgrade
  check_upgrade
  migrate alembic downgrade 0077_privilege_proof
  check_version 0077_privilege_proof
  check_upgrade
done
# 仅在恢复副本 A 植入审阅记录，既验证旧建议可追溯，又验证降级不会删除记录。
migration_db=restore_a
migration_sql <<'SQL'
INSERT INTO incident_model_review
(review_id,source_tenant_id,incident_id,publication_version,evidence_fingerprint,dedupe_key,
 actor,reason,evidence,simulated,state,lease_until,finished_at,result)
VALUES ('review-gate','lab','case-gate',1,repeat('a',64),repeat('b',64),
        'reviewer','offline regression','{}',true,'completed',now(),now(),'{"conclusion":"insufficient"}');
SQL
if migrate alembic downgrade 0079_preview_clock > "$work/review-rollback" 2>&1; then
  echo "SOC_GATE_ERROR lost review history" >&2
  exit 1
fi
grep -q 'incident_model_review contains audit history' "$work/review-rollback"
check_version "$target"
require_equal review.history insufficient "$(migration_sql -c "SELECT result->>'conclusion' FROM incident_model_review WHERE review_id='review-gate'")"
check_upgrade
echo "SOC_REVIEW_HISTORY_OK"
migration_db=restore_b
# 仅有正确版本号或缺失关键索引、证据时钟均不得通过。
migration_sql -c 'ALTER TABLE security_event DISABLE TRIGGER soc_evidence_version'
if migrate app.db.release_migration --upgrade > "$work/trigger" 2>&1; then
  echo "SOC_GATE_ERROR disabled evidence clock" >&2
  exit 1
fi
grep -q '调查证据版本触发器' "$work/trigger"
migration_sql -c 'ALTER TABLE security_event ENABLE TRIGGER soc_evidence_version'
# 即便索引名与当前迁移相同，非唯一索引不能取代并发幂等门禁。
migration_sql -c "ALTER INDEX uq_incident_review_active RENAME TO parked_review_index"
migration_sql -c "CREATE INDEX uq_incident_review_active ON incident_model_review(dedupe_key)"
if migrate app.db.release_migration --upgrade > "$work/review-index" 2>&1; then
  echo "SOC_GATE_ERROR missing review uniqueness" >&2
  exit 1
fi
grep -q '案件研判去重索引' "$work/review-index"
migration_sql -c "DROP INDEX uq_incident_review_active"
migration_sql -c "ALTER INDEX parked_review_index RENAME TO uq_incident_review_active"
check_upgrade
migration_sql -c 'DROP INDEX ix_weak_changed'
if migrate app.db.release_migration --upgrade > "$work/index" 2>&1; then
  echo "SOC_GATE_ERROR missing index" >&2
  exit 1
fi
grep -q 'ix_weak_changed' "$work/index"
echo "SOC_SCHEMA_REFUSAL_OK"
# 测试源、门禁脚本和声明文件按实际相对路径只读挂载，应用和迁移只取镜像内容。
# 应用与测试 Redis 共享专属无外网的 PostgreSQL 容器网络，不发布端口。
redis=$(docker run --pull=never --rm -d --network "container:$pg" redis:7 \
  redis-server --save "" --appendonly no)
for attempt in {1..60}; do
  if docker exec "$redis" redis-cli ping | grep -q PONG; then break; fi
  sleep .25
done
require_equal review.redis PONG "$(docker exec "$redis" redis-cli ping)"
url=$uri/release_test
"${run[@]}" -e DATABASE_URL="$url" -e EDR_PROBE_TIMELINE_PG_URL="$url" \
  -e REDIS_URL=redis://127.0.0.1:6379/0 -e EDR_OBSERVATION_PG_URL="$url" \
  -e PYTHONPATH=/app/backend:/app:/qa/backend:/qa/backend/tests/unit:/devtools \
  -v "$work/src/examples/sqlite_audit:/qa/examples/sqlite_audit:ro" \
  -v "$work/src/backend/pyproject.toml:/qa/backend/pyproject.toml:ro" \
  -v "$work/dev:/devtools:ro" -v "$work/src/backend/tests:/qa/backend/tests:ro" \
  -v "$work/src/.github:/qa/.github:ro" -v "$work/src/Makefile:/qa/Makefile:ro" \
  -v "$work/src/infra:/qa/infra:ro" -v "$work/src/scripts:/qa/scripts:ro" \
  -v "$work/src/frontend/tests/fixtures/investigation.json:/qa/frontend/tests/fixtures/investigation.json:ro" \
  --mount "type=bind,source=$scenario,target=/qa/data/mock/insider_data_exfiltration.scenario.json,readonly" \
  -v "$work/src/data/evaluation:/qa/data/evaluation:ro" \
  "$backend" -B -m pytest --strict-markers -c /qa/backend/pyproject.toml --rootdir=/qa/backend -p no:cacheprovider --asyncio-mode=auto \
  -o addopts= -q -rs --tb=short /qa/backend/tests/unit | tee "$work/results"
grep -Eq '[0-9]+ passed' "$work/results"
if grep -Eq '[0-9]+ (skipped|deselected|xfailed|xpassed)' "$work/results"; then exit 1; fi
# 验证两种任务模式均能由普通分析员提交、跟踪并回读业务结果。
migration_db=progress_test
migrate app.db.release_migration --upgrade
"${run[@]}" -e DATABASE_URL="$uri/progress_test" \
  -e REDIS_URL=redis://127.0.0.1:6379/8 -e CELERY_BROKER_URL=redis://127.0.0.1:6379/8 \
  -e CELERY_RESULT_BACKEND=redis://127.0.0.1:6379/9 \
  "$backend" -B /app/scripts/check_investigation_runtime.py
require_equal investigation.actions 0 "$(migration_sql -c 'SELECT count(*) FROM action')"
require_equal investigation.outcomes 4 "$(migration_sql -c "
  SELECT count(DISTINCT (i.task_mode, i.orchestration_mode)) FROM investigation_intent i
  JOIN security_event e USING (event_id)
  WHERE i.status='terminal' AND e.status='reporting' AND NOT i.include_response_execution
    AND NOT i.generate_report AND i.requested_tenant_id='lab'
    AND i.task_mode IN ('background','celery') AND i.orchestration_mode IN ('analysis_only','graph')")"
# 实际装包后跨进程派发，终态和报告必须可在重启后重新读取。
migration_db=evidence_test
migrate app.db.release_migration --upgrade
"${run[@]}" -e DATABASE_URL="$uri/evidence_test" \
  -e REDIS_URL=redis://127.0.0.1:6379/11 -e CELERY_BROKER_URL=redis://127.0.0.1:6379/11 \
  -e CELERY_RESULT_BACKEND=redis://127.0.0.1:6379/12 -e PYTHONPATH=/app:/app/scripts \
  -v "$work/src/backend/tests/unit/fixtures:/fixture:ro" \
  "$backend" -B /fixture/live_runtime.py
require_equal evidence.actions '1|1|0|0' "$(migration_sql -c "
  SELECT count(*), count(*) FILTER (WHERE action_category='system' AND tool_name='generate_report'
    AND action_level='l0' AND status='success' AND NOT writeback_required),
    (SELECT count(*) FROM disposition_outbox), (SELECT count(*) FROM action_execution_job) FROM action")"
require_equal evidence.citations 'file-1,login-1' "$(migration_sql -c "
  SELECT string_agg(e.source_ref->>'source_object_id', ',' ORDER BY e.source_ref->>'source_object_id')
    FROM evidence e JOIN report r USING(event_id)
   WHERE e.source_ref->>'parent_source_object_id'='case-1'
     AND e.source_ref->>'source_tenant_id'='lab' AND e.source_ref->>'connector_id'='lab-main'
     AND strpos(r.sections::text, e.evidence_id)>0")"
require_equal evidence.attempts '2|2' "$(migration_sql -c "
  SELECT count(*), count(DISTINCT a.tool_name) FILTER (
    WHERE a.status='success' AND a.projection_hash IS NOT NULL AND g.max_calls=1
    AND g.attempt_count=1 AND g.tenant_id='lab' AND g.execution_principal->>'actor_type'='adapter_evidence')
    FROM tool_call_attempt a JOIN tool_call_grant g USING(grant_id,event_id)")"
echo SOC_LIVE_EVIDENCE_OK
"$py" -B "$work/src/scripts/check_core_production.py" "$tag"
"$py" -B "$work/src/scripts/check_core_production.py" --adapter "$tag"
# 重新核对两份输入及锁，避免标签或文件在测试期间被替换。
final_tag=$("${baseline[@]}" --verify-head) || { echo "SOC_GATE_ERROR baseline.recheck" >&2; exit 1; }
require_equal baseline "$tag" "$final_tag"
final_backend=$(image_id backend) || exit 1
final_frontend=$(image_id frontend) || exit 1
require_equal backend.id "$backend" "$final_backend"
require_equal frontend.id "$frontend" "$final_frontend"
require_equal git.commit "$revision" "$(git rev-parse --verify HEAD)"
# 元数据与最终成功标记配套归档。清理失败时不得输出 SOC_IMAGE_PASS。
"$py" -B - "$revision" "$tag" "$backend" "$frontend" "$target" \
    "$(docker inspect -f '{{.Image}}' "$pg")" "$(docker inspect -f '{{.Image}}' "$redis")" <<'PYRECORD'
import hashlib
import json
from pathlib import Path
import sys

commit, tag, backend, frontend, migration, postgres, redis = sys.argv[1:]
contract = json.loads(Path("contracts/adapters/v1.json").read_text())
print("SOC_RELEASE_RECORD " + json.dumps({
    "commit": commit, "baseline": tag, "backend": backend, "frontend": frontend,
    "postgres": postgres, "redis": redis, "migration": migration,
    "sdk_version": contract["sdk_version"], "smoke_adapter": "shadowtrace-adapter-portlab==1.0.0",
    "manifest_sha256": hashlib.sha256(Path("infra/release-manifest.json").read_bytes()).hexdigest(),
}, sort_keys=True))
PYRECORD
gate_completed=1
