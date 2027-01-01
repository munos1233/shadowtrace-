# Prefer uv when lockfile is present; fall back to project venv / system python.
UV ?= uv
PYTHON ?= $(shell if [ -f "$(CURDIR)/backend/uv.lock" ]; then echo "$(UV) run --frozen --extra dev python"; elif [ -x "$(CURDIR)/backend/.venv/bin/python" ]; then echo "$(CURDIR)/backend/.venv/bin/python"; else echo python3; fi)

WORKTREE_ID ?= $(shell printf '%s' "$(CURDIR)" | cksum | cut -d ' ' -f 1)
COMPOSE_PROJECT_NAME ?= shadowtrace-$(WORKTREE_ID)
POSTGRES_PORT ?= 5432
REDIS_PORT ?= 6379
BACKEND_PORT ?= 8000
FRONTEND_PORT ?= 3000
MOCK_XDR_PORT ?= 8100
OTEL_HTTP_PORT ?= 4318
OTEL_GRPC_PORT ?= 4317
OTEL_PROMETHEUS_PORT ?= 8889
PROMETHEUS_PORT ?= 9090
GRAFANA_PORT ?= 3001

COMPOSE_FILE := $(CURDIR)/infra/docker-compose.yml
CELERY_SIGKILL_COMPOSE_FILE := $(CURDIR)/infra/docker-compose.celery-sigkill.yml
OBS_COMPOSE_FILE := $(CURDIR)/infra/observability/docker-compose.observability.yml
WORKER_COMPOSE_FILE := $(CURDIR)/infra/docker-compose.worker.yml
COMPOSE := COMPOSE_PROJECT_NAME="$(COMPOSE_PROJECT_NAME)" \
	POSTGRES_PORT="$(POSTGRES_PORT)" REDIS_PORT="$(REDIS_PORT)" \
	BACKEND_PORT="$(BACKEND_PORT)" FRONTEND_PORT="$(FRONTEND_PORT)" \
	MOCK_XDR_PORT="$(MOCK_XDR_PORT)" \
	docker compose --project-name "$(COMPOSE_PROJECT_NAME)" \
	-f "$(COMPOSE_FILE)"

# Demo profile (ISSUE-141): core + worker + scheduler + observability; in-network OTEL.
# ISSUE-245: demo gate PLAYBOOK_REQUIRED=true → health 503 unless playbook release ready.
DEMO_OTEL_ENABLED ?= true
DEMO_OTEL_ENDPOINT ?= http://otel-collector:4318
DEMO_PLAYBOOK_REQUIRED ?= true
COMPOSE_DEMO := COMPOSE_PROJECT_NAME="$(COMPOSE_PROJECT_NAME)" \
	POSTGRES_PORT="$(POSTGRES_PORT)" REDIS_PORT="$(REDIS_PORT)" \
	BACKEND_PORT="$(BACKEND_PORT)" FRONTEND_PORT="$(FRONTEND_PORT)" \
	MOCK_XDR_PORT="$(MOCK_XDR_PORT)" \
	OTEL_HTTP_PORT="$(OTEL_HTTP_PORT)" OTEL_GRPC_PORT="$(OTEL_GRPC_PORT)" \
	OTEL_PROMETHEUS_PORT="$(OTEL_PROMETHEUS_PORT)" PROMETHEUS_PORT="$(PROMETHEUS_PORT)" \
	GRAFANA_PORT="$(GRAFANA_PORT)" \
	OTEL_ENABLED="$(DEMO_OTEL_ENABLED)" \
	OTEL_EXPORTER_OTLP_ENDPOINT="$(DEMO_OTEL_ENDPOINT)" \
	PLAYBOOK_REQUIRED="$(DEMO_PLAYBOOK_REQUIRED)" \
	SEED_PLAYBOOK_RELEASE=true \
	TASK_MODE=celery \
	OBSERVABILITY_CONFIG_DIR="$(CURDIR)/infra/observability" \
	docker compose --project-name "$(COMPOSE_PROJECT_NAME)" \
	-f "$(COMPOSE_FILE)" -f "$(WORKER_COMPOSE_FILE)" -f "$(OBS_COMPOSE_FILE)" \
	--profile demo

# Optional: set WORKER=1 to include the Celery investigation worker (sets TASK_MODE=celery).
# DB migrations: only the backend container runs alembic; workers use SKIP_DB_MIGRATE (ISSUE-238).
WORKER ?=
WORKER_PROFILE = $(if $(WORKER),--profile worker,)
WORKER_COMPOSE = $(if $(WORKER),-f "$(WORKER_COMPOSE_FILE)",)
# Optional: set SCHEDULER=1 to include Celery Beat + ingestion worker (ISSUE-107).
SCHEDULER ?=
SCHEDULER_PROFILE = $(if $(SCHEDULER),--profile scheduler,)
export TASK_MODE := $(if $(WORKER),celery,$(if $(TASK_MODE),$(TASK_MODE),background))

CI_BUILD_PROJECT_PREFIX ?= $(COMPOSE_PROJECT_NAME)-ci-build
CELERY_SIGKILL_PROJECT_NAME ?= $(COMPOSE_PROJECT_NAME)-issue283-sigkill
CELERY_SIGKILL_ARTIFACT_DIR ?= $(CURDIR)/artifacts/issue-283

# Host-side URLs for tests that talk to Compose postgres/redis from the workstation / CI runner.
CI_DATABASE_URL ?= postgresql+asyncpg://shadowtrace:shadowtrace@localhost:$(POSTGRES_PORT)/shadowtrace
CI_REDIS_URL ?= redis://localhost:$(REDIS_PORT)/0

# Evaluation artifacts must bind to a stable source revision. Clean release
# archives carry SOURCE_REVISION instead of a .git directory, so prefer that
# file before Git (which could otherwise discover an unrelated parent repo).
# EVAL_CODE_SHA remains explicitly overrideable by CI or release tooling.
SOURCE_REVISION_FILE ?= $(CURDIR)/SOURCE_REVISION
EVAL_CODE_SHA ?= $(shell if [ -s "$(SOURCE_REVISION_FILE)" ]; then sed -n '1p' "$(SOURCE_REVISION_FILE)"; elif revision=$$(git -C "$(CURDIR)" rev-parse HEAD 2>/dev/null); then printf '%s' "$$revision"; else printf '%s' 0000000; fi)

.PHONY: up down down-v bootstrap smoke-bootstrap up-demo down-demo bootstrap-demo bootstrap-demo-analysis bootstrap-demo-full-loop smoke-demo demo-full-loop demo-guard-test up-observability down-observability llm-smoke test test-ci-lite lint fmt migrate migrate-down load-kb up-embedding-remote integration-test orchestration-test worker-smoke-test worker-nightly-pytest worker-nightly-smoke worker-nightly-matrix ingestion-scheduler-test auto-investigate-test autonomous-mock-e2e autonomous-mock-e2e-pytest autonomous-mock-e2e-worker-pytest autonomous-mock-e2e-worker-sigkill eval-full-loop eval-full-loop-matrix eval-eventtype-8 adversarial-closure-gates test-tools test-system test-regression update-baseline test-e2e-frontend frontend-test ci-lint ci-test ci-build update-contracts check-contract-drift check-migration-revisions evaluation-run evaluation-test detection-evaluation-run detection-production-comparison-run

up:
	$(COMPOSE) $(WORKER_COMPOSE) $(WORKER_PROFILE) $(SCHEDULER_PROFILE) up -d --build

down:
	@demo_running=$$($(COMPOSE_DEMO) ps -q 2>/dev/null | wc -l | tr -d ' '); \
	if [ "$$demo_running" != "0" ]; then \
	  echo "NOTE: demo/observability containers still running — use 'make down-demo' after 'make up-demo'." >&2; \
	fi
	$(COMPOSE) down

# Remove containers AND volumes (ISSUE-088 — full reset).
down-v:
	@demo_running=$$($(COMPOSE_DEMO) ps -q 2>/dev/null | wc -l | tr -d ' '); \
	if [ "$$demo_running" != "0" ]; then \
	  echo "NOTE: demo/observability containers still running — use 'make down-demo' after 'make up-demo'." >&2; \
	fi
	$(COMPOSE) down -v

# ---------------------------------------------------------------------------
# One-command bootstrap: migrate + seed demo scenarios (ISSUE-088)
#
# Requires core services already healthy (make up first).
# Always ensures playbook release is active (ISSUE-245).
# Set LOAD_KB=true to also load attack/case knowledge bases (~30-60 s extra).
# ---------------------------------------------------------------------------
bootstrap:
	@LOAD_KB="$(LOAD_KB)" \
	BOOTSTRAP_GENERATE_REPORT="$(BOOTSTRAP_GENERATE_REPORT)" \
	BOOTSTRAP_INCLUDE_RESPONSE="$(BOOTSTRAP_INCLUDE_RESPONSE)" \
	bash "$(CURDIR)/scripts/bootstrap.sh"

smoke-bootstrap:
	@SMOKE_TERMINAL_MODE="$(if $(SMOKE_TERMINAL_MODE),$(SMOKE_TERMINAL_MODE),off)" \
	SMOKE_TERMINAL_TIMEOUT_S="$(SMOKE_TERMINAL_TIMEOUT_S)" \
	SMOKE_TERMINAL_MIN_EVENTS="$(SMOKE_TERMINAL_MIN_EVENTS)" \
	SMOKE_TERMINAL_POLL_S="$(SMOKE_TERMINAL_POLL_S)" \
	bash "$(CURDIR)/scripts/smoke_bootstrap.sh"

# ---------------------------------------------------------------------------
# ISSUE-256 gold-path dynamic eval (mock-xdr seed → full_loop → scripted approve)
#
# Prerequisites: healthy stack with investigation execution
#   (make up-demo, or make up WORKER=1). Prefer one scenario for predictable
#   timing — worker celery -c 2 queues when 3 investigations run in parallel.
# Does NOT change production APPROVAL_TIMEOUT_MINUTES (default 30).
# ---------------------------------------------------------------------------
EVAL_SCENARIO ?= insider_data_exfiltration
# Deprecated CLI alias — prefer EVAL_SCENARIO= on the command line.
ifneq ($(origin SCENARIO),undefined)
EVAL_SCENARIO := $(SCENARIO)
endif
EVAL_MAX_EVENTS ?= 1
EVAL_DECISION ?= approve
EVAL_REQUIRE_CLOSED ?=
BOOTSTRAP_AUTH_TOKEN ?= bootstrap-token
BOOTSTRAP_GENERATE_REPORT ?= false
BOOTSTRAP_INCLUDE_RESPONSE ?= false
eval-full-loop:
	@echo "[eval-full-loop] gold fixture=seed_mock_xdr_and_ingest scenario=$(EVAL_SCENARIO)"
	@echo "[eval-full-loop] EMBEDDING_MODE stays mock — do not -f infra/docker-compose.embedding-remote.yml"
	@echo "[eval-full-loop] scripted $(EVAL_DECISION) — never finish via APPROVAL_TIMEOUT"
	@echo "[eval-full-loop] profile=$(if $(EVAL_REQUIRE_CLOSED),strict CLOSED,compat)"
	COMPOSE_PROJECT_NAME="$(COMPOSE_PROJECT_NAME)" \
	BACKEND_PORT="$(BACKEND_PORT)" \
	python3 "$(CURDIR)/scripts/dynamic_eval_full_loop.py" \
		--seed-via-compose \
		--scenario "$(EVAL_SCENARIO)" \
		--base-url "http://127.0.0.1:$(BACKEND_PORT)" \
		--token "$(BOOTSTRAP_AUTH_TOKEN)" \
		--max-events "$(EVAL_MAX_EVENTS)" \
		--decision "$(EVAL_DECISION)" \
		$(if $(EVAL_REQUIRE_CLOSED),--require-closed,)

# ---------------------------------------------------------------------------
# ISSUE-301 dynamic-eval matrix (fresh Compose project + volumes per scenario)
# ---------------------------------------------------------------------------
EVAL_MATRIX_SCENARIOS ?= insider_data_exfiltration,account_anomaly_fp,suspicious_domain_access
EVAL_MATRIX_ARTIFACT_DIR ?=
EVAL_MATRIX_REQUIRE_CLOSED ?=
# ISSUE-313: default on so matrix uses semantic/pressure gates (set 0 to disable).
EVAL_MATRIX_PROFILE_BY_SCENARIO ?= 1
EVAL_MATRIX_FRESH_VOLUMES ?= 1
# ISSUE-304 smoke terminal profiles (see scripts/smoke_event_terminal.py)
SMOKE_TERMINAL_MODE ?=
SMOKE_TERMINAL_TIMEOUT_S ?= 600
SMOKE_TERMINAL_MIN_EVENTS ?= 3
SMOKE_TERMINAL_POLL_S ?= 5
eval-full-loop-matrix:
	@echo "[eval-full-loop-matrix] scenarios=$(EVAL_MATRIX_SCENARIOS)"
	@echo "[eval-full-loop-matrix] fresh project/volumes per scenario; in-network exec (no host ports)"
	@# --require-closed and --profile-by-scenario are mutually exclusive; strict
	@# CLOSED opts out of per-scenario semantic/pressure profiles automatically.
	python3 "$(CURDIR)/scripts/dynamic_eval_matrix.py" \
		--scenarios "$(EVAL_MATRIX_SCENARIOS)" \
		$(if $(filter 0,$(EVAL_MATRIX_FRESH_VOLUMES)),--no-fresh-volumes,--fresh-volumes) \
		$(if $(EVAL_MATRIX_ARTIFACT_DIR),--artifact-dir "$(EVAL_MATRIX_ARTIFACT_DIR)",) \
		$(if $(EVAL_MATRIX_REQUIRE_CLOSED),--require-closed,) \
		$(if $(EVAL_MATRIX_REQUIRE_CLOSED),,$(if $(filter 0,$(EVAL_MATRIX_PROFILE_BY_SCENARIO)),,--profile-by-scenario))

# ---------------------------------------------------------------------------
# EventType-8 gold suite (docs/eval-8-eventtype-gold-paths-plan.md §6)
# Default acceptance is Canonical Mock XDR + real LLM. Does not change
# eval-full-loop / demo-full-loop. Phase 1 does not alter packs/KB.
# Prerequisites: stack with worker + ``make load-kb``.
# CJK workspace paths: COMPOSE_BAKE=0 DOCKER_BUILDKIT=0
# ---------------------------------------------------------------------------
eval-eventtype-8:
	@echo "[eval-eventtype-8] suite=eventtype8 scenario=$(EVAL_SCENARIO) (unset EVAL_SCENARIO to keep script default insider)"
	@echo "[eval-eventtype-8] requires make load-kb already loaded into the stack (1期 does not change seeds)"
	@echo "[eval-eventtype-8] EMBEDDING_MODE stays mock — do not -f infra/docker-compose.embedding-remote.yml"
	@echo "[eval-eventtype-8] CJK compose path: COMPOSE_BAKE=0 DOCKER_BUILDKIT=0"
	@echo "[eval-eventtype-8] scripted $(EVAL_DECISION) — never finish via APPROVAL_TIMEOUT"
	COMPOSE_PROJECT_NAME="$(COMPOSE_PROJECT_NAME)" \
	BACKEND_PORT="$(BACKEND_PORT)" \
	python3 "$(CURDIR)/scripts/dynamic_eval_full_loop.py" \
		--suite eventtype8 \
		--seed-via-compose \
		--require-closed \
		--scenario "$(EVAL_SCENARIO)" \
		--base-url "http://127.0.0.1:$(BACKEND_PORT)" \
		--token "$(BOOTSTRAP_AUTH_TOKEN)" \
		--max-events "$(EVAL_MAX_EVENTS)" \
		--decision "$(EVAL_DECISION)"

# ---------------------------------------------------------------------------
# Mock demo full stack (ISSUE-141 / #647): core + worker + scheduler + OTEL
# Default ``make up`` / ``make bootstrap`` unchanged.
# ---------------------------------------------------------------------------
up-demo:
	@bash "$(CURDIR)/scripts/demo_mock_guard.sh"
	$(COMPOSE_DEMO) up -d --build

down-demo:
	$(COMPOSE_DEMO) down

# Analysis-only demo seed (ISSUE-352): default BOOTSTRAP_INCLUDE_RESPONSE=false — no
# response execution; events do NOT reach Approve→Execute→Verify→CLOSED. Prefer
# bootstrap-demo-full-loop / demo-full-loop for the official CLOSED gold path.
bootstrap-demo:
	@bash "$(CURDIR)/scripts/demo_mock_guard.sh"
	@$(MAKE) bootstrap BOOTSTRAP_INCLUDE_RESPONSE=false

# Explicit alias — same as bootstrap-demo (analysis seed, not CLOSED).
bootstrap-demo-analysis: bootstrap-demo

# Full-loop bootstrap profile (ISSUE-304): response + report; pauses on waiting_approval.
# Close with ``make eval-full-loop`` / ``dynamic_eval_approve.py`` — never APPROVAL_TIMEOUT.
bootstrap-demo-full-loop:
	@bash "$(CURDIR)/scripts/demo_mock_guard.sh"
	@$(MAKE) bootstrap \
		BOOTSTRAP_GENERATE_REPORT=true \
		BOOTSTRAP_INCLUDE_RESPONSE=true

# Official single-scenario CLOSED gold path (requires up-demo or WORKER=1).
demo-full-loop:
	@bash "$(CURDIR)/scripts/demo_mock_guard.sh"
	@$(MAKE) eval-full-loop EVAL_REQUIRE_CLOSED=1

smoke-demo:
	@bash "$(CURDIR)/scripts/demo_mock_guard.sh"
	COMPOSE_PROJECT_NAME="$(COMPOSE_PROJECT_NAME)" \
	BACKEND_PORT="$(BACKEND_PORT)" FRONTEND_PORT="$(FRONTEND_PORT)" \
	MOCK_XDR_PORT="$(MOCK_XDR_PORT)" \
	GRAFANA_PORT="$(GRAFANA_PORT)" PROMETHEUS_PORT="$(PROMETHEUS_PORT)" \
	OTEL_HTTP_PORT="$(OTEL_HTTP_PORT)" \
	BOOTSTRAP_AUTH_TOKEN="$(BOOTSTRAP_AUTH_TOKEN)" \
	SMOKE_TERMINAL_MODE="$(if $(SMOKE_TERMINAL_MODE),$(SMOKE_TERMINAL_MODE),compat)" \
	SMOKE_TERMINAL_TIMEOUT_S="$(SMOKE_TERMINAL_TIMEOUT_S)" \
	SMOKE_TERMINAL_MIN_EVENTS="$(SMOKE_TERMINAL_MIN_EVENTS)" \
	SMOKE_TERMINAL_POLL_S="$(SMOKE_TERMINAL_POLL_S)" \
	PYTHON="$(PYTHON)" \
	bash "$(CURDIR)/scripts/smoke_demo.sh"

demo-guard-test:
	@bash "$(CURDIR)/scripts/test_demo_mock_guard.sh"

up-observability:
	COMPOSE_PROJECT_NAME="$(COMPOSE_PROJECT_NAME)" \
	OTEL_HTTP_PORT="$(OTEL_HTTP_PORT)" OTEL_GRPC_PORT="$(OTEL_GRPC_PORT)" \
	OTEL_PROMETHEUS_PORT="$(OTEL_PROMETHEUS_PORT)" PROMETHEUS_PORT="$(PROMETHEUS_PORT)" \
	GRAFANA_PORT="$(GRAFANA_PORT)" \
	OBSERVABILITY_CONFIG_DIR="$(CURDIR)/infra/observability" \
	docker compose --project-name "$(COMPOSE_PROJECT_NAME)" \
	-f "$(OBS_COMPOSE_FILE)" up -d

down-observability:
	COMPOSE_PROJECT_NAME="$(COMPOSE_PROJECT_NAME)" \
	docker compose --project-name "$(COMPOSE_PROJECT_NAME)" \
	-f "$(OBS_COMPOSE_FILE)" down

# LLM provider smoke (ISSUE-106): optional outbound when LLM_MODE=openai_compatible.
llm-smoke:
	cd backend && $(PYTHON) ../scripts/llm_smoke_test.py

# Apply / roll back the database schema. Override DATABASE_URL to target a host
# (e.g. DATABASE_URL=postgresql+asyncpg://shadowtrace:shadowtrace@localhost:5432/shadowtrace).
migrate:
	cd backend && $(PYTHON) -m app.db.release_migration --upgrade

# 只回退已核验的结构版本。0078 降至 0077 会移除弱线索引用和失败窗口表。
# 0070 删除的旧表无法通过降级重建，跨越不可逆边界须使用同一时间点的完整备份恢复。
migrate-down:
	@set -eu; \
	case "$${MIGRATE_TARGET:-}" in \
	  0078_shadow_coverage|0077_privilege_proof) ;; \
	  *) echo "需显式选择 MIGRATE_TARGET=0078_shadow_coverage 或 0077_privilege_proof。跨越 0070 等不可逆边界需从同一时间点的完整备份恢复。" >&2; exit 2;; \
	esac; \
	test -n "$${DATABASE_URL:-}" || { echo "回退必须显式提供 DATABASE_URL" >&2; exit 2; }; \
	cd backend && $(PYTHON) -m alembic downgrade "$$MIGRATE_TARGET"

# --- ISSUE-042 / ISSUE-043 / ISSUE-044 / ISSUE-245 knowledge base loaders --- #
load-kb:
	cd backend && $(PYTHON) -m scripts.load_attack_kb
	cd backend && $(PYTHON) -m scripts.load_attack_stix_release
	cd backend && $(PYTHON) -m scripts.load_case_kb
	cd backend && $(PYTHON) -m scripts.load_org_context_kb
	cd backend && $(PYTHON) -m scripts.load_playbook_release

# P2 demo track only (docs/rag-remote-embedding-demo.md). NOT eval-eventtype-8.
# Does not change SOURCE_MODE / DISPOSITION_ADAPTER_KIND / TOOL_MODE.
# After recreate: make load-kb once. Do not loop load-kb. EMBEDDING_RELEASE_ID must change.
EMBEDDING_REMOTE_COMPOSE := $(CURDIR)/infra/docker-compose.embedding-remote.yml
up-embedding-remote:
	@echo "[embedding-remote] NOT eval-eventtype-8 / eval-full-loop. Canonical Mock KIND unchanged."
	@echo "[embedding-remote] After up: make load-kb once (same model; EMBEDDING_RELEASE_ID != mock-v1)."
	$(COMPOSE) -f "$(EMBEDDING_REMOTE_COMPOSE)" $(WORKER_COMPOSE) $(WORKER_PROFILE) up -d --no-deps backend worker

.PHONY: check-core-ci check-release-image core-endurance-smoke core-endurance-24h
core-endurance-smoke:
	backend/.venv/bin/python -I -B backend/tests/soak/run.py --profile smoke

core-endurance-24h:
	backend/.venv/bin/python -I -B backend/tests/soak/run.py --profile soak24

check-core-ci:
	cd backend && $(PYTHON) ../scripts/check_core_ci.py

check-release-image:
	bash scripts/check_release_image.sh --build

test: check-core-ci
	cd backend && $(PYTHON) -m pytest -q tests/unit/test_core_ci.py \
		tests/unit/test_core_deployment.py tests/unit/test_release_migration.py \
		tests/unit/test_core_main_sync.py::test_core_tree_has_no_ohos_adapter_imports

test-ci-lite: test check-contract-drift check-migration-revisions lint

lint:
	cd backend && $(PYTHON) -m ruff check app tests && $(PYTHON) -m mypy app

fmt:
	cd backend && $(PYTHON) -m ruff check --fix app tests && $(PYTHON) -m ruff format app tests

# Core 持久化、编排、Celery 和回读用例共用隔离环境，禁止误连正在运行的开发栈。
integration-test orchestration-test worker-smoke-test worker-nightly-pytest \
adversarial-closure-gates auto-investigate-test autonomous-mock-e2e-pytest \
ingestion-scheduler-test test-system test-regression: ci-test

worker-nightly-smoke:
	bash "$(CURDIR)/scripts/celery_worker_smoke.sh"

worker-nightly-matrix: worker-nightly-pytest autonomous-mock-e2e-worker-pytest

autonomous-mock-e2e: autonomous-mock-e2e-pytest
autonomous-mock-e2e-worker-pytest: autonomous-mock-e2e-pytest autonomous-mock-e2e-worker-sigkill

test-tools:
	cd backend && $(PYTHON) -m pytest tests/test_tools/ \
		tests/integration/test_tool_system.py -v -m "not integration" \
		--cov=app.tools --cov=app.providers.tools \
		--cov-report=term-missing --cov-fail-under=80

# --- ISSUE-283 real Celery SIGKILL / redelivery durability gate ------------ #
autonomous-mock-e2e-worker-sigkill:
	@set -eu; \
	project="$(CELERY_SIGKILL_PROJECT_NAME)"; \
	artifact_dir="$(CELERY_SIGKILL_ARTIFACT_DIR)"; \
	rm -rf "$$artifact_dir"; \
	mkdir -p "$$artifact_dir"; \
	compose() { \
		COMPOSE_PROJECT_NAME="$$project" \
		POSTGRES_PORT="$(POSTGRES_PORT)" REDIS_PORT="$(REDIS_PORT)" \
		BACKEND_PORT="$(BACKEND_PORT)" FRONTEND_PORT="$(FRONTEND_PORT)" \
		MOCK_XDR_PORT="$(MOCK_XDR_PORT)" \
		docker compose --project-name "$$project" \
			-f "$(COMPOSE_FILE)" -f "$(CELERY_SIGKILL_COMPOSE_FILE)" \
			--profile worker "$$@"; \
	}; \
	cleanup() { \
		status=$$?; \
		trap - EXIT INT TERM; \
		if [ "$$status" -ne 0 ]; then \
			compose ps -a || true; \
			compose logs --no-color --tail 300 postgres redis mock-xdr backend worker || true; \
		fi; \
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --build --wait --wait-timeout 240 postgres redis mock-xdr backend worker; \
	cd "$(CURDIR)/backend"; \
	POSTGRES_PORT="$(POSTGRES_PORT)" REDIS_PORT="$(REDIS_PORT)" \
		BACKEND_PORT="$(BACKEND_PORT)" FRONTEND_PORT="$(FRONTEND_PORT)" \
		MOCK_XDR_PORT="$(MOCK_XDR_PORT)" \
		DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		CELERY_BROKER_URL="$(CI_REDIS_URL)" TASK_MODE=celery \
		MOCK_XDR_URL="http://127.0.0.1:$(MOCK_XDR_PORT)" \
		$(PYTHON) -m scripts.celery_worker_sigkill_gate \
		--project "$$project" \
		--compose-file "$(COMPOSE_FILE)" \
		--compose-file "$(CELERY_SIGKILL_COMPOSE_FILE)" \
		--artifact-dir "$$artifact_dir" \
		--redis-url "$(CI_REDIS_URL)" \
		--mock-xdr-url "http://127.0.0.1:$(MOCK_XDR_PORT)"

# Core 的基准必须逐项审查，禁止旧版脚本批量覆盖。
update-baseline:
	@echo "请运行 make evaluation-run 和 make detection-evaluation-run，逐项审核 artifacts/evaluation 中的差异。" >&2
	@exit 2

# --- ISSUE-111 frontend Vitest unit tests (Playwright e2e stays separate) --- #
frontend-test:
	cd frontend && corepack enable && corepack prepare pnpm@9.15.9 --activate
	cd frontend && pnpm install --frozen-lockfile
	cd frontend && pnpm test

# --- ISSUE-077 frontend Playwright e2e (optional; does not block P0 CI) --- #
# Requires a healthy Compose stack (postgres/redis/backend/frontend).
# Usage: docker compose up -d && make test-e2e-frontend
# Backend container entrypoint applies alembic on boot.
E2E_FRONTEND_URL ?= http://127.0.0.1:$(FRONTEND_PORT)
E2E_BACKEND_URL ?= http://127.0.0.1:$(BACKEND_PORT)/api/v1
E2E_AUTH_TOKEN ?= e2e-token

test-e2e-frontend:
	@set -eu; \
	echo "Checking frontend health at $(E2E_FRONTEND_URL)/health …"; \
	curl --fail --show-error --silent "$(E2E_FRONTEND_URL)/health" >/dev/null; \
	echo "Checking backend health at $(E2E_BACKEND_URL)/health …"; \
	curl --fail --show-error --silent "$(E2E_BACKEND_URL)/health" >/dev/null; \
	cd "$(CURDIR)/frontend"; \
	(corepack enable && corepack prepare pnpm@9.15.9 --activate || true); \
	pnpm install --frozen-lockfile; \
	pnpm exec playwright install chromium; \
	E2E_FRONTEND_URL="$(E2E_FRONTEND_URL)" \
	E2E_BACKEND_URL="$(E2E_BACKEND_URL)" \
	E2E_AUTH_TOKEN="$(E2E_AUTH_TOKEN)" \
		pnpm test:e2e

# --- ISSUE-112 contract drift / frozen export -------------------------------- #
update-contracts:
	cd backend && $(UV) run --frozen --extra dev python ../scripts/export_contracts.py

check-contract-drift:
	cd backend && $(UV) run --frozen --extra dev python ../scripts/check_contract_drift.py

check-migration-revisions:
	cd backend && $(UV) run --frozen --extra dev python ../scripts/check_migration_revisions.py

# 仅使用本次任务启动的 PostgreSQL 和 Redis。端口由 Docker 动态分配，
# 地址从容器读回，不接受工作站 DATABASE_URL、CI_DATABASE_URL 或 .env.live。
define START_CORE_CI_SERVICES
set -eu; \
project="shadowtrace-core-ci-$$(date +%s)-$$$$"; \
compose() { \
	POSTGRES_PORT="127.0.0.1:" REDIS_PORT="127.0.0.1:" \
	docker compose --project-name "$$project" -f "$(COMPOSE_FILE)" "$$@"; \
}; \
cleanup() { \
	status=$$?; trap - EXIT INT TERM; \
	compose down --volumes --remove-orphans || status=1; \
	exit "$$status"; \
}; \
trap cleanup EXIT INT TERM; \
compose up -d --wait --wait-timeout 120 postgres redis; \
compose exec -T postgres createdb -U shadowtrace shadowtrace_ci; \
pg_addr=$$(compose port postgres 5432); redis_addr=$$(compose port redis 6379); \
case "$$pg_addr" in 127.0.0.1:5432) exit 1;; 127.0.0.1:[0-9]*) ;; *) exit 1;; esac; \
case "$$redis_addr" in 127.0.0.1:6379) exit 1;; 127.0.0.1:[0-9]*) ;; *) exit 1;; esac; \
export DATABASE_URL="postgresql+asyncpg://shadowtrace:shadowtrace@$$pg_addr/shadowtrace_ci"; \
export REDIS_URL="redis://$$redis_addr/0"; \
export CELERY_BROKER_URL="$$REDIS_URL" CELERY_RESULT_BACKEND="redis://$$redis_addr/1"; \
export EDR_PROBE_TIMELINE_PG_URL="$$DATABASE_URL" EDR_OBSERVATION_PG_URL="$$DATABASE_URL"; \
cd "$(CURDIR)/backend"; \
$(PYTHON) -m app.db.release_migration --upgrade
endef

# --- ISSUE-105 evaluation pipeline (artifact-only; mock-only replay) ---------- #
evaluation-run:
	@$(START_CORE_CI_SERVICES); \
	$(PYTHON) -m scripts.run_evaluation \
		--database-url "$$DATABASE_URL" \
		--output "$(CURDIR)/artifacts/evaluation/latest_run.json" \
		--code-sha "$(EVAL_CODE_SHA)" \
		--seed 42 \
		--threshold-manifest "$(CURDIR)/data/evaluation/shadowtrace_demo_v1/threshold_manifest.json" \
		--compare-baseline "$(CURDIR)/data/evaluation/shadowtrace_demo_v1/baseline_artifact.json"

evaluation-test:
	@$(START_CORE_CI_SERVICES); \
	$(PYTHON) -m pytest tests/evaluation/ -v --tb=short

# --- ISSUE-126 detection shadow evaluation (required gate; mock-only replay) --- #
detection-evaluation-run:
	@$(START_CORE_CI_SERVICES); \
	$(PYTHON) -m scripts.run_detection_evaluation \
		--database-url "$$DATABASE_URL" \
		--output "$(CURDIR)/artifacts/evaluation/detection_latest_run.json" \
		--code-sha "$(EVAL_CODE_SHA)" \
		--seed 42 \
		--threshold-manifest "$(CURDIR)/data/evaluation/detection_shadow_v1/threshold_manifest.json" \
		--compare-baseline "$(CURDIR)/data/evaluation/detection_shadow_v1/baseline_artifact.json"

# --- ISSUE-126 detection production comparison (Phase B; requires promoted candidates) --- #
detection-production-comparison-run:
	@$(START_CORE_CI_SERVICES); \
	DETECTION_PHASE_A="$(CURDIR)/artifacts/evaluation/detection_latest_run.json"; \
	$(PYTHON) -m scripts.run_detection_evaluation \
		--database-url "$$DATABASE_URL" \
		--output "$$DETECTION_PHASE_A" \
		--code-sha "$(EVAL_CODE_SHA)" \
		--seed 42 \
		--threshold-manifest "$(CURDIR)/data/evaluation/detection_shadow_v1/threshold_manifest.json"; \
	$(PYTHON) -m scripts.bootstrap_detection_production_promotions \
		--database-url "$$DATABASE_URL" --redis-url "$$REDIS_URL" \
		--phase-a-artifact "$$DETECTION_PHASE_A" \
		--dataset-dir "$(CURDIR)/data/evaluation/detection_production_v1" \
		--threshold-manifest "$(CURDIR)/data/evaluation/detection_shadow_v1/threshold_manifest.json"; \
	$(PYTHON) -m scripts.run_detection_production_comparison \
		--database-url "$$DATABASE_URL" \
		--phase-a-artifact "$$DETECTION_PHASE_A" \
		--dataset-dir "$(CURDIR)/data/evaluation/detection_production_v1" \
		--output "$(CURDIR)/artifacts/evaluation/detection_production_latest.json" \
		--code-sha "$(EVAL_CODE_SHA)" \
		--seed 42 \
		--compare-baseline "$(CURDIR)/data/evaluation/detection_production_v1/baseline_comparison_artifact.json"

# --- ISSUE-009 local / CI parity gates ------------------------------------ #
ci-lint:
	cd backend && $(UV) lock --check && $(UV) sync --frozen --extra dev
	$(MAKE) check-core-ci check-contract-drift check-migration-revisions
	cd backend && $(UV) run --frozen --extra dev ruff check app tests
	cd backend && $(UV) run --frozen --extra dev ruff format --check app tests
	cd backend && $(UV) run --frozen --extra dev mypy app
	cd frontend && corepack enable && corepack prepare pnpm@9.15.9 --activate
	cd frontend && pnpm install --frozen-lockfile
	cd frontend && pnpm lint
	cd frontend && pnpm typecheck
	# ISSUE-111: same Vitest step as CI frontend-build; use `make frontend-test` for frontend-only.
	cd frontend && pnpm test

ci-test:
	cd backend && $(UV) lock --check && $(UV) sync --frozen --extra dev
	@$(START_CORE_CI_SERVICES); \
	$(PYTHON) -m pytest tests -o addopts= --cov=app --cov-report=term --cov-report=xml:coverage.xml \
		--junitxml=junit-default.xml --durations=25 --durations-min=0.5; \
	$(PYTHON) scripts/summarize_pytest_junit.py junit-default.xml; \
	$(PYTHON) ../scripts/check_core_ci.py --junit junit-default.xml; \
	$(PYTHON) -m coverage report \
		--include='app/orchestration/*,app/agents/super_agent.py' \
		--fail-under=75

ci-build: check-release-image
	cd frontend && corepack enable && corepack prepare pnpm@9.15.9 --activate
	cd frontend && pnpm install --frozen-lockfile
	cd frontend && pnpm build && pnpm run verify:production-build
	@set -e; \
	project="$(CI_BUILD_PROJECT_PREFIX)-$$(date +%s)-$$$$"; \
	compose() { \
		COMPOSE_PROJECT_NAME="$$project" \
		POSTGRES_PORT="$(POSTGRES_PORT)" REDIS_PORT="$(REDIS_PORT)" \
		BACKEND_PORT="$(BACKEND_PORT)" FRONTEND_PORT="$(FRONTEND_PORT)" \
		docker compose --project-name "$$project" \
			-f "$(COMPOSE_FILE)" "$$@"; \
	}; \
	cleanup() { \
		status=$$?; \
		trap - EXIT INT TERM; \
		if [ "$$status" -ne 0 ]; then \
			compose ps -a || true; \
			compose logs --no-color postgres redis backend frontend || true; \
		fi; \
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	python3 "$(CURDIR)/scripts/check_docker_build_context.py" --validate-dockerignore; \
	python3 "$(CURDIR)/scripts/check_docker_build_context.py" --context backend-root --seed-dirty; \
	python3 "$(CURDIR)/scripts/check_docker_build_context.py" --context frontend --seed-dirty; \
	compose build; \
	backend_image=$$(python3 "$(CURDIR)/scripts/check_docker_build_context.py" \
		--resolve-compose-image backend \
		--project-name "$$project" \
		--compose-file "$(COMPOSE_FILE)"); \
	python3 "$(CURDIR)/scripts/check_docker_build_context.py" --inspect-image "$$backend_image"; \
	compose up -d --wait --wait-timeout 180; \
	for service in postgres redis mock-xdr backend frontend; do \
		container_id=$$(compose ps -q "$$service"); \
		if [ -z "$$container_id" ]; then \
			echo "$$service container is missing"; \
			exit 1; \
		fi; \
		health=$$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}missing{{end}}' "$$container_id"); \
		if [ "$$health" != "healthy" ]; then \
			echo "$$service is not healthy: $$health"; \
			exit 1; \
		fi; \
	done; \
	compose ps; \
	curl --fail --show-error --silent \
		"http://127.0.0.1:$(BACKEND_PORT)/api/v1/health" >/dev/null; \
	curl --fail --show-error --silent \
		"http://127.0.0.1:$(FRONTEND_PORT)/health" >/dev/null; \
	curl --fail --show-error --silent \
		"http://127.0.0.1:$(MOCK_XDR_PORT)/mock-xdr/v1/health" >/dev/null
