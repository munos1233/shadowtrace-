# Prefer uv when lockfile is present; fall back to project venv / system python.
UV ?= uv
PYTHON ?= $(shell if [ -f "$(CURDIR)/backend/uv.lock" ]; then echo "$(UV) run --frozen python"; elif [ -x "$(CURDIR)/backend/.venv/bin/python" ]; then echo "$(CURDIR)/backend/.venv/bin/python"; else echo python3; fi)

WORKTREE_ID ?= $(shell printf '%s' "$(CURDIR)" | cksum | cut -d ' ' -f 1)
COMPOSE_PROJECT_NAME ?= shadowtrace-$(WORKTREE_ID)
POSTGRES_PORT ?= 5432
REDIS_PORT ?= 6379
BACKEND_PORT ?= 8000
FRONTEND_PORT ?= 3000
OHOS_PROBE_BIND_PORT ?= 9527
OHOS_PROBE_TLS_MODE ?= loopback-plain
DEMO_PROBE_HOST ?= 127.0.0.1
DEMO_PROBE_DEVICE ?= ohos-demo-board-01
DEMO_TENANT_ID ?= ohos
DEMO_AUTH_TOKEN ?= bootstrap-token
DEMO_CA_CERT ?=
DEMO_CLIENT_CERT ?=
DEMO_CLIENT_KEY ?=
DEMO_PROBE_TOKEN ?=
DEMO_DEVICE_SECRET ?=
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
	OHOS_PROBE_BIND_PORT="$(OHOS_PROBE_BIND_PORT)" \
	docker compose --project-name "$(COMPOSE_PROJECT_NAME)" \
	-f "$(COMPOSE_FILE)"

# Optional: set WORKER=1 to include the Celery investigation worker (sets TASK_MODE=celery).
# DB migrations: only the backend container runs alembic; workers use SKIP_DB_MIGRATE (ISSUE-238).
WORKER ?=
WORKER_PROFILE = $(if $(WORKER),--profile worker,)
WORKER_COMPOSE = $(if $(WORKER),-f "$(WORKER_COMPOSE_FILE)",)
# Optional: set SCHEDULER=1 to include Celery Beat + ingestion worker (ISSUE-107).
SCHEDULER ?=
SCHEDULER_PROFILE = $(if $(SCHEDULER),--profile scheduler,)
export TASK_MODE := $(if $(WORKER),celery,$(if $(TASK_MODE),$(TASK_MODE),background))

INTEGRATION_PROJECT_NAME ?= $(COMPOSE_PROJECT_NAME)-integration
CI_TEST_PROJECT_NAME ?= $(COMPOSE_PROJECT_NAME)-ci-test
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

.PHONY: up down down-v demo-probe-loop up-observability down-observability llm-smoke test test-ci-lite lint fmt migrate migrate-down load-kb up-embedding-remote integration-test orchestration-test worker-smoke-test worker-nightly-pytest worker-nightly-smoke worker-nightly-matrix ingestion-scheduler-test auto-investigate-test autonomous-mock-e2e autonomous-mock-e2e-pytest autonomous-mock-e2e-worker-pytest adversarial-closure-gates test-tools test-system test-regression update-baseline test-e2e-frontend frontend-test ci-lint ci-test ci-build update-contracts check-contract-drift check-migration-revisions evaluation-run evaluation-test detection-evaluation-run detection-production-comparison-run

up:
	$(COMPOSE) $(WORKER_COMPOSE) $(WORKER_PROFILE) $(SCHEDULER_PROFILE) up -d --build

down:
	$(COMPOSE) down

# Remove containers AND volumes (full reset).
down-v:
	$(COMPOSE) down -v

# ---------------------------------------------------------------------------
# Local OpenHarmony EDR Probe demo loop:
#   Simulated probe connect/report (:9527) -> observation ingest -> correlation -> console API
# ---------------------------------------------------------------------------
demo-probe-loop:
	cd backend && $(PYTHON) ../scripts/seed_probe_demo.py \
		--probe-host "$(DEMO_PROBE_HOST)" \
		--probe-port "$(OHOS_PROBE_BIND_PORT)" \
		--tls-mode "$(OHOS_PROBE_TLS_MODE)" \
		--device-id "$(DEMO_PROBE_DEVICE)" \
		--tenant-id "$(DEMO_TENANT_ID)" \
		--api-base-url "http://127.0.0.1:$(BACKEND_PORT)" \
		--auth-token "$(DEMO_AUTH_TOKEN)" \
		$(if $(DEMO_CA_CERT),--ca-cert "$(DEMO_CA_CERT)",) \
		$(if $(DEMO_CLIENT_CERT),--client-cert "$(DEMO_CLIENT_CERT)",) \
		$(if $(DEMO_CLIENT_KEY),--client-key "$(DEMO_CLIENT_KEY)",) \
		$(if $(DEMO_PROBE_TOKEN),--probe-token "$(DEMO_PROBE_TOKEN)",) \
		$(if $(DEMO_DEVICE_SECRET),--device-secret "$(DEMO_DEVICE_SECRET)",)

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
	cd backend && $(PYTHON) -m alembic upgrade head

migrate-down:
	cd backend && $(PYTHON) -m alembic downgrade base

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

test:
	cd backend && $(PYTHON) -m pytest tests/unit/test_seed_probe_demo.py tests/unit/test_ohos_probe_single_worker_guard.py -v

# Lightweight local gate — migration revisions + probe entrypoint tests + lint.
test-ci-lite:
	$(MAKE) check-migration-revisions
	cd backend && $(PYTHON) -m pytest \
		tests/unit/test_seed_probe_demo.py \
		tests/unit/test_ohos_probe_single_worker_guard.py \
		tests/unit/test_ohos_probe_adapter.py \
		tests/unit/test_ohos_probe_tls.py \
		-v --tb=short
	$(MAKE) lint

lint:
	cd backend && $(PYTHON) -m ruff check app tests && $(PYTHON) -m mypy app

fmt:
	cd backend && $(PYTHON) -m ruff check --fix app tests && $(PYTHON) -m ruff format app tests

# --- ISSUE-347 adversarial quality profile (scorecard visibility; P0 stays fail-soft) ---
# Default mirrors backend-closure-gates-mock CI: unscored output_quality bucket in audit JSON.
# Set ADVERSARIAL_OUTPUT_QUALITY_BLOCKING=true locally to drill blocking semantics.
ADVERSARIAL_OUTPUT_QUALITY_BLOCKING ?= false
ADVERSARIAL_QUALITY_JUDGE_ENABLED ?= false
adversarial-closure-gates:
	@set -eu; \
	project="$(INTEGRATION_PROJECT_NAME)"; \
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
			compose logs --no-color postgres redis || true; \
		fi; \
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --wait --wait-timeout 120 postgres redis; \
	cd "$(CURDIR)/backend"; \
	production_rc=0; \
	adversarial_rc=0; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		OUTPUT_QUALITY_BLOCKING="$(ADVERSARIAL_OUTPUT_QUALITY_BLOCKING)" \
		QUALITY_JUDGE_ENABLED="$(ADVERSARIAL_QUALITY_JUDGE_ENABLED)" \
		$(PYTHON) -m pytest \
		tests/integration/test_production_full_loop_disposition.py \
		-m integration -v --tb=short -o addopts= \
		|| production_rc=$$?; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		OUTPUT_QUALITY_BLOCKING="$(ADVERSARIAL_OUTPUT_QUALITY_BLOCKING)" \
		QUALITY_JUDGE_ENABLED="$(ADVERSARIAL_QUALITY_JUDGE_ENABLED)" \
		$(PYTHON) -m pytest \
		tests/adversarial/test_agent_adversarial_full_loop.py \
		-m adversarial_audit -v --tb=short -o addopts= \
		|| adversarial_rc=$$?; \
	if [ "$$production_rc" -ne 0 ] || [ "$$adversarial_rc" -ne 0 ]; then \
		exit 1; \
	fi

# --- ISSUE-025 tool-system integration quality gate ---------------------- #
# In-memory Registry/Executor/Mock chains + unit tool tests.
# - Excludes `@pytest.mark.integration` (needs Dockerized Postgres/Redis).
# - Enforces statement coverage >= 80% on app.tools + app.providers.tools.
# - Expected runtime: well under 3 minutes (typically ~30s locally).
# Equivalent:
#   cd backend && pytest tests/test_tools/ tests/integration/test_tool_system.py \
#     -v -m "not integration" --cov=app.tools --cov=app.providers.tools \
#     --cov-fail-under=80
test-tools:
	cd backend && $(PYTHON) -m pytest tests/test_tools/ \
		tests/integration/test_tool_system.py -v -m "not integration" \
		--cov=app.tools --cov=app.providers.tools \
		--cov-report=term-missing --cov-fail-under=80

# --- ISSUE-017 data-foundation integration quality gate ------------------ #
integration-test:
	@set -eu; \
	project="$(INTEGRATION_PROJECT_NAME)"; \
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
			compose logs --no-color postgres redis || true; \
		fi; \
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --wait --wait-timeout 120 postgres redis; \
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(PYTHON) -m pytest tests/integration -m integration -v

# --- ISSUE-055 orchestration integration quality gate -------------------- #
orchestration-test:
	@set -eu; \
	project="$(INTEGRATION_PROJECT_NAME)"; \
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
			compose logs --no-color postgres redis || true; \
		fi; \
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --wait --wait-timeout 120 postgres redis; \
	cd "$(CURDIR)/backend"; \
		DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(PYTHON) -m pytest tests/integration/test_orchestration.py -m orchestration -v \
		--cov=app.orchestration --cov=app.agents.super_agent \
		--cov-report=term-missing --cov-fail-under=75

# --- ISSUE-117 Celery worker / broker semantics quality gate ---------------- #
worker-smoke-test:
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(PYTHON) -m pytest \
		tests/test_core/test_celery_health.py \
		tests/test_core/test_celery_delivery.py \
		tests/test_api/test_celery_worker_health.py \
		tests/test_tasks/test_worker_tasks.py \
		tests/test_tasks/test_celery_redelivery_matrix.py \
		tests/test_api/test_celery_investigation.py \
		tests/test_tasks/test_investigation_tasks.py -q

# --- ISSUE-117 Phase B nightly matrix (pytest; Docker smoke optional) ----------- #
# ISSUE-371: pyproject addopts excludes ``nightly``; -o addopts= keeps the
# non-eager worker smoke in this matrix (same as celery-worker-nightly.yml).
worker-nightly-pytest:
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(PYTHON) -m pytest \
		tests/test_core/test_celery_health.py \
		tests/test_core/test_celery_delivery.py \
		tests/test_tasks/test_celery_redelivery_matrix.py \
		tests/test_api/test_celery_investigation.py \
		tests/test_tasks/test_investigation_tasks.py \
		-o addopts= -q

worker-nightly-smoke:
	bash "$(CURDIR)/scripts/celery_worker_smoke.sh"

worker-nightly-matrix: worker-nightly-pytest autonomous-mock-e2e-worker-pytest
	@echo "Phase B pytest matrix + ISSUE-110 worker-gated E2E passed."
	@echo "Prerequisite: Docker with worker profile (see autonomous-mock-e2e-worker-pytest)."

# --- ISSUE-108 auto-investigate intent quality gate ------------------------- #
auto-investigate-test:
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(PYTHON) -m pytest tests/test_services/test_auto_investigate_policy.py \
		tests/test_services/test_investigation_intent_service.py \
		tests/test_services/test_investigation_intent_crash_windows.py \
		tests/integration/test_auto_investigate_mock.py \
		tests/test_api/test_investigation_intents_api.py \
		tests/test_tasks/test_investigation_tasks.py -q

# --- ISSUE-110 autonomous mock full-loop E2E (requires postgres+redis; worker for full gate) --- #
autonomous-mock-e2e-pytest:
	@set -eu; \
	project="$(INTEGRATION_PROJECT_NAME)"; \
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
			compose logs --no-color postgres redis || true; \
		fi; \
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --wait --wait-timeout 120 postgres redis; \
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		TASK_MODE=celery \
		CELERY_BROKER_URL="$(CI_REDIS_URL)" \
		$(PYTHON) -m pytest tests/integration/autonomous_e2e/ \
		-m "integration and not autonomous_mock_e2e" -v --tb=short

autonomous-mock-e2e: autonomous-mock-e2e-pytest
	@echo "Integration scenarios A–E (no worker) passed."
	@echo "Full ISSUE-110 gate: make autonomous-mock-e2e-worker-pytest"

autonomous-mock-e2e-worker-pytest:
	@set -eu; \
	project="$(INTEGRATION_PROJECT_NAME)"; \
	compose() { \
		COMPOSE_PROJECT_NAME="$$project" \
		POSTGRES_PORT="$(POSTGRES_PORT)" REDIS_PORT="$(REDIS_PORT)" \
		BACKEND_PORT="$(BACKEND_PORT)" FRONTEND_PORT="$(FRONTEND_PORT)" \
		docker compose --project-name "$$project" \
			-f "$(COMPOSE_FILE)" --profile worker "$$@"; \
	}; \
	cleanup() { \
		status=$$?; \
		trap - EXIT INT TERM; \
		if [ "$$status" -ne 0 ]; then \
			compose ps -a || true; \
			compose logs --no-color postgres redis worker || true; \
		fi; \
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --wait --wait-timeout 180 postgres redis worker; \
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		TASK_MODE=celery \
		CELERY_BROKER_URL="$(CI_REDIS_URL)" \
		$(PYTHON) -m pytest tests/integration/autonomous_e2e/ \
		-m "autonomous_mock_e2e" -v --tb=short

# --- ISSUE-107 ingestion scheduler quality gate ----------------------------- #
ingestion-scheduler-test:
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(PYTHON) -m pytest tests/test_ingestion/test_ingestion_scheduler.py -q

# --- ISSUE-086 full-system quality gate ----------------------------------- #
test-system:
	@set -eu; \
	project="$(INTEGRATION_PROJECT_NAME)"; \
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
			compose logs --no-color postgres redis || true; \
		fi; \
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --wait --wait-timeout 120 postgres redis; \
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(PYTHON) -m pytest tests/system/ -m system -v --tb=short

# --- ISSUE-087 regression golden-path snapshot gate ----------------------- #
test-regression:
	@set -eu; \
	project="$(INTEGRATION_PROJECT_NAME)"; \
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
			compose logs --no-color postgres redis || true; \
		fi; \
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --wait --wait-timeout 120 postgres redis; \
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(PYTHON) -m pytest tests/regression/ -m regression -v --tb=short

update-baseline:
	@set -eu; \
	project="$(INTEGRATION_PROJECT_NAME)"; \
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
			compose logs --no-color postgres redis || true; \
		fi; \
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	printf 'This will overwrite all regression baselines under backend/tests/regression/baseline/.\n'; \
	printf 'Type ISSUE-087 to confirm: '; \
	read confirm; \
	if [ "$$confirm" != "ISSUE-087" ]; then \
		echo "Aborted baseline refresh (confirmation mismatch)." >&2; \
		exit 1; \
	fi; \
	compose up -d --wait --wait-timeout 120 postgres redis; \
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		UPDATE_BASELINE=1 UPDATE_BASELINE_CONFIRM=ISSUE-087 $(PYTHON) -m scripts.update_regression_baseline

# --- ISSUE-111 frontend Vitest unit tests (Playwright e2e stays separate) --- #
frontend-test:
	cd frontend && (corepack enable && corepack prepare pnpm@9.15.9 --activate || true)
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
	cd backend && $(UV) run --frozen python ../scripts/export_contracts.py

check-contract-drift:
	cd backend && $(UV) run --frozen python ../scripts/check_contract_drift.py

check-migration-revisions:
	cd backend && $(UV) run --frozen python ../scripts/check_migration_revisions.py

# --- ISSUE-105 evaluation pipeline (artifact-only; mock-only replay) ---------- #
evaluation-run:
	@set -eu; \
	project="$(INTEGRATION_PROJECT_NAME)"; \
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
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --wait --wait-timeout 120 postgres; \
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" $(PYTHON) -m alembic upgrade head; \
	DATABASE_URL="$(CI_DATABASE_URL)" $(PYTHON) -m scripts.run_evaluation \
		--output "$(CURDIR)/artifacts/evaluation/latest_run.json" \
		--code-sha "$(EVAL_CODE_SHA)" \
		--seed 42 \
		--threshold-manifest "$(CURDIR)/data/evaluation/shadowtrace_demo_v1/threshold_manifest.json" \
		--compare-baseline "$(CURDIR)/data/evaluation/shadowtrace_demo_v1/baseline_artifact.json"

evaluation-test:
	@set -eu; \
	project="$(INTEGRATION_PROJECT_NAME)"; \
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
			compose logs --no-color postgres || true; \
		fi; \
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --wait --wait-timeout 120 postgres; \
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" $(PYTHON) -m alembic upgrade head; \
	DATABASE_URL="$(CI_DATABASE_URL)" \
		$(PYTHON) -m pytest tests/evaluation/ -m evaluation -v --tb=short

# --- ISSUE-126 detection shadow evaluation (required gate; mock-only replay) --- #
detection-evaluation-run:
	@set -eu; \
	project="$(INTEGRATION_PROJECT_NAME)"; \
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
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --wait --wait-timeout 120 postgres; \
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" $(PYTHON) -m alembic upgrade head; \
	DATABASE_URL="$(CI_DATABASE_URL)" $(PYTHON) -m scripts.run_detection_evaluation \
		--output "$(CURDIR)/artifacts/evaluation/detection_latest_run.json" \
		--code-sha "$(EVAL_CODE_SHA)" \
		--seed 42 \
		--threshold-manifest "$(CURDIR)/data/evaluation/detection_shadow_v1/threshold_manifest.json" \
		--compare-baseline "$(CURDIR)/data/evaluation/detection_shadow_v1/baseline_artifact.json"

# --- ISSUE-126 detection production comparison (Phase B; requires promoted candidates) --- #
detection-production-comparison-run:
	@set -eu; \
	project="$(INTEGRATION_PROJECT_NAME)"; \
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
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --wait --wait-timeout 120 postgres redis; \
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" $(PYTHON) -m alembic upgrade head; \
	DETECTION_PHASE_A="$(CURDIR)/artifacts/evaluation/detection_latest_run.json"; \
	DATABASE_URL="$(CI_DATABASE_URL)" $(PYTHON) -m scripts.run_detection_evaluation \
		--output "$$DETECTION_PHASE_A" \
		--code-sha "$(EVAL_CODE_SHA)" \
		--seed 42 \
		--threshold-manifest "$(CURDIR)/data/evaluation/detection_shadow_v1/threshold_manifest.json"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(PYTHON) -m scripts.bootstrap_detection_production_promotions \
		--phase-a-artifact "$$DETECTION_PHASE_A" \
		--dataset-dir "$(CURDIR)/data/evaluation/detection_production_v1" \
		--threshold-manifest "$(CURDIR)/data/evaluation/detection_shadow_v1/threshold_manifest.json"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(PYTHON) -m scripts.run_detection_production_comparison \
		--phase-a-artifact "$$DETECTION_PHASE_A" \
		--dataset-dir "$(CURDIR)/data/evaluation/detection_production_v1" \
		--output "$(CURDIR)/artifacts/evaluation/detection_production_latest.json" \
		--code-sha "$(EVAL_CODE_SHA)" \
		--seed 42 \
		--compare-baseline "$(CURDIR)/data/evaluation/detection_production_v1/baseline_comparison_artifact.json"

# --- ISSUE-009 local / CI parity gates ------------------------------------ #
ci-lint:
	cd backend && $(UV) sync --frozen --extra dev
	$(MAKE) check-migration-revisions
	cd backend && $(UV) run --frozen ruff check app tests
	cd backend && $(UV) run --frozen ruff format --check app tests
	cd backend && $(UV) run --frozen mypy app
	cd frontend && (corepack enable && corepack prepare pnpm@9.15.9 --activate || true)
	cd frontend && pnpm install --frozen-lockfile
	cd frontend && pnpm lint
	cd frontend && pnpm typecheck
	# ISSUE-111: same Vitest step as CI frontend-build; use `make frontend-test` for frontend-only.
	cd frontend && pnpm test

ci-test:
	cd backend && $(UV) sync --frozen --extra dev
	@set -eu; \
	project="$(CI_TEST_PROJECT_NAME)"; \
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
			compose logs --no-color postgres redis || true; \
		fi; \
		compose down --volumes --remove-orphans || true; \
		exit "$$status"; \
	}; \
	trap cleanup EXIT INT TERM; \
	compose up -d --wait --wait-timeout 120 postgres redis; \
	cd "$(CURDIR)/backend"; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(UV) run --frozen pytest --cov=app --cov-report=term --cov-report=xml:coverage.xml \
		--junitxml=junit-default.xml --durations=25 --durations-min=0.5; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(UV) run --frozen python scripts/summarize_pytest_junit.py junit-default.xml; \
	DATABASE_URL="$(CI_DATABASE_URL)" REDIS_URL="$(CI_REDIS_URL)" \
		$(UV) run --frozen coverage report \
		--include='app/orchestration/*,app/agents/super_agent.py' \
		--fail-under=75

ci-build:
	cd frontend && (corepack enable && corepack prepare pnpm@9.15.9 --activate || true)
	cd frontend && pnpm install --frozen-lockfile
	cd frontend && pnpm build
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
	for service in postgres redis backend frontend; do \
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
		"http://127.0.0.1:$(FRONTEND_PORT)/health" >/dev/null

.PHONY: core-endurance-smoke core-endurance-24h
core-endurance-smoke:
	backend/.venv/bin/python -I -B backend/tests/soak/run.py --profile smoke

core-endurance-24h:
	backend/.venv/bin/python -I -B backend/tests/soak/run.py --profile soak24
