#!/bin/sh
# Apply schema before serving traffic so Compose/e2e never hit an empty DB.
# Set SKIP_DB_MIGRATE=true for services that must not run alembic (ISSUE-238):
# mock-xdr (stateless), Celery worker / beat (backend owns migrate).
# Set SEED_PLAYBOOK_RELEASE=true on the backend (demo/dev Compose) so
# /ops/health.playbook_resources is ready before the process accepts traffic (ISSUE-245).
# Workers/schedulers must leave SEED_PLAYBOOK_RELEASE unset/false (backend owns seed).
set -eu
if [ "${SKIP_DB_MIGRATE:-}" != "true" ]; then
  echo "Verifying and applying release migration ..."
  python -m app.db.release_migration --upgrade
  echo "Migrations applied."
fi
if [ "${SEED_PLAYBOOK_RELEASE:-}" = "true" ]; then
  echo "Seeding playbook release (SEED_PLAYBOOK_RELEASE=true) ..."
  # Nested tree matches Dockerfile layout; module path is backend.scripts.*
  (cd /app/backend && python -m scripts.load_playbook_release)
  echo "Playbook release seed complete."
fi
exec "$@"
