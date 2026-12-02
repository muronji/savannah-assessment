#!/usr/bin/env bash
# CI job: the default API suite (against a real PostgreSQL container) and the AI proxy unit/app suite (no network).
# Integration suites needing Keycloak / gateway / AI stack run in ci_integration.sh.
source "$(dirname "$0")/ci_common.sh"
ensure_env

log "Docker secret files from .env (values never printed)"
python3 scripts/render_secrets.py

log "PostgreSQL"
docker compose up -d db
wait_healthy claims-lab-db-1 120

log "API default suite (excludes keycloak / gateway / ai markers)"
docker compose --profile test build api-tests
docker compose --profile test run --rm api-tests pytest -p no:warnings -q --junitxml=/tmp/junit.xml

log "AI proxy unit + application suite (container has no network)"
docker build -q --target test -t claims-lab-ai-tests:ci ai-proxy >/dev/null
docker run --rm --network none claims-lab-ai-tests:ci pytest -p no:warnings -q
echo "Unit tests: passed"
