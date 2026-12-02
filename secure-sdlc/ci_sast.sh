#!/usr/bin/env bash
# CI job: static analysis. Bandit (Python security linter) + Semgrep (registry packs + project rules). Fails on any finding.
# False positives are handled only by narrow, justified inline markers (nosec / nosemgrep), never by global ignores.
source "$(dirname "$0")/ci_common.sh"

CODE="api/app ai-proxy/app ai-proxy/mock_llm scripts"

log "Bandit: application code and scripts"
tools "$BANDIT" "bandit -r $CODE -f json -o /reports/bandit.json -q || true; bandit -r $CODE -q"

log "Semgrep: self-test of the project rules (rule must flag every ruleid line and no ok line)"
tools "$SEMGREP" "semgrep --test --metrics=off --disable-version-check secure-sdlc/semgrep"

log "Semgrep: registry packs + project rules"
tools "$SEMGREP" "semgrep scan --error --metrics=off --disable-version-check \
  --config p/python --config p/owasp-top-ten --config p/dockerfile --config p/docker-compose --config p/secrets \
  --config secure-sdlc/semgrep/claims-rules.yml \
  --exclude secure-sdlc/semgrep --sarif-output=/reports/semgrep.sarif \
  api ai-proxy scripts keycloak gateway compose.yaml"
echo "SAST: no findings"
