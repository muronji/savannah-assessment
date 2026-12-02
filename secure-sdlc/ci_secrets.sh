#!/usr/bin/env bash
# CI job: secret scanning of the FULL git history with Gitleaks (default rules + .gitleaks.toml). Fails on any finding.
source "$(dirname "$0")/ci_common.sh"

log "Gitleaks: full git history"
docker run --rm --network none -v "$ROOT:/repo:ro" -v "$REPORTS:/reports" --entrypoint sh "$GITLEAKS_IMAGE" -c \
  'git config --global --add safe.directory /repo && gitleaks git /repo --config /repo/.gitleaks.toml --redact --no-banner --exit-code 1 --report-format json --report-path /reports/gitleaks.json'
echo "Gitleaks: no secrets in any commit"
