# Shared settings for the CI job scripts (sourced, not executed). Same commands run locally and in GitHub Actions.
# Every tool is pinned: container images by digest, Python tools by exact version (14-day rule, D-014).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PY_IMAGE="python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
GITLEAKS_IMAGE="ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
TRIVY_IMAGE="aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
ZAP_IMAGE="zaproxy/zap-stable:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af"
BANDIT="bandit==1.9.4"
SEMGREP="semgrep==1.185.0"
PIP_AUDIT="pip-audit==2.10.1"

REPORTS="${REPORTS:-$ROOT/ci-reports}"       # git-ignored; uploaded as an artifact in CI
mkdir -p "$REPORTS"
chmod 777 "$REPORTS"                            # tool containers run as various non-root users

log() { printf '\n==> %s\n' "$*"; }

# Run Python-based tools (pinned versions) in a throwaway container: repo read-only, reports writable.
tools() {
  local packages="$1" cmd="$2" install="true"
  if [ -n "$packages" ]; then
    install="pip install -q --root-user-action=ignore --disable-pip-version-check --no-cache-dir $packages >/dev/null"
  fi
  docker run --rm -e HOME=/tmp -e SEMGREP_SEND_METRICS=off -v "$ROOT:/src:ro" -v "$REPORTS:/reports" -w /src "$PY_IMAGE" \
    sh -c "$install && $cmd"
}

# CI only: create a throwaway .env with random values. Locally, never overwrite or invent one.
ensure_env() {
  if [ -f .env ]; then return 0; fi
  if [ "${CI:-}" != "true" ]; then
    echo "ERROR: .env is missing. Copy .env.example to .env and set real values (see secure-sdlc/README.md)." >&2
    exit 1
  fi
  log "CI: generating a throwaway .env (random values, never printed)"
  umask 077
  sed -e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/" \
      -e "s/^APP_DB_PASSWORD=.*/APP_DB_PASSWORD=$(openssl rand -hex 24)/" \
      -e "s/^KC_ADMIN_PASSWORD=.*/KC_ADMIN_PASSWORD=$(openssl rand -hex 24)/" \
      -e "s/^KC_SECRET_PROVIDER_A=.*/KC_SECRET_PROVIDER_A=$(openssl rand -hex 32)/" \
      -e "s/^KC_SECRET_PROVIDER_B=.*/KC_SECRET_PROVIDER_B=$(openssl rand -hex 32)/" \
      -e "s/^KC_SECRET_PAYOR_A=.*/KC_SECRET_PAYOR_A=$(openssl rand -hex 32)/" \
      -e "s/^KC_SECRET_PAYOR_B=.*/KC_SECRET_PAYOR_B=$(openssl rand -hex 32)/" \
      .env.example > .env
}

wait_healthy() {  # wait_healthy <container> [timeout-seconds]
  local c="$1" t="${2:-180}" s=""
  for _ in $(seq 1 $((t / 3))); do
    s="$(docker inspect "$c" --format '{{.State.Health.Status}}' 2>/dev/null || true)"
    [ "$s" = "healthy" ] && return 0
    sleep 3
  done
  echo "ERROR: $c not healthy (last status: ${s:-unknown})" >&2
  docker logs --tail 30 "$c" >&2 || true
  return 1
}
