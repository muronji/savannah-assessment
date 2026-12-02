#!/usr/bin/env bash
# CI job (nightly / manual): start the whole stack and run the real-token Keycloak, gateway and AI suites, then a passive
# OWASP ZAP baseline THROUGH the WAF. Tokens and secrets are never printed; reports go to $REPORTS.
source "$(dirname "$0")/ci_common.sh"
ensure_env

log "Render Keycloak realm and Docker secret files from .env"
python3 scripts/render_realm.py
python3 scripts/render_secrets.py

# Keycloak runs as UID 1000. When the runner user differs (GitHub-hosted runners: UID 1001), hand the Keycloak-only
# secret files to UID 1000, keeping the restrictive 600/700 modes (F-035; CI run failed with keycloak "unhealthy").
if [ "$(id -u)" != "1000" ]; then
  log "Runner UID $(id -u) != Keycloak UID 1000: transferring Keycloak secret files to UID 1000 (modes unchanged)"
  sudo chown 1000:1000 secrets/kc_admin_password
  sudo chown -R 1000:1000 keycloak/rendered
fi

log "Start the stack"
docker compose up -d --build
for c in db keycloak api mock-llm ai-proxy apisix waf; do wait_healthy "claims-lab-$c-1" 300; done

reset_rate_limits() { docker compose restart apisix >/dev/null; wait_healthy claims-lab-apisix-1 120; }
redact() { sed -E 's/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/<JWT-REDACTED>/g'; }

log "Keycloak real-token suite"
docker compose --profile test run --rm api-tests pytest -m keycloak -p no:warnings -q 2>&1 | redact
reset_rate_limits
log "Gateway (WAF + APISIX) suite"
docker compose --profile test run --rm api-tests pytest -m gateway -p no:warnings -q 2>&1 | redact
reset_rate_limits
log "AI proxy end-to-end suite"
docker compose --profile test run --rm api-tests pytest -m ai -p no:warnings -q 2>&1 | redact

log "OWASP ZAP passive baseline through the WAF (fails on WARN or FAIL)"
reset_rate_limits
token="$(python3 - <<'PY'
import json, urllib.parse, urllib.request
env = dict(l.strip().split("=", 1) for l in open(".env") if "=" in l and not l.startswith("#"))
data = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": "provider-a",
                               "client_secret": env["KC_SECRET_PROVIDER_A"]}).encode()
print(json.load(urllib.request.urlopen("http://127.0.0.1:8081/realms/claims/protocol/openid-connect/token", data))["access_token"])
PY
)"
if [ "${CI:-}" = "true" ]; then echo "::add-mask::$token"; fi   # GitHub Actions masks it in all later log output
docker run --rm --network claims-lab_gateway -v "$REPORTS:/zap/wrk:rw" \
  -e ZAP_AUTH_HEADER=Authorization -e ZAP_AUTH_HEADER_VALUE="Bearer $token" -e ZAP_AUTH_HEADER_SITE=waf \
  "$ZAP_IMAGE" zap-baseline.py -t http://waf:8080/api/v1/claims -m 1 -J zap-baseline.json -r zap-baseline.html
unset token
echo "Integration: all suites and ZAP baseline passed"
