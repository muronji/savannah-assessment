#!/usr/bin/env bash
# CI job: build our images, scan them with Trivy, produce CycloneDX SBOMs, and scan repo config (IaC/misconfig).
# GATE: fails on any HIGH/CRITICAL vulnerability that HAS a fix (--ignore-unfixed): those must be patched (D-015, F-025).
# Unfixed vendor CVEs are tracked as residual risk (R-001..R-006, F-022, F-025), not hidden: see the JSON reports.
# Vendor images we don't build (Keycloak, PostgreSQL) are scanned for the report only (non-blocking), set SKIP_VENDOR=1 to skip.
source "$(dirname "$0")/ci_common.sh"
ensure_env

TRIVY_CACHE="${TRIVY_CACHE:-$ROOT/.trivy-cache}"; mkdir -p "$TRIVY_CACHE"
trivy() { docker run --rm -v "$TRIVY_CACHE:/root/.cache/trivy" -v "$REPORTS:/reports" "$@"; }

log "Trivy: repository config, Dockerfiles, compose and secrets (fails on HIGH/CRITICAL)"
docker run --rm -v "$ROOT:/src:ro" -v "$TRIVY_CACHE:/root/.cache/trivy" -v "$REPORTS:/reports" "$TRIVY_IMAGE" fs --quiet \
  --scanners misconfig,secret --severity HIGH,CRITICAL --exit-code 1 \
  --skip-files /src/.env --skip-dirs /src/secrets --skip-dirs /src/keycloak/rendered --skip-dirs /src/ci-reports --skip-dirs /src/.trivy-cache /src

log "Build images"
docker compose build api ai-proxy apisix waf

scan() {  # scan <image> <gate:yes|no>
  local img="$1" gate="$2" name tar
  name="$(echo "$img" | tr ':/@' '___')"; tar="$REPORTS/${name:?}.tar"
  # Vendor images (Keycloak, PostgreSQL) aren't built by this job, so a fresh CI runner doesn't have them: pull by their
  # pinned digest if absent (CI run 46870282860 failed here with "reference does not exist").
  docker image inspect "$img" >/dev/null 2>&1 || docker pull --quiet "$img"
  docker save "$img" -o "${tar:?}"
  trivy "$TRIVY_IMAGE" image --quiet --timeout 20m --input "/reports/${name}.tar" --scanners vuln --format json --output "/reports/trivy-${name}.json"
  trivy "$TRIVY_IMAGE" image --quiet --timeout 20m --input "/reports/${name}.tar" --format cyclonedx --output "/reports/sbom-${name}.cdx.json"
  if [ "$gate" = "yes" ]; then
    trivy "$TRIVY_IMAGE" image --quiet --timeout 20m --input "/reports/${name}.tar" --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1
  fi
  rm -f -- "${tar:?}"
  echo "  scanned $img (gate=$gate)"
}

image_of() { docker compose config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["services"][sys.argv[1]]["image"])' "$1"; }
for svc in api ai-proxy apisix waf; do
  scan "$(image_of "$svc")" yes
done
if [ "${SKIP_VENDOR:-0}" != "1" ]; then
  for svc in keycloak db; do scan "$(image_of "$svc")" no; done
fi
echo "Images: no fixable HIGH/CRITICAL vulnerabilities in images we build"
