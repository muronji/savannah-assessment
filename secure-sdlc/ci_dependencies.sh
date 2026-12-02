#!/usr/bin/env bash
# CI job: dependency (SCA) checks. Fails if any pinned package is missing from PyPI, too new, unpinned,
# or has a known vulnerability (pip-audit, OSV/PyPI advisory data).
source "$(dirname "$0")/ci_common.sh"

LOCKS="api/requirements.lock.txt api/requirements-dev.lock.txt ai-proxy/requirements.lock.txt ai-proxy/requirements-dev.lock.txt"

log "Package existence, pinning and 14-day age gate"
tools "" "python secure-sdlc/check_packages.py $LOCKS"

log "pip-audit: known vulnerabilities in every lock file"
tools "$PIP_AUDIT" "for f in $LOCKS; do echo \"-- \$f\"; pip-audit --no-deps --disable-pip --strict -r \$f -f json -o /reports/pip-audit-\$(echo \$f | tr / _).json && pip-audit --no-deps --disable-pip --strict -r \$f 2>&1 | grep -v '^WARNING'; done"
echo "Dependencies: all checks passed"
