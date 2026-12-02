#!/usr/bin/env python3
"""Apply the `ai:assist` client scope (D-018 #9) to the RUNNING Keycloak realm via the admin API. Idempotent.

Fresh installs get the same result from keycloak/realm-claims.template.json. The admin password is read from
secrets/kc_admin_password and is never printed. Run from the repository root:
    python3 scripts/keycloak_apply_ai_scope.py
"""
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

KC = "http://127.0.0.1:8081"
REALM = "claims"
SCOPE = "ai:assist"
CLIENTS = ["provider-a", "provider-b", "payor-a", "payor-b"]


def call(method, path, token=None, body=None, form=None):
    data = urllib.parse.urlencode(form).encode() if form else (json.dumps(body).encode() if body is not None else None)
    headers = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(KC + path, data=data, method=method, headers=headers)
    # KC is a hard-coded http://127.0.0.1:8081 constant; no user-controlled URL or scheme reaches urlopen.
    with urllib.request.urlopen(req, timeout=15) as r:  # nosec B310
        raw = r.read()
        return r.status, (json.loads(raw) if raw else None)


def main() -> int:
    pw = (Path(__file__).resolve().parent.parent / "secrets" / "kc_admin_password").read_text().strip()
    _, tok = call("POST", "/realms/master/protocol/openid-connect/token",
                  form={"grant_type": "password", "client_id": "admin-cli", "username": "kc-admin", "password": pw})
    token = tok["access_token"]
    base = f"/admin/realms/{REALM}"
    _, scopes = call("GET", f"{base}/client-scopes", token)
    scope = next((s for s in scopes if s["name"] == SCOPE), None)
    if scope is None:
        call("POST", f"{base}/client-scopes", token, {"name": SCOPE, "protocol": "openid-connect",
             "description": "Permission ai:assist (D-018 #9)",
             "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "false"}})
        _, scopes = call("GET", f"{base}/client-scopes", token)
        scope = next(s for s in scopes if s["name"] == SCOPE)
        print(f"created client scope {SCOPE}")
    for cid in CLIENTS:
        _, found = call("GET", f"{base}/clients?clientId={cid}", token)
        internal = found[0]["id"]
        _, current = call("GET", f"{base}/clients/{internal}/default-client-scopes", token)
        if any(s["name"] == SCOPE for s in current):
            print(f"{cid}: already has {SCOPE}")
            continue
        call("PUT", f"{base}/clients/{internal}/default-client-scopes/{scope['id']}", token)
        print(f"{cid}: added {SCOPE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
