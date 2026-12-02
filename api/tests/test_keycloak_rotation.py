"""D. Signing-key rotation with the real Keycloak and an API process that is NOT restarted.

Behaviour under test (PyJWT 2.15.1 PyJWKClient, as configured in app/auth.py):
- An unknown `kid` triggers one forced JWKS refresh, unless the last successful fetch was less than
  `cooldown_duration` (30 s) ago. During that window the token is refused (401): fail closed, never accepted.
- After the cooldown, the same token is accepted by the SAME API instance, with no restart.
- A key that isn't in Keycloak's JWKS is never trusted, even if its `kid` looks right.

The test adds a temporary RS256 key with a higher priority (so Keycloak signs with it), then deletes it.
Run with: pytest -m keycloak
"""
from __future__ import annotations

import time
import uuid

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.keycloak_support import API, active_rs256_kid, admin, bearer, claims, get_token, header, real_client

pytestmark = [pytest.mark.keycloak, pytest.mark.keycloak_admin, pytest.mark.db]
URL = "/api/v1/claims"
COOLDOWN = 30


def add_rotation_key() -> str:
    realm_id = admin("GET", "").json()["id"]
    rep = {"name": f"rotation-test-{uuid.uuid4().hex[:6]}", "providerId": "rsa-generated",
           "providerType": "org.keycloak.keys.KeyProvider", "parentId": realm_id,
           "config": {"priority": ["500"], "enabled": ["true"], "active": ["true"], "keySize": ["2048"], "algorithm": ["RS256"]}}
    r = admin("POST", "/components", json=rep)
    assert r.status_code == 201, f"adding rotation key failed with HTTP {r.status_code}"
    return r.headers["Location"].rsplit("/", 1)[-1]


def test_rotated_signing_key_is_accepted_without_restart_and_untrusted_keys_never_are():
    timeline: list[str] = []
    old_kid = active_rs256_kid()
    with real_client() as api:                              # one API instance for the whole test (no restart)
        old_token = get_token("provider-a")
        assert header(old_token)["kid"] == old_kid
        r = api.get(URL, headers=bearer(old_token))
        first_fetch = time.monotonic()                      # the API's JWKS cache is now warm with the old key only
        assert r.status_code == 200
        timeline.append(f"t+0s old kid accepted (JWKS fetched)")

        component_id = add_rotation_key()
        try:
            new_kid = active_rs256_kid()
            assert new_kid != old_kid
            new_token = get_token("provider-a")
            assert header(new_token)["kid"] == new_kid

            # Within the cooldown: unknown kid, no refresh allowed yet -> refused (fail closed).
            r = api.get(URL, headers=bearer(new_token))
            elapsed = time.monotonic() - first_fetch
            assert elapsed < COOLDOWN
            assert r.status_code == 401
            timeline.append(f"t+{elapsed:.0f}s new kid refused during {COOLDOWN}s refresh cooldown (401)")

            # After the cooldown: the same API instance refreshes JWKS on the unknown kid and accepts the token.
            time.sleep(max(0.0, COOLDOWN + 1 - (time.monotonic() - first_fetch)))
            r = api.get(URL, headers=bearer(new_token))
            assert r.status_code == 200
            timeline.append(f"t+{time.monotonic() - first_fetch:.0f}s new kid accepted after JWKS refresh, no restart (200)")

            # The old key is still published (lower priority), so tokens it signed remain valid until they expire.
            assert api.get(URL, headers=bearer(old_token)).status_code == 200

            # A key that Keycloak never published is never trusted, even when it reuses the new kid.
            attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            forged = jwt.encode(claims(new_token), attacker, algorithm="RS256", headers={"kid": new_kid})
            assert api.get(URL, headers=bearer(forged)).status_code == 401
            timeline.append("forged token reusing the new kid refused (401)")

            # The running API container (separate process, never restarted) also accepts the rotated key.
            deadline = time.monotonic() + COOLDOWN + 5
            with httpx.Client(base_url=API, timeout=10) as live:
                while True:
                    live_status = live.get(URL, headers=bearer(new_token)).status_code
                    if live_status == 200 or time.monotonic() > deadline:
                        break
                    time.sleep(5)
            assert live_status == 200
            timeline.append("running API container accepted the new kid without restart (200)")
        finally:
            admin("DELETE", f"/components/{component_id}")
        assert active_rs256_kid() == old_kid
        timeline.append("rotation key deleted; original key active again")

    # A fresh validator (empty cache) no longer trusts the deleted key.
    with real_client() as fresh:
        assert fresh.get(URL, headers=bearer(new_token)).status_code == 401
    timeline.append("fresh API instance refuses tokens signed by the deleted key (401)")
    print("\nROTATION TIMELINE:\n  " + "\n  ".join(timeline))
