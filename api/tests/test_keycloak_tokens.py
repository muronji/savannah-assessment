"""A. Token issuance by the running Keycloak (real client credentials). Run with: pytest -m keycloak"""
from __future__ import annotations

import httpx
import pytest

from tests.keycloak_support import (
    ALLOWED_CLAIMS,
    CLIENTS,
    EXPECTED_ISSUER,
    TOKEN_URL,
    claims,
    get_token,
    header,
    token_response,
)

pytestmark = pytest.mark.keycloak


@pytest.mark.parametrize("client_id", sorted(CLIENTS))
def test_each_client_gets_a_correct_rs256_token(client_id):
    r = token_response(client_id)
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "Bearer" and body["expires_in"] == 300
    assert "refresh_token" not in body                      # client credentials: no refresh token
    tok = body["access_token"]
    h, c = header(tok), claims(tok)
    assert h["alg"] == "RS256" and h.get("kid")
    assert c["iss"] == EXPECTED_ISSUER                      # external issuer, even when fetched internally
    assert c["aud"] == "claims-api"                         # exactly one audience
    assert c["azp"] == client_id
    assert c["exp"] - c["iat"] == 300                       # five minutes
    expected = CLIENTS[client_id]
    assert c[expected["claim"]] == expected["value"]        # organisation claim from Keycloak config
    other = "payor_code" if expected["claim"] == "provider_id" else "provider_id"
    assert other not in c
    assert set(c["scope"].split()) == expected["scopes"]    # exactly the D-011 assignment
    assert set(c) <= ALLOWED_CLAIMS, f"unexpected claims: {sorted(set(c) - ALLOWED_CLAIMS)}"


@pytest.mark.parametrize("client_id", sorted(CLIENTS))
def test_wrong_client_secret_is_rejected(client_id):
    r = token_response(client_id, secret="0" * 64)
    assert r.status_code == 401
    assert r.json()["error"] == "unauthorized_client" or r.json()["error"] == "invalid_client"
    assert "access_token" not in r.json()


def test_unknown_client_is_rejected():
    r = httpx.post(TOKEN_URL, data={"grant_type": "client_credentials", "client_id": "provider-z", "client_secret": "x" * 64}, timeout=10)
    assert r.status_code == 401 and "access_token" not in r.json()


@pytest.mark.parametrize("client_id,requested", [
    ("provider-a", "claims:adjudicate providers:write"),   # payor-only permissions
    ("provider-b", "claims:adjudicate"),
    ("payor-a", "claims:submit"),                          # provider-only permission
    ("payor-b", "claims:submit email profile roles"),      # plus standard scopes that don't exist in this realm
])
def test_clients_cannot_obtain_unassigned_scopes(client_id, requested):
    r = token_response(client_id, scope=requested)
    # Keycloak either refuses the request or issues a token without the extra scopes; both are acceptable.
    if r.status_code == 200:
        granted = set(claims(r.json()["access_token"])["scope"].split())
        assert granted == CLIENTS[client_id]["scopes"]
        assert not (set(requested.split()) - CLIENTS[client_id]["scopes"]) & granted
    else:
        assert r.status_code == 400 and r.json()["error"] == "invalid_scope"


@pytest.mark.parametrize("grant", [
    {"grant_type": "password", "username": "service-account-provider-a", "password": "x"},
    {"grant_type": "authorization_code", "code": "x", "redirect_uri": "http://localhost/cb"},
    {"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "device_code": "x"},
], ids=["password", "authorization_code", "device_code"])
def test_interactive_and_user_grants_are_disabled(grant):
    import os
    data = {"client_id": "provider-a", "client_secret": os.environ["KC_SECRET_PROVIDER_A"], **grant}
    r = httpx.post(TOKEN_URL, data=data, timeout=10)
    assert r.status_code in (400, 401)
    assert "access_token" not in r.json()


def test_tokens_from_different_clients_are_distinct_organisations():
    orgs = {cid: claims(get_token(cid))[CLIENTS[cid]["claim"]] for cid in CLIENTS}
    assert len(set(orgs.values())) == 4
