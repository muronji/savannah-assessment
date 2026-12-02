"""Authentication and token validation (real validator, test signing key; see conftest.py)."""
from __future__ import annotations

import base64
import json

import jwt
import pytest
from cryptography.hazmat.primitives import serialization

from tests.conftest import (
    ATTACKER_KEY,
    PAYOR_1,
    PAYOR_SCOPES,
    PROVIDER_A,
    PROVIDER_SCOPES,
    SIGNING_KEY,
    bearer,
    make_token,
    payor_token,
    provider_token,
)

pytestmark = pytest.mark.db
PROTECTED = "/api/v1/claims"


def _unsigned_token() -> str:
    """alg=none token: header and payload, empty signature."""
    def b64(obj) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    payload = jwt.decode(provider_token(), options={"verify_signature": False})
    return f"{b64({'alg': 'none', 'typ': 'JWT', 'kid': 'test-signing-key-1'})}.{b64(payload)}."


def _hs256_confusion_token() -> str:
    """Algorithm confusion: HS256 'signed' with the PUBLIC key bytes as the HMAC secret."""
    public_pem = SIGNING_KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "test-signing-key-1"}).encode()).rstrip(b"=")
    payload_dict = jwt.decode(provider_token(), options={"verify_signature": False})
    payload = base64.urlsafe_b64encode(json.dumps(payload_dict).encode()).rstrip(b"=")
    import hashlib
    import hmac
    sig = base64.urlsafe_b64encode(hmac.new(public_pem, header + b"." + payload, hashlib.sha256).digest()).rstrip(b"=")
    return (header + b"." + payload + b"." + sig).decode()


def test_missing_token_returns_401_with_bearer_challenge(client):
    r = client.get(PROTECTED)
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"
    assert r.json()["error"] == "authentication_required"


def test_valid_token_is_accepted(client):
    assert client.get(PROTECTED, headers=bearer(provider_token())).status_code == 200


@pytest.mark.parametrize("label,token", [
    ("garbage", "not-a-jwt"),
    ("wrong signing key", make_token(scopes=PROVIDER_SCOPES, client_id="provider-system", provider_id=PROVIDER_A, key=ATTACKER_KEY)),
    ("unknown key id", make_token(scopes=PROVIDER_SCOPES, client_id="provider-system", provider_id=PROVIDER_A, kid="attacker-kid")),
    ("expired", make_token(scopes=PROVIDER_SCOPES, client_id="provider-system", provider_id=PROVIDER_A, issued_offset=-700, lifetime=300)),
    ("wrong issuer", make_token(scopes=PROVIDER_SCOPES, client_id="provider-system", provider_id=PROVIDER_A, issuer="https://evil.example.com/realms/claims")),
    ("wrong audience", make_token(scopes=PROVIDER_SCOPES, client_id="provider-system", provider_id=PROVIDER_A, audience="another-api")),
    ("lifetime too long", make_token(scopes=PROVIDER_SCOPES, client_id="provider-system", provider_id=PROVIDER_A, lifetime=86400)),
    ("missing exp", make_token(scopes=PROVIDER_SCOPES, client_id="provider-system", provider_id=PROVIDER_A, drop=("exp",))),
    ("missing aud", make_token(scopes=PROVIDER_SCOPES, client_id="provider-system", provider_id=PROVIDER_A, drop=("aud",))),
])
def test_invalid_tokens_return_401(client, label, token):
    r = client.get(PROTECTED, headers=bearer(token))
    assert r.status_code == 401, label
    assert r.json()["error"] == "invalid_token"


def test_alg_none_token_is_rejected(client):
    assert client.get(PROTECTED, headers=bearer(_unsigned_token())).status_code == 401


def test_hs256_algorithm_confusion_is_rejected(client):
    assert client.get(PROTECTED, headers=bearer(_hs256_confusion_token())).status_code == 401


def test_non_bearer_scheme_is_rejected(client):
    assert client.get(PROTECTED, headers={"Authorization": f"Basic {provider_token()}"}).status_code == 401


def test_token_without_organisation_binding_returns_403(client):
    token = make_token(scopes=PROVIDER_SCOPES, client_id="provider-system")  # no provider_id / payor_code
    assert client.get(PROTECTED, headers=bearer(token)).status_code == 403


def test_token_bound_to_two_organisations_returns_403(client):
    token = make_token(scopes=PROVIDER_SCOPES, client_id="x", provider_id=PROVIDER_A, payor_code=PAYOR_1)
    assert client.get(PROTECTED, headers=bearer(token)).status_code == 403


def test_missing_scope_returns_403(client):
    token = provider_token(scopes=["providers:read"])  # no claims:read
    r = client.get(PROTECTED, headers=bearer(token))
    assert r.status_code == 403
    assert r.json()["error"] == "insufficient_scope"


def test_identity_provider_outage_fails_closed_with_503(client, key_resolver):
    key_resolver.unavailable = True
    try:
        r = client.get(PROTECTED, headers=bearer(provider_token()))
    finally:
        key_resolver.unavailable = False
    assert r.status_code == 503
    assert r.json()["error"] == "authentication_unavailable"


def test_error_responses_do_not_leak_token_or_internals(client):
    token = make_token(scopes=PROVIDER_SCOPES, client_id="provider-system", provider_id=PROVIDER_A, key=ATTACKER_KEY)
    r = client.get(PROTECTED, headers=bearer(token))
    text = r.text
    assert token not in text
    assert "Traceback" not in text and "Signature" not in text


def test_auth_failures_are_audited_without_the_token(client, caplog):
    token = make_token(scopes=PROVIDER_SCOPES, client_id="provider-system", provider_id=PROVIDER_A, key=ATTACKER_KEY)
    with caplog.at_level("INFO", logger="claims.audit"):
        client.get(PROTECTED, headers=bearer(token))
    events = [json.loads(r.message) for r in caplog.records if r.name == "claims.audit"]
    assert any(e["reason"] == "invalid_token" and e["outcome"] == "deny" for e in events)
    assert token not in caplog.text


# ---------------------------------------------------------------- F-015 regression (test helpers)
@pytest.mark.parametrize("make", [provider_token, payor_token], ids=["provider_token", "payor_token"])
def test_f015_explicit_empty_scope_list_produces_token_without_scopes(client, make):
    token = make(scopes=[])
    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims["scope"] == ""                       # previously the helper silently substituted default scopes
    r = client.get("/api/v1/providers", headers=bearer(token))
    assert r.status_code == 403
    assert r.json()["error"] == "insufficient_scope"


@pytest.mark.parametrize("make,expected", [(provider_token, PROVIDER_SCOPES), (payor_token, PAYOR_SCOPES)],
                         ids=["provider_token", "payor_token"])
def test_f015_omitted_scopes_still_default(make, expected):
    claims = jwt.decode(make(), options={"verify_signature": False})
    assert claims["scope"].split() == expected
