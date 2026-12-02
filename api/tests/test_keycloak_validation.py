"""C. JWT validation failures with real Keycloak tokens and the real JWKS. Run with: pytest -m keycloak

Every case must fail closed: 401 for a bad token, 403 for a valid token without rights, 503 when trusted
keys can't be obtained. Never 200.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import uuid

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.keycloak_support import (
    INTERNAL_ISSUER,
    JWKS_URL,
    PROVIDER_SCOPES,
    b64,
    bearer,
    claims,
    get_token,
    get_token_with_secret,
    header,
    real_client,
    temporary_client,
    wait_seconds,
)

pytestmark = [pytest.mark.keycloak, pytest.mark.db]
URL = "/api/v1/claims"
ATTACKER = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def api():
    with real_client() as client:
        yield client


def status_and_error(resp) -> tuple[int, str]:
    return resp.status_code, resp.json().get("error")


def reforge(token: str, *, header_update: dict | None = None, claim_update: dict | None = None, keep_signature=True) -> str:
    h, c = header(token), claims(token)
    h.update(header_update or {})
    c.update(claim_update or {})
    sig = token.rsplit(".", 1)[1] if keep_signature else ""
    return f"{b64(h)}.{b64(c)}.{sig}"


# ---------------------------------------------------------------- signature, algorithm and key trust
def test_valid_real_token_is_accepted_control(api):
    r = api.get(URL, headers=bearer(get_token("provider-a")))
    assert r.status_code == 200


@pytest.mark.parametrize("update", [
    {"provider_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"},               # impersonate provider B
    {"scope": "claims:submit claims:read providers:read claims:adjudicate"}, # escalate scopes
    {"exp": 4102444800},                                                     # extend expiry
], ids=["impersonate-org", "escalate-scope", "extend-expiry"])
def test_tampered_real_token_is_rejected(api, update):
    r = api.get(URL, headers=bearer(reforge(get_token("provider-a"), claim_update=update)))
    assert status_and_error(r) == (401, "invalid_token")


def test_unsigned_alg_none_token_is_rejected(api):
    tok = reforge(get_token("provider-a"), header_update={"alg": "none"}, keep_signature=False)
    assert status_and_error(api.get(URL, headers=bearer(tok))) == (401, "invalid_token")


def test_hs256_confusion_with_keycloak_public_key_is_rejected(api):
    real = get_token("provider-a")
    kid = header(real)["kid"]
    jwk = next(k for k in httpx.get(JWKS_URL, timeout=10).json()["keys"] if k["kid"] == kid)
    pem = jwt.PyJWK(jwk).key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    signing_input = f"{b64({'alg': 'HS256', 'typ': 'JWT', 'kid': kid})}.{b64(claims(real))}"
    sig = b64_raw(hmac.new(pem, signing_input.encode(), hashlib.sha256).digest())
    assert status_and_error(api.get(URL, headers=bearer(f"{signing_input}.{sig}"))) == (401, "invalid_token")


def b64_raw(raw: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def test_token_signed_by_untrusted_key_with_unknown_kid_is_rejected(api):
    forged = jwt.encode(claims(get_token("provider-a")), ATTACKER, algorithm="RS256", headers={"kid": f"attacker-{uuid.uuid4().hex}"})
    assert status_and_error(api.get(URL, headers=bearer(forged))) == (401, "invalid_token")


def test_token_signed_by_untrusted_key_reusing_real_kid_is_rejected(api):
    real = get_token("provider-a")
    forged = jwt.encode(claims(real), ATTACKER, algorithm="RS256", headers={"kid": header(real)["kid"]})
    assert status_and_error(api.get(URL, headers=bearer(forged))) == (401, "invalid_token")


# ---------------------------------------------------------------- issuer and audience (exact match)
def test_api_expecting_a_different_issuer_rejects_real_tokens():
    # The internal URL is a realistic misconfiguration; the issuer must match exactly.
    with real_client(oidc_issuer=INTERNAL_ISSUER) as other:
        r = other.get(URL, headers=bearer(get_token("provider-a")))
    assert status_and_error(r) == (401, "invalid_token")


def test_api_expecting_a_different_audience_rejects_real_tokens():
    with real_client(oidc_audience="another-api") as other:
        r = other.get(URL, headers=bearer(get_token("provider-a")))
    assert status_and_error(r) == (401, "invalid_token")


# ---------------------------------------------------------------- outages: fail closed with 503
@pytest.mark.parametrize("jwks_url", [
    "http://keycloak:8080/realms/no-such-realm/protocol/openid-connect/certs",   # JWKS endpoint unavailable (404)
    "http://keycloak-unavailable.invalid:8080/realms/claims/protocol/openid-connect/certs",  # IdP unreachable
], ids=["jwks-endpoint-404", "keycloak-unreachable"])
def test_jwks_unavailable_fails_closed_with_503(jwks_url):
    with real_client(oidc_jwks_url=jwks_url) as cold:          # fresh API instance: nothing cached
        r = cold.get(URL, headers=bearer(get_token("provider-a")))
    assert status_and_error(r) == (503, "authentication_unavailable")


# ---------------------------------------------------------------- tokens from temporary Keycloak clients (admin API)
@pytest.mark.keycloak_admin
def test_expired_real_token_is_rejected(api):
    with temporary_client(org_claim="provider_id", org_value="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                          scopes=PROVIDER_SCOPES, lifespan=1) as (cid, secret):
        tok = get_token_with_secret(cid, secret)
        c = claims(tok)
        assert c["exp"] - c["iat"] <= 1
        wait_seconds(33)                                        # past expiry + the API's 30 s clock-skew allowance
        r = api.get(URL, headers=bearer(tok))
    assert status_and_error(r) == (401, "invalid_token")


@pytest.mark.keycloak_admin
def test_real_token_without_audience_is_rejected(api):
    with temporary_client(org_claim="provider_id", org_value="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                          scopes=PROVIDER_SCOPES, audience=False) as (cid, secret):
        tok = get_token_with_secret(cid, secret)
        assert "aud" not in claims(tok)
        r = api.get(URL, headers=bearer(tok))
    assert status_and_error(r) == (401, "invalid_token")


@pytest.mark.keycloak_admin
def test_real_token_for_unregistered_organisation_is_rejected(api, admin_db, caplog):
    with temporary_client(org_claim="provider_id", org_value=str(uuid.uuid4()), scopes=PROVIDER_SCOPES) as (cid, secret):
        tok = get_token_with_secret(cid, secret)
        with caplog.at_level("INFO", logger="claims.audit"):
            r = api.post(URL, json={"payor_code": "PAYOR-SYN-001", "member_number": "SYN-MEM-000001",
                                    "service_date": "2026-11-20", "diagnosis_codes": ["J06.9"],
                                    "total_amount": "10.00", "currency": "KES"}, headers=bearer(tok))
    assert status_and_error(r) == (403, "forbidden")
    assert admin_db.execute("SELECT count(*) FROM claims").fetchone()[0] == 0
    events = [json.loads(x.message) for x in caplog.records if x.name == "claims.audit"]
    assert any(e["reason"] == "organisation_not_registered" and e["client_id"] == cid for e in events)


@pytest.mark.keycloak_admin
@pytest.mark.parametrize("claim,value", [("payor_code", "PAYOR-REAL-1"), ("provider_id", "not-a-uuid")])
def test_real_token_with_invalid_organisation_identity_is_rejected(api, claim, value):
    with temporary_client(org_claim=claim, org_value=value, scopes=PROVIDER_SCOPES) as (cid, secret):
        r = api.get(URL, headers=bearer(get_token_with_secret(cid, secret)))
    assert status_and_error(r) == (403, "forbidden")


@pytest.mark.keycloak_admin
def test_real_token_without_organisation_claim_is_rejected(api):
    with temporary_client(org_claim=None, org_value=None, scopes=PROVIDER_SCOPES) as (cid, secret):
        r = api.get(URL, headers=bearer(get_token_with_secret(cid, secret)))
    assert status_and_error(r) == (403, "forbidden")
