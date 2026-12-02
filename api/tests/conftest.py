"""Shared test fixtures.

Token testing approach (honest scope): the API's real TokenValidator runs unchanged. Only the KEY
SOURCE is replaced. Instead of downloading Keycloak's JWKS, a StaticKeyResolver returns a 2048-bit
RSA public key generated in memory for this test run. This proves the validation logic. It does
NOT prove the Keycloak integration, which is a later, separate step.

The database tests run against the real PostgreSQL container, connected as the least-privilege
application role, exactly as the running API is. The admin connection is used only to reset
tables between tests.
"""
from __future__ import annotations

import datetime
import os
import time
import uuid

import jwt
import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.auth import AuthUnavailable, InvalidToken
from app.config import Settings
from app.main import create_app

ISSUER = "https://idp.test.invalid/realms/claims"
AUDIENCE = "claims-api"
KID = "test-signing-key-1"

PROVIDER_A = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")   # seeded: Synthetic Riverside Clinic
PROVIDER_B = uuid.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")   # seeded: Synthetic Highlands Hospital
PAYOR_1 = "PAYOR-SYN-001"
PAYOR_2 = "PAYOR-SYN-002"

PROVIDER_SCOPES = ["claims:submit", "claims:read", "providers:read"]
PAYOR_SCOPES = ["claims:read", "claims:adjudicate", "providers:read", "providers:write"]

SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ATTACKER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class StaticKeyResolver:
    """Test double for JWKSKeyResolver, with the same contract: kid -> public key, or an error."""

    def __init__(self) -> None:
        self.keys = {KID: SIGNING_KEY.public_key()}
        self.unavailable = False

    def __call__(self, token: str) -> object:
        if self.unavailable:
            raise AuthUnavailable
        try:
            kid = jwt.get_unverified_header(token).get("kid")
        except jwt.PyJWTError as exc:
            raise InvalidToken from exc
        if kid not in self.keys:
            raise InvalidToken
        return self.keys[kid]


def make_token(
    *,
    scopes: list[str],
    client_id: str,
    provider_id: uuid.UUID | str | None = None,
    payor_code: str | None = None,
    key=None,
    algorithm: str = "RS256",
    kid: str = KID,
    issuer: str = ISSUER,
    audience: str = AUDIENCE,
    lifetime: int = 300,
    issued_offset: int = 0,
    drop: tuple[str, ...] = (),
) -> str:
    now = int(time.time()) + issued_offset
    claims = {
        "iss": issuer,
        "aud": audience,
        "sub": str(uuid.uuid4()),
        "azp": client_id,
        "iat": now,
        "exp": now + lifetime,
        "scope": " ".join(scopes),
    }
    if provider_id is not None:
        claims["provider_id"] = str(provider_id)
    if payor_code is not None:
        claims["payor_code"] = payor_code
    for name in drop:
        claims.pop(name, None)
    return jwt.encode(claims, key if key is not None else SIGNING_KEY, algorithm=algorithm, headers={"kid": kid})


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def provider_token(provider_id=PROVIDER_A, scopes=None) -> str:
    # F-015: only None means "use the defaults". An explicit empty list must produce a token with NO scopes.
    return make_token(scopes=PROVIDER_SCOPES if scopes is None else scopes, client_id="provider-system",
                      provider_id=provider_id)


def payor_token(payor_code=PAYOR_1, scopes=None) -> str:
    # F-015: only None means "use the defaults". An explicit empty list must produce a token with NO scopes.
    return make_token(scopes=PAYOR_SCOPES if scopes is None else scopes, client_id="payor-system",
                      payor_code=payor_code)


def valid_claim(**overrides) -> dict:
    body = {
        "payor_code": PAYOR_1,
        "member_number": "SYN-MEM-000123",
        "service_date": (datetime.date.today() - datetime.timedelta(days=10)).isoformat(),
        "diagnosis_codes": ["J06.9", "R50.9"],
        "total_amount": "4500.00",
        "currency": "KES",
    }
    body.update(overrides)
    return body


# ---------------------------------------------------------------- fixtures
@pytest.fixture(scope="session")
def key_resolver() -> StaticKeyResolver:
    return StaticKeyResolver()


@pytest.fixture(scope="session")
def client(key_resolver):
    settings = Settings(
        database_url=os.environ["APP_DATABASE_URL"],
        oidc_issuer=ISSUER,
        oidc_audience=AUDIENCE,
        oidc_jwks_url="https://idp.test.invalid/unused",
        max_token_lifetime_seconds=900,
    )
    app = create_app(settings, key_resolver=key_resolver)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


@pytest.fixture()
def admin_db():
    with psycopg.connect(os.environ["ADMIN_DATABASE_URL"], autocommit=True) as conn:
        yield conn


@pytest.fixture()
def app_db():
    with psycopg.connect(os.environ["APP_DATABASE_URL"], autocommit=True) as conn:
        yield conn


@pytest.fixture(autouse=True)
def clean_tables(request):
    """Reset data before each database test. Seeded providers are kept."""
    if request.node.get_closest_marker("db") is None:
        yield
        return
    with psycopg.connect(os.environ["ADMIN_DATABASE_URL"], autocommit=True) as conn:
        conn.execute("TRUNCATE claim_events, claims")
        conn.execute("DELETE FROM providers WHERE registered_by <> 'seed'")
    yield
