"""Helpers for the real-token Keycloak tests (pytest -m keycloak).

Secrets come only from the test container's environment (set from .env by compose). Nothing here prints
a secret or a complete token. Tests should compute responses first and then assert on status codes, so
pytest's assertion output never shows Authorization headers.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import time
import uuid
from contextlib import contextmanager

import httpx
import jwt
from fastapi.testclient import TestClient

from app.config import Settings, load_settings
from app.main import create_app

KC = os.environ.get("KC_INTERNAL_URL", "http://keycloak:8080")
REALM = "claims"
TOKEN_URL = f"{KC}/realms/{REALM}/protocol/openid-connect/token"
ADMIN = f"{KC}/admin/realms/{REALM}"
EXPECTED_ISSUER = "http://localhost:8081/realms/claims"
INTERNAL_ISSUER = "http://keycloak:8080/realms/claims"   # what a misconfigured API might expect
JWKS_URL = f"{KC}/realms/{REALM}/protocol/openid-connect/certs"
API = os.environ.get("API_BASE_URL", "http://api:8000")

# Source of truth: seed records (api/db/init/03-seed.sql) and D-011 scope assignments.
# D-011 assignments, plus ai:assist for all four clients (D-018 #9).
PROVIDER_SCOPES = {"claims:submit", "claims:read", "providers:read", "ai:assist"}
PAYOR_SCOPES = {"claims:read", "claims:adjudicate", "providers:read", "providers:write", "ai:assist"}
CLIENTS = {
    "provider-a": {"secret_env": "KC_SECRET_PROVIDER_A", "claim": "provider_id", "value": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "scopes": PROVIDER_SCOPES},
    "provider-b": {"secret_env": "KC_SECRET_PROVIDER_B", "claim": "provider_id", "value": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "scopes": PROVIDER_SCOPES},
    "payor-a": {"secret_env": "KC_SECRET_PAYOR_A", "claim": "payor_code", "value": "PAYOR-SYN-001", "scopes": PAYOR_SCOPES},
    "payor-b": {"secret_env": "KC_SECRET_PAYOR_B", "claim": "payor_code", "value": "PAYOR-SYN-002", "scopes": PAYOR_SCOPES},
}
# Claims a client-credentials access token may contain. Anything else (names, e-mail, roles, IPs) is a failure.
ALLOWED_CLAIMS = {"exp", "iat", "jti", "iss", "aud", "sub", "typ", "azp", "scope", "provider_id", "payor_code"}


def token_response(client_id: str, secret: str | None = None, **extra) -> httpx.Response:
    secret = os.environ[CLIENTS[client_id]["secret_env"]] if secret is None else secret
    return httpx.post(TOKEN_URL, data={"grant_type": "client_credentials", "client_id": client_id,
                                       "client_secret": secret, **extra}, timeout=10)


def get_token(client_id: str, **extra) -> str:
    r = token_response(client_id, **extra)
    assert r.status_code == 200, f"token request for {client_id} failed with HTTP {r.status_code}"
    return r.json()["access_token"]


def get_token_with_secret(client_id: str, secret: str) -> str:
    r = httpx.post(TOKEN_URL, data={"grant_type": "client_credentials", "client_id": client_id, "client_secret": secret}, timeout=10)
    assert r.status_code == 200, f"token request for {client_id} failed with HTTP {r.status_code}"
    return r.json()["access_token"]


def header(token: str) -> dict:
    return jwt.get_unverified_header(token)


def claims(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def real_settings(**override) -> Settings:
    """The API's own settings from the environment (real-token mode: no injected test keys)."""
    base = load_settings()
    values = {f: getattr(base, f) for f in ("database_url", "oidc_issuer", "oidc_audience", "oidc_jwks_url",
                                            "max_token_lifetime_seconds", "enable_docs")}
    values.update(override)
    return Settings(**values)


@contextmanager
def real_client(**override):
    """In-process API built exactly as production builds it (create_app without key_resolver)."""
    with TestClient(create_app(real_settings(**override)), raise_server_exceptions=False) as client:
        yield client


# ---------------------------------------------------------------- admin API (keycloak_admin tests only)
def admin_token() -> str:
    r = httpx.post(f"{KC}/realms/master/protocol/openid-connect/token",
                   data={"grant_type": "password", "client_id": "admin-cli", "username": "kc-admin",
                         "password": os.environ["KC_ADMIN_PASSWORD"]}, timeout=10)
    assert r.status_code == 200, f"admin login failed with HTTP {r.status_code}"
    return r.json()["access_token"]


def admin(method: str, path: str, **kw) -> httpx.Response:
    return httpx.request(method, f"{ADMIN}{path}", headers=bearer(admin_token()), timeout=15, **kw)


def active_rs256_kid() -> str:
    keys = admin("GET", "/keys").json()
    return keys["active"]["RS256"]


@contextmanager
def temporary_client(*, org_claim: str | None, org_value: str | None, scopes: set[str],
                     audience: bool = True, lifespan: int = 300):
    """Create a throwaway confidential client (random secret, never printed); always deleted afterwards."""
    client_id = f"tmp-test-{uuid.uuid4().hex[:8]}"
    secret = secrets.token_hex(32)
    mappers = []
    if audience:
        mappers.append({"name": "aud", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                        "config": {"included.custom.audience": "claims-api", "access.token.claim": "true", "id.token.claim": "false"}})
    if org_claim:
        mappers.append({"name": "org", "protocol": "openid-connect", "protocolMapper": "oidc-hardcoded-claim-mapper",
                        "config": {"claim.name": org_claim, "claim.value": org_value, "jsonType.label": "String",
                                   "access.token.claim": "true", "id.token.claim": "false", "userinfo.token.claim": "false"}})
    rep = {"clientId": client_id, "enabled": True, "protocol": "openid-connect", "publicClient": False,
           "clientAuthenticatorType": "client-secret", "secret": secret, "serviceAccountsEnabled": True,
           "standardFlowEnabled": False, "implicitFlowEnabled": False, "directAccessGrantsEnabled": False,
           "fullScopeAllowed": False, "attributes": {"access.token.lifespan": str(lifespan), "use.refresh.tokens": "false"},
           "defaultClientScopes": ["basic", *sorted(scopes)], "optionalClientScopes": [], "protocolMappers": mappers}
    r = admin("POST", "/clients", json=rep)
    assert r.status_code == 201, f"creating temporary client failed with HTTP {r.status_code}"
    internal_id = r.headers["Location"].rsplit("/", 1)[-1]
    try:
        yield client_id, secret
    finally:
        admin("DELETE", f"/clients/{internal_id}")


def wait_seconds(n: float) -> None:
    time.sleep(n)
