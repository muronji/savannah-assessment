"""Token validation for the AI proxy: same rules as the Claims API (D-011, D-017), requiring scope ai:assist.

Checks: header alg RS256 only (none/HS256 rejected before key lookup); signing key from Keycloak's JWKS by kid
(PyJWKClient: 5-min cache, unknown kid -> refresh); signature, exact issuer, audience, exp/iat (30 s skew);
lifetime <= MAX_TOKEN_LIFETIME_SECONDS; scope ai:assist; exactly one organisation claim (provider_id | payor_code).
JWKS unreachable -> 503 (fail closed).

Limitation: the AI proxy has no database access (least privilege), so unlike the Claims API it does NOT check
that the organisation is registered. It relies on the claim being issued and signed by Keycloak.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass

import jwt
from fastapi import HTTPException, Request, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

REQUIRED_SCOPE = "ai:assist"
PAYOR_CODE_RE = re.compile(r"^PAYOR-SYN-[0-9]{3}$")


@dataclass(frozen=True)
class Caller:
    client_id: str
    org_type: str
    org_id: str


class TokenValidator:
    def __init__(self, *, issuer: str, audience: str, jwks_url: str, max_lifetime: int, key_resolver=None) -> None:
        self.issuer, self.audience, self.max_lifetime = issuer, audience, max_lifetime
        self._jwks = jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=300, timeout=5) if key_resolver is None else None
        self._resolve = key_resolver

    def _key(self, token: str):
        if self._resolve is not None:
            return self._resolve(token)
        try:
            return self._jwks.get_signing_key_from_jwt(token).key
        except jwt.PyJWKClientConnectionError:
            raise HTTPException(503, "authentication_unavailable")
        except (jwt.PyJWKClientError, jwt.DecodeError):
            raise HTTPException(401, "invalid_token", headers={"WWW-Authenticate": "Bearer"})

    def caller(self, token: str) -> Caller:
        unauthorised = HTTPException(401, "invalid_token", headers={"WWW-Authenticate": "Bearer"})
        try:
            if jwt.get_unverified_header(token).get("alg") != "RS256":
                raise unauthorised
            claims = jwt.decode(token, self._key(token), algorithms=["RS256"], issuer=self.issuer, audience=self.audience,
                                leeway=30, options={"require": ["exp", "iat", "iss", "aud", "sub"]})
        except jwt.PyJWTError:
            raise unauthorised
        if int(claims["exp"]) - int(claims["iat"]) > self.max_lifetime:
            raise unauthorised
        scopes = set(str(claims.get("scope", "")).split())
        if REQUIRED_SCOPE not in scopes:
            raise HTTPException(403, "insufficient_scope")
        client_id = claims.get("azp") or claims.get("client_id")
        provider, payor = claims.get("provider_id"), claims.get("payor_code")
        try:
            if provider is not None and payor is None:
                return Caller(str(client_id), "provider", str(uuid.UUID(str(provider))))
            if payor is not None and provider is None and PAYOR_CODE_RE.fullmatch(str(payor)):
                return Caller(str(client_id), "payor", str(payor))
        except ValueError:
            pass
        raise HTTPException(403, "forbidden")


_bearer = HTTPBearer(auto_error=False)


def get_caller(request: Request, cred: HTTPAuthorizationCredentials | None = Security(_bearer)) -> Caller:
    if cred is None:
        raise HTTPException(401, "authentication_required", headers={"WWW-Authenticate": "Bearer"})
    return request.app.state.validator.caller(cred.credentials)
