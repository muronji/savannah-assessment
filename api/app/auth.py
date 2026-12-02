"""Token validation and authorisation for machine clients (OAuth 2.0 client credentials).

The API does not trust the gateway alone (defence in depth). It validates every access token itself:

  1. Header algorithm must be RS256. 'none', HS256 and others are rejected before any key lookup.
     This blocks algorithm-confusion attacks, e.g. an HS256 token "signed" with the public key.
  2. The signing key is looked up by key ID (kid) in the identity provider's JWKS (published public
     keys).
  3. Signature, issuer (iss), audience (aud), expiry (exp) and issued-at (iat) are verified, with
     30 seconds of clock skew allowed.
  4. Token lifetime (exp - iat) must not exceed the configured maximum: short-lived tokens only.
  5. The token must be bound to exactly one organisation: a provider (provider_id claim) or a payor
     (payor_code claim).

Then each route checks scopes (what the client may do) and the routers check ownership (which
records it may touch).

If the JWKS can't be fetched, requests fail closed with 503. They are never let through unchecked.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Literal, Protocol

import jwt
from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.audit import audit

ALLOWED_ALGORITHMS = ["RS256"]
CLOCK_SKEW_SECONDS = 30
PAYOR_CODE_RE = re.compile(r"^PAYOR-SYN-[0-9]{3}$")

# Scopes (see DECISIONS.md D-011)
SCOPE_PROVIDERS_READ = "providers:read"
SCOPE_PROVIDERS_WRITE = "providers:write"
SCOPE_CLAIMS_SUBMIT = "claims:submit"
SCOPE_CLAIMS_READ = "claims:read"
SCOPE_CLAIMS_ADJUDICATE = "claims:adjudicate"


class InvalidToken(Exception):
    """Token is malformed, unsigned, wrongly signed, expired or meant for someone else."""


class AuthUnavailable(Exception):
    """The identity provider's keys could not be fetched."""


class KeyResolver(Protocol):
    def __call__(self, token: str) -> object: ...


class JWKSKeyResolver:
    """Finds the public key for a token in the identity provider's JWKS, caching keys for 5 minutes."""

    def __init__(self, jwks_url: str) -> None:
        self._client = jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=300, timeout=5)

    def __call__(self, token: str) -> object:
        try:
            return self._client.get_signing_key_from_jwt(token).key
        except jwt.PyJWKClientConnectionError as exc:
            raise AuthUnavailable from exc
        except (jwt.PyJWKClientError, jwt.DecodeError) as exc:  # unknown kid or malformed header
            raise InvalidToken from exc


@dataclass(frozen=True)
class Principal:
    client_id: str
    kind: Literal["provider", "payor"]
    scopes: frozenset[str]
    provider_id: uuid.UUID | None = None
    payor_code: str | None = None


class TokenValidator:
    def __init__(self, *, issuer: str, audience: str, key_resolver: KeyResolver, max_lifetime: int) -> None:
        self._issuer = issuer
        self._audience = audience
        self._resolve_key = key_resolver
        self._max_lifetime = max_lifetime

    def validate(self, token: str) -> dict:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise InvalidToken from exc
        if header.get("alg") not in ALLOWED_ALGORITHMS:
            raise InvalidToken
        key = self._resolve_key(token)
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=ALLOWED_ALGORITHMS,
                issuer=self._issuer,
                audience=self._audience,
                leeway=CLOCK_SKEW_SECONDS,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise InvalidToken from exc
        if int(claims["exp"]) - int(claims["iat"]) > self._max_lifetime:
            raise InvalidToken
        return claims


def principal_from_claims(claims: dict) -> Principal | None:
    """Map validated claims to a Principal. Returns None if the token isn't bound to exactly one organisation."""
    client_id = claims.get("azp") or claims.get("client_id")  # Keycloak uses azp; Cognito uses client_id
    if not isinstance(client_id, str) or not client_id:
        return None
    raw_scope = claims.get("scope", "")
    scopes = frozenset(raw_scope.split()) if isinstance(raw_scope, str) else frozenset()
    provider_claim = claims.get("provider_id")
    payor_claim = claims.get("payor_code")
    if provider_claim is not None and payor_claim is None:
        try:
            return Principal(client_id, "provider", scopes, provider_id=uuid.UUID(str(provider_claim)))
        except ValueError:
            return None
    if payor_claim is not None and provider_claim is None:
        if isinstance(payor_claim, str) and PAYOR_CODE_RE.fullmatch(payor_claim):
            return Principal(client_id, "payor", scopes, payor_code=payor_claim)
    return None


_bearer = HTTPBearer(auto_error=False)
_UNAUTHORIZED_HEADERS = {"WWW-Authenticate": "Bearer"}


def get_principal(
    request: Request, credentials: HTTPAuthorizationCredentials | None = Security(_bearer)
) -> Principal:
    if credentials is None:
        audit(request, "auth.authenticate", "deny", reason="missing_token", http_status=401)
        raise HTTPException(401, "authentication_required", headers=_UNAUTHORIZED_HEADERS)
    validator: TokenValidator = request.app.state.token_validator
    try:
        claims = validator.validate(credentials.credentials)
    except AuthUnavailable:
        audit(request, "auth.authenticate", "error", reason="jwks_unavailable", http_status=503)
        raise HTTPException(503, "authentication_unavailable")
    except InvalidToken:
        audit(request, "auth.authenticate", "deny", reason="invalid_token", http_status=401)
        raise HTTPException(401, "invalid_token", headers=_UNAUTHORIZED_HEADERS)
    principal = principal_from_claims(claims)
    if principal is None:
        audit(request, "auth.authorize", "deny", reason="no_organisation_binding", http_status=403)
        raise HTTPException(403, "forbidden")
    request.state.principal = principal
    return principal


# The organisation named in a token must exist in our registry (F-002). A validly signed token for an
# unknown provider or payor is refused with 403, before any business logic runs.
SQL_PROVIDER_REGISTERED = "SELECT 1 AS ok FROM providers WHERE id = %s"
SQL_PAYOR_REGISTERED = "SELECT 1 AS ok FROM payors WHERE code = %s"


def _organisation_registered(request: Request, principal: Principal) -> bool:
    db = request.app.state.db
    if principal.kind == "provider":
        return db.fetch_one(SQL_PROVIDER_REGISTERED, (principal.provider_id,)) is not None
    return db.fetch_one(SQL_PAYOR_REGISTERED, (principal.payor_code,)) is not None


def require_scopes(*required: str):
    """Route dependency: the token must carry every listed scope, and its organisation must be registered."""

    def check(request: Request, principal: Principal = Depends(get_principal)) -> Principal:
        missing = set(required) - principal.scopes
        if missing:
            audit(request, "auth.authorize", "deny", principal=principal,
                  reason="insufficient_scope:" + ",".join(sorted(missing)), http_status=403)
            raise HTTPException(403, "insufficient_scope")
        if not _organisation_registered(request, principal):
            audit(request, "auth.authorize", "deny", principal=principal,
                  reason="organisation_not_registered", http_status=403)
            raise HTTPException(403, "forbidden")
        return principal

    return check
