"""Application settings, read from environment variables.

Secrets (such as the database password inside DATABASE_URL) come only from the environment.
They are never hard-coded and never logged. A missing required setting stops the app at startup
(fail fast), so it can't run half-configured.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


class SettingsError(RuntimeError):
    """Raised when a required setting is missing or invalid."""


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SettingsError(f"required setting {name} is not set")
    return value


@dataclass(frozen=True)
class Settings:
    # repr=False: the URL contains the database password, so it must never appear in logs or errors.
    database_url: str = field(repr=False)
    oidc_issuer: str
    oidc_audience: str
    oidc_jwks_url: str
    # Reject tokens whose lifetime (exp - iat) is longer than this: only short-lived tokens accepted.
    max_token_lifetime_seconds: int = 900
    # Swagger UI is off by default. The OpenAPI JSON stays available for DAST and the gateway.
    enable_docs: bool = False


def load_settings() -> Settings:
    lifetime = int(os.environ.get("MAX_TOKEN_LIFETIME_SECONDS", "900"))
    if not 60 <= lifetime <= 3600:
        raise SettingsError("MAX_TOKEN_LIFETIME_SECONDS must be between 60 and 3600")
    return Settings(
        database_url=_required("DATABASE_URL"),
        oidc_issuer=_required("OIDC_ISSUER"),
        oidc_audience=_required("OIDC_AUDIENCE"),
        oidc_jwks_url=_required("OIDC_JWKS_URL"),
        max_token_lifetime_seconds=lifetime,
        enable_docs=os.environ.get("ENABLE_DOCS", "false").lower() == "true",
    )
