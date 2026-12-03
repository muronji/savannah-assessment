"""Application factory: one FastAPI app with separate Provider and Claims routers.

Run with:  uvicorn app.main:create_app --factory
In the proposed AWS design, the same routers run in Lambda behind API Gateway
(documentation/ARCHITECTURE.md, section 4).
"""
from __future__ import annotations

import os
import re
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from app.audit import enable_audit_file
from app.auth import JWKSKeyResolver, KeyResolver, TokenValidator
from app.config import Settings, load_settings
from app.db import Database
from app.errors import install_error_handlers
from app.routers import claims, providers
from app.security_headers import SECURITY_HEADERS

# Accept an incoming X-Request-ID (e.g. from the gateway) only if it is a UUID. Any other value is
# replaced, so attackers can't inject arbitrary text into logs through this header.
_REQUEST_ID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")


def create_app(settings: Settings | None = None, key_resolver: KeyResolver | None = None) -> FastAPI:
    settings = settings or load_settings()
    if os.environ.get("AUDIT_LOG_PATH"):
        enable_audit_file(os.environ["AUDIT_LOG_PATH"])
    db = Database(settings.database_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        db.open()
        try:
            yield
        finally:
            db.close()

    app = FastAPI(
        title="Healthcare Claims Platform API",
        version="0.1.0",
        description="Provider API and Claims API (synthetic data only).",
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )
    app.state.db = db
    app.state.token_validator = TokenValidator(
        issuer=settings.oidc_issuer,
        audience=settings.oidc_audience,
        key_resolver=key_resolver or JWKSKeyResolver(settings.oidc_jwks_url),
        max_lifetime=settings.max_token_lifetime_seconds,
    )

    @app.middleware("http")
    async def request_id_and_headers(request: Request, call_next) -> Response:
        incoming = request.headers.get("x-request-id", "")
        request.state.request_id = incoming if _REQUEST_ID_RE.fullmatch(incoming) else str(uuid.uuid4())
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers.update(SECURITY_HEADERS)
        return response

    install_error_handlers(app)
    app.include_router(providers.router)
    app.include_router(claims.router)

    @app.get("/health", include_in_schema=False)
    def health() -> dict:
        """Liveness: the process is up. Reveals nothing about dependencies."""
        return {"status": "ok"}

    @app.get("/ready", include_in_schema=False)
    def ready() -> JSONResponse:
        """Readiness: the database is reachable."""
        ok = db.ping()
        return JSONResponse({"status": "ready" if ok else "not_ready"}, status_code=200 if ok else 503)

    return app
