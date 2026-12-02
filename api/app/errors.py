"""Error responses that don't leak information.

- Validation errors: field location, message and type only. Pydantic includes the submitted value
  ("input") by default. That's removed, so sensitive data isn't echoed back to callers or into logs.
- HTTP errors: a short machine-readable code.
- Unexpected errors: a generic message plus the request ID. No stack traces or SQL reach the client.
"""
from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.security_headers import SECURITY_HEADERS

log = logging.getLogger("claims.app")


def _request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        details = [
            {"loc": [str(p) for p in err.get("loc", ())], "msg": err.get("msg", "invalid"), "type": err.get("type")}
            for err in exc.errors()
        ]
        return JSONResponse(
            {"error": "validation_failed", "details": details, "request_id": _request_id(request)},
            status_code=422,
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(
            {"error": exc.detail if isinstance(exc.detail, str) else "error", "request_id": _request_id(request)},
            status_code=exc.status_code,
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        # Log the exception type only: exception messages can contain query values.
        log.error("unhandled error request_id=%s type=%s", _request_id(request), type(exc).__name__)
        return JSONResponse(
            {"error": "internal_error", "request_id": _request_id(request)},
            status_code=500,
            headers=SECURITY_HEADERS,
        )
