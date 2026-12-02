"""Provider API: register and retrieve healthcare providers.

Authorisation (DECISIONS.md D-014):
- Register: payor systems only (network onboarding), scope providers:write.
- Read: scope providers:read. A payor can read any provider; a provider can read only its own record.
  Any other record returns 404, so its existence isn't revealed.
"""
from __future__ import annotations

import uuid
from typing import Annotated

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.audit import audit
from app.auth import SCOPE_PROVIDERS_READ, SCOPE_PROVIDERS_WRITE, Principal, require_scopes
from app.models import ProviderCreate, ProviderOut

router = APIRouter(prefix="/api/v1/providers", tags=["providers"])

# Every query is a complete constant string with %s parameters. No SQL is assembled at runtime.
SQL_INSERT = (
    "INSERT INTO providers (name, provider_type, registration_number, county, contact_email, registered_by) "
    "VALUES (%s, %s, %s, %s, %s, %s) "
    "RETURNING id, name, provider_type, registration_number, county, contact_email, created_at"
)
SQL_BY_ID = (
    "SELECT id, name, provider_type, registration_number, county, contact_email, created_at "
    "FROM providers WHERE id = %s"
)
SQL_PAGE = (
    "SELECT id, name, provider_type, registration_number, county, contact_email, created_at "
    "FROM providers ORDER BY created_at, id LIMIT %s OFFSET %s"
)


def _db(request: Request):
    return request.app.state.db


@router.post("", response_model=ProviderOut, status_code=201)
def register_provider(
    body: ProviderCreate,
    request: Request,
    principal: Principal = Depends(require_scopes(SCOPE_PROVIDERS_WRITE)),
) -> dict:
    if principal.kind != "payor":
        audit(request, "provider.register", "deny", principal=principal, reason="not_payor", http_status=403)
        raise HTTPException(403, "forbidden")
    try:
        row = _db(request).fetch_one(
            SQL_INSERT,
            (body.name, body.provider_type, body.registration_number, body.county, body.contact_email,
             principal.client_id),
        )
    except psycopg.errors.UniqueViolation:
        audit(request, "provider.register", "deny", principal=principal, reason="duplicate_registration",
              http_status=409)
        raise HTTPException(409, "provider_already_registered")
    audit(request, "provider.register", "success", principal=principal, resource_id=row["id"], http_status=201)
    return row


@router.get("", response_model=list[ProviderOut])
def list_providers(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=10_000)] = 0,
    principal: Principal = Depends(require_scopes(SCOPE_PROVIDERS_READ)),
) -> list[dict]:
    if principal.kind == "provider":
        rows = _db(request).fetch_all(SQL_BY_ID, (principal.provider_id,))
    else:
        rows = _db(request).fetch_all(SQL_PAGE, (limit, offset))
    audit(request, "provider.list", "success", principal=principal, http_status=200)
    return rows


@router.get("/{provider_id}", response_model=ProviderOut)
def get_provider(
    provider_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_scopes(SCOPE_PROVIDERS_READ)),
) -> dict:
    row = None
    if principal.kind == "payor" or provider_id == principal.provider_id:
        row = _db(request).fetch_one(SQL_BY_ID, (provider_id,))
    if row is None:
        audit(request, "provider.read", "deny", principal=principal, resource_id=provider_id,
              reason="not_found_or_not_owner", http_status=404)
        raise HTTPException(404, "not_found")
    audit(request, "provider.read", "success", principal=principal, resource_id=provider_id, http_status=200)
    return row
