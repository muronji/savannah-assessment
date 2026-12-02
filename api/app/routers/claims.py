"""Claims API: submit, retrieve and track synthetic insurance claims.

Authorisation (DECISIONS.md D-014):
- Submit: provider systems only, scope claims:submit. The provider is taken from the token, never
  from the request body. The payor must be in the synthetic payor registry (F-003), otherwise 422.
- Every route: the caller's organisation must be registered (F-002, checked in require_scopes).
- Read, list and history: scope claims:read. Providers see only their own claims; payors see only
  claims addressed to them. Ownership is part of every SQL WHERE clause, so a missing check can't
  leak another organisation's claim (prevents BOLA/IDOR, OWASP API Security Top 10 API1).
  Another organisation's claim returns 404.
- Status change: payor systems only, scope claims:adjudicate, and only along the allowed
  lifecycle.
"""
from __future__ import annotations

import uuid
from typing import Annotated

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.audit import audit
from app.auth import (
    SCOPE_CLAIMS_ADJUDICATE,
    SCOPE_CLAIMS_READ,
    SCOPE_CLAIMS_SUBMIT,
    Principal,
    require_scopes,
)
from app.models import (
    ClaimCreate,
    ClaimEventOut,
    ClaimOut,
    ClaimStatus,
    ClaimStatusUpdate,
    allowed_previous_states,
)

router = APIRouter(prefix="/api/v1/claims", tags=["claims"])

# Every query is ONE constant string with %s parameters (F-008): no runtime concatenation, no SQL built from input.
SQL_INSERT_CLAIM = (
    "INSERT INTO claims (provider_id, payor_code, member_number, service_date, diagnosis_codes,"
    " total_amount, currency, submitted_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
    " RETURNING id, provider_id, payor_code, member_number, service_date, diagnosis_codes, total_amount, currency, status, created_at, updated_at"
)
SQL_INSERT_EVENT = "INSERT INTO claim_events (claim_id, status, changed_by, reason) VALUES (%s, %s, %s, %s)"
SQL_GET_FOR_PROVIDER = (
    "SELECT id, provider_id, payor_code, member_number, service_date, diagnosis_codes, total_amount, currency, status, created_at, updated_at"
    " FROM claims WHERE id = %s AND provider_id = %s"
)
SQL_GET_FOR_PAYOR = (
    "SELECT id, provider_id, payor_code, member_number, service_date, diagnosis_codes, total_amount, currency, status, created_at, updated_at"
    " FROM claims WHERE id = %s AND payor_code = %s"
)
SQL_LIST_FOR_PROVIDER = (
    "SELECT id, provider_id, payor_code, member_number, service_date, diagnosis_codes, total_amount, currency, status, created_at, updated_at"
    " FROM claims WHERE provider_id = %s ORDER BY created_at DESC, id LIMIT %s OFFSET %s"
)
SQL_LIST_FOR_PAYOR = (
    "SELECT id, provider_id, payor_code, member_number, service_date, diagnosis_codes, total_amount, currency, status, created_at, updated_at"
    " FROM claims WHERE payor_code = %s ORDER BY created_at DESC, id LIMIT %s OFFSET %s"
)
SQL_HISTORY = (
    "SELECT status, changed_by, reason, created_at FROM claim_events WHERE claim_id = %s ORDER BY created_at, id"
)
# Atomic, race-free transition: ownership, claim ID and allowed previous state are checked in one statement.
SQL_TRANSITION = (
    "UPDATE claims SET status = %s, updated_at = now()"
    " WHERE id = %s AND payor_code = %s AND status = ANY(%s)"
    " RETURNING id, provider_id, payor_code, member_number, service_date, diagnosis_codes, total_amount, currency, status, created_at, updated_at"
)


def _db(request: Request):
    return request.app.state.db


def _find_owned_claim(request: Request, principal: Principal, claim_id: uuid.UUID) -> dict | None:
    if principal.kind == "provider":
        return _db(request).fetch_one(SQL_GET_FOR_PROVIDER, (claim_id, principal.provider_id))
    return _db(request).fetch_one(SQL_GET_FOR_PAYOR, (claim_id, principal.payor_code))


@router.post("", response_model=ClaimOut, status_code=201)
def submit_claim(
    body: ClaimCreate,
    request: Request,
    principal: Principal = Depends(require_scopes(SCOPE_CLAIMS_SUBMIT)),
) -> dict:
    if principal.kind != "provider":
        audit(request, "claim.submit", "deny", principal=principal, reason="not_provider", http_status=403)
        raise HTTPException(403, "forbidden")
    try:
        with _db(request).transaction() as conn:
            row = conn.execute(
                SQL_INSERT_CLAIM,
                (principal.provider_id, body.payor_code, body.member_number, body.service_date,
                 list(body.diagnosis_codes), body.total_amount, body.currency, principal.client_id),
            ).fetchone()
            conn.execute(SQL_INSERT_EVENT, (row["id"], ClaimStatus.SUBMITTED.value, principal.client_id, None))
    except psycopg.errors.ForeignKeyViolation as exc:
        # F-003: the payor registry is enforced by the database's foreign key, so the check and the insert
        # are one atomic step (no time-of-check/time-of-use gap). Only this constraint maps to 422.
        if exc.diag.constraint_name != "claims_payor_code_fkey":
            raise
        audit(request, "claim.submit", "deny", principal=principal, reason="unknown_payor", http_status=422)
        raise HTTPException(422, "unknown_payor")
    audit(request, "claim.submit", "success", principal=principal, resource_id=row["id"], http_status=201)
    return row


@router.get("", response_model=list[ClaimOut])
def list_claims(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=10_000)] = 0,
    principal: Principal = Depends(require_scopes(SCOPE_CLAIMS_READ)),
) -> list[dict]:
    if principal.kind == "provider":
        rows = _db(request).fetch_all(SQL_LIST_FOR_PROVIDER, (principal.provider_id, limit, offset))
    else:
        rows = _db(request).fetch_all(SQL_LIST_FOR_PAYOR, (principal.payor_code, limit, offset))
    audit(request, "claim.list", "success", principal=principal, http_status=200)
    return rows


@router.get("/{claim_id}", response_model=ClaimOut)
def get_claim(
    claim_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_scopes(SCOPE_CLAIMS_READ)),
) -> dict:
    row = _find_owned_claim(request, principal, claim_id)
    if row is None:
        audit(request, "claim.read", "deny", principal=principal, resource_id=claim_id,
              reason="not_found_or_not_owner", http_status=404)
        raise HTTPException(404, "not_found")
    audit(request, "claim.read", "success", principal=principal, resource_id=claim_id, http_status=200)
    return row


@router.get("/{claim_id}/history", response_model=list[ClaimEventOut])
def claim_history(
    claim_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_scopes(SCOPE_CLAIMS_READ)),
) -> list[dict]:
    if _find_owned_claim(request, principal, claim_id) is None:
        audit(request, "claim.history", "deny", principal=principal, resource_id=claim_id,
              reason="not_found_or_not_owner", http_status=404)
        raise HTTPException(404, "not_found")
    rows = _db(request).fetch_all(SQL_HISTORY, (claim_id,))
    audit(request, "claim.history", "success", principal=principal, resource_id=claim_id, http_status=200)
    return rows


@router.patch("/{claim_id}/status", response_model=ClaimOut)
def change_status(
    claim_id: uuid.UUID,
    body: ClaimStatusUpdate,
    request: Request,
    principal: Principal = Depends(require_scopes(SCOPE_CLAIMS_ADJUDICATE)),
) -> dict:
    if principal.kind != "payor":
        audit(request, "claim.status_change", "deny", principal=principal, resource_id=claim_id,
              reason="not_payor", http_status=403)
        raise HTTPException(403, "forbidden")
    with _db(request).transaction() as conn:
        row = conn.execute(
            SQL_TRANSITION,
            (body.status.value, claim_id, principal.payor_code, allowed_previous_states(body.status)),
        ).fetchone()
        if row is not None:
            conn.execute(SQL_INSERT_EVENT, (claim_id, body.status.value, principal.client_id, body.reason))
    if row is None:
        if _find_owned_claim(request, principal, claim_id) is None:
            audit(request, "claim.status_change", "deny", principal=principal, resource_id=claim_id,
                  reason="not_found_or_not_owner", http_status=404)
            raise HTTPException(404, "not_found")
        audit(request, "claim.status_change", "deny", principal=principal, resource_id=claim_id,
              reason="invalid_transition", http_status=409)
        raise HTTPException(409, "invalid_status_transition")
    audit(request, "claim.status_change", "success", principal=principal, resource_id=claim_id,
          reason=f"to:{body.status.value}", http_status=200)
    return row
