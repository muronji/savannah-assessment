"""Access-control matrix tests (documentation/SECURITY_FINDINGS.md).

Part 1: seven cases first verified by one-off probes on 2026-12-01 (T-012 B, C, D, E, F, H, J), now permanent.
Part 2: organisation registry fixes F-002 (unregistered provider/payor token) and F-003 (unregistered payor).
"""
from __future__ import annotations

import json
import uuid

import psycopg
import pytest

from tests.conftest import (
    PAYOR_1,
    PAYOR_2,
    PAYOR_SCOPES,
    PROVIDER_A,
    PROVIDER_B,
    PROVIDER_SCOPES,
    bearer,
    payor_token,
    provider_token,
    valid_claim,
)

pytestmark = pytest.mark.db
CLAIMS = "/api/v1/claims"
PROVIDERS = "/api/v1/providers"
NEW_PROVIDER = {
    "name": "Synthetic Matrix Laboratory",
    "provider_type": "LABORATORY",
    "registration_number": "SYN-REG-000901",
    "county": "Mombasa",
    "contact_email": "matrix.lab@example.net",
}


def _submit(client, provider=PROVIDER_A, **overrides) -> dict:
    r = client.post(CLAIMS, json=valid_claim(**overrides), headers=bearer(provider_token(provider)))
    assert r.status_code == 201, r.text
    return r.json()


def _audit_events(caplog) -> list[dict]:
    return [json.loads(r.message) for r in caplog.records if r.name == "claims.audit"]


# ================================================================ Part 1: permanent versions of probes
def test_probe_b_provider_holding_adjudicate_scope_still_cannot_change_status(client):
    claim = _submit(client)
    token = provider_token(scopes=PROVIDER_SCOPES + ["claims:adjudicate"])  # mis-issued scope
    r = client.patch(f"{CLAIMS}/{claim['id']}/status", json={"status": "UNDER_REVIEW"}, headers=bearer(token))
    assert r.status_code == 403
    assert client.get(f"{CLAIMS}/{claim['id']}", headers=bearer(provider_token())).json()["status"] == "SUBMITTED"


def test_probe_c_payor_holding_submit_scope_still_cannot_submit(client):
    token = payor_token(scopes=PAYOR_SCOPES + ["claims:submit"])  # mis-issued scope
    assert client.post(CLAIMS, json=valid_claim(), headers=bearer(token)).status_code == 403


def test_probe_d_no_token_and_invalid_body_returns_401_not_422(client):
    # Authentication is checked before the body is validated, so schema details aren't revealed.
    r = client.post(CLAIMS, json={"junk": 1})
    assert r.status_code == 401
    assert "details" not in r.json()


def test_probe_e_other_payor_cannot_read_claim_history(client):
    claim = _submit(client, payor_code=PAYOR_1)
    assert client.get(f"{CLAIMS}/{claim['id']}/history", headers=bearer(payor_token(PAYOR_2))).status_code == 404


def test_probe_f_status_change_on_unknown_claim_returns_404(client):
    r = client.patch(f"{CLAIMS}/{uuid.uuid4()}/status", json={"status": "UNDER_REVIEW"}, headers=bearer(payor_token()))
    assert r.status_code == 404


def test_probe_h_payor_lists_all_providers(client):
    r = client.get(PROVIDERS, headers=bearer(payor_token()))
    assert r.status_code == 200
    assert {str(PROVIDER_A), str(PROVIDER_B)} <= {p["id"] for p in r.json()}


def test_probe_j_payor_without_write_scope_cannot_register_provider(client):
    r = client.post(PROVIDERS, json=NEW_PROVIDER, headers=bearer(payor_token(scopes=["claims:read"])))
    assert r.status_code == 403
    assert r.json()["error"] == "insufficient_scope"


# ================================================================ Part 2: F-002 / F-003 fixes
def test_f002_unregistered_provider_token_is_denied_with_403_and_audited(client, caplog):
    token = provider_token(provider_id=uuid.uuid4())  # validly signed, but organisation unknown
    with caplog.at_level("INFO", logger="claims.audit"):
        submit = client.post(CLAIMS, json=valid_claim(), headers=bearer(token))
        listing = client.get(CLAIMS, headers=bearer(token))
    assert submit.status_code == 403 and listing.status_code == 403  # was 500 before the fix
    assert submit.json()["error"] == "forbidden"
    reasons = [e["reason"] for e in _audit_events(caplog)]
    assert reasons.count("organisation_not_registered") == 2


def test_f002_unregistered_payor_token_cannot_register_providers_or_read_claims(client):
    token = payor_token(payor_code="PAYOR-SYN-999")
    assert client.post(PROVIDERS, json=NEW_PROVIDER, headers=bearer(token)).status_code == 403
    assert client.get(CLAIMS, headers=bearer(token)).status_code == 403


def test_f003_claim_for_unregistered_payor_is_rejected_and_not_stored(client, caplog, admin_db):
    with caplog.at_level("INFO", logger="claims.audit"):
        r = client.post(CLAIMS, json=valid_claim(payor_code="PAYOR-SYN-999"), headers=bearer(provider_token()))
    assert r.status_code == 422  # was 201 before the fix
    assert r.json()["error"] == "unknown_payor"
    assert admin_db.execute("SELECT count(*) FROM claims").fetchone()[0] == 0
    assert admin_db.execute("SELECT count(*) FROM claim_events").fetchone()[0] == 0
    assert any(e["reason"] == "unknown_payor" and e["outcome"] == "deny" for e in _audit_events(caplog))


def test_f003_database_rejects_unregistered_payor_even_if_api_is_bypassed(app_db):
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        app_db.execute(
            "INSERT INTO claims (provider_id, payor_code, member_number, service_date, diagnosis_codes,"
            " total_amount, currency, submitted_by) VALUES (%s, %s, %s, current_date, %s, %s, %s, %s)",
            (str(PROVIDER_A), "PAYOR-SYN-999", "SYN-MEM-000001", ["J06.9"], "10.00", "KES", "t"),
        )


def test_f003_application_role_cannot_add_or_change_payors(app_db):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_db.execute("INSERT INTO payors (code, name) VALUES ('PAYOR-SYN-998', 'Synthetic Rogue Payor')")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_db.execute("UPDATE payors SET name = 'Renamed' WHERE code = %s", (PAYOR_1,))
