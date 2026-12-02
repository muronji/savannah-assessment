"""Claims API: submission, cross-organisation isolation (BOLA), lifecycle and safe logging."""
from __future__ import annotations

import json

import pytest

from tests.conftest import (
    PAYOR_1,
    PAYOR_2,
    PROVIDER_A,
    PROVIDER_B,
    bearer,
    payor_token,
    provider_token,
    valid_claim,
)

pytestmark = pytest.mark.db
URL = "/api/v1/claims"


def submit(client, provider=PROVIDER_A, **overrides) -> dict:
    r = client.post(URL, json=valid_claim(**overrides), headers=bearer(provider_token(provider)))
    assert r.status_code == 201, r.text
    return r.json()


# ---------------------------------------------------------------- submission
def test_provider_submits_claim(client):
    claim = submit(client)
    assert claim["status"] == "SUBMITTED"
    assert claim["provider_id"] == str(PROVIDER_A)  # taken from the token
    assert claim["total_amount"] == "4500.00"


def test_provider_id_in_body_is_rejected_not_trusted(client):
    body = valid_claim(provider_id=str(PROVIDER_B))
    r = client.post(URL, json=body, headers=bearer(provider_token(PROVIDER_A)))
    assert r.status_code == 422


def test_payor_cannot_submit_claims(client):
    assert client.post(URL, json=valid_claim(), headers=bearer(payor_token())).status_code == 403


def test_validation_error_does_not_echo_submitted_values(client):
    bad = "REAL-ID-29384756"
    r = client.post(URL, json=valid_claim(member_number=bad), headers=bearer(provider_token()))
    assert r.status_code == 422
    assert bad not in r.text
    assert r.json()["details"][0]["loc"] == ["body", "member_number"]


def test_malformed_json_returns_422(client):
    r = client.post(URL, content=b"{not json", headers={**bearer(provider_token()), "Content-Type": "application/json"})
    assert r.status_code == 422


# ---------------------------------------------------------------- cross-organisation access (BOLA / IDOR)
def test_provider_cannot_read_another_providers_claim(client):
    claim = submit(client, provider=PROVIDER_A)
    r = client.get(f"{URL}/{claim['id']}", headers=bearer(provider_token(PROVIDER_B)))
    assert r.status_code == 404


def test_provider_cannot_read_another_providers_claim_history(client):
    claim = submit(client, provider=PROVIDER_A)
    r = client.get(f"{URL}/{claim['id']}/history", headers=bearer(provider_token(PROVIDER_B)))
    assert r.status_code == 404


def test_claim_lists_are_scoped_to_the_caller(client):
    a = submit(client, provider=PROVIDER_A, payor_code=PAYOR_1)
    b = submit(client, provider=PROVIDER_B, payor_code=PAYOR_2)
    ids_a = {c["id"] for c in client.get(URL, headers=bearer(provider_token(PROVIDER_A))).json()}
    ids_p2 = {c["id"] for c in client.get(URL, headers=bearer(payor_token(PAYOR_2))).json()}
    assert ids_a == {a["id"]}
    assert ids_p2 == {b["id"]}


def test_payor_reads_only_claims_addressed_to_it(client):
    claim = submit(client, payor_code=PAYOR_1)
    assert client.get(f"{URL}/{claim['id']}", headers=bearer(payor_token(PAYOR_1))).status_code == 200
    assert client.get(f"{URL}/{claim['id']}", headers=bearer(payor_token(PAYOR_2))).status_code == 404


def test_other_payor_cannot_change_status(client):
    claim = submit(client, payor_code=PAYOR_1)
    r = client.patch(f"{URL}/{claim['id']}/status", json={"status": "UNDER_REVIEW"},
                     headers=bearer(payor_token(PAYOR_2)))
    assert r.status_code == 404
    assert client.get(f"{URL}/{claim['id']}", headers=bearer(payor_token(PAYOR_1))).json()["status"] == "SUBMITTED"


# ---------------------------------------------------------------- lifecycle (tracking)
def test_payor_moves_claim_through_lifecycle_and_history_is_recorded(client):
    claim = submit(client)
    for status in ("UNDER_REVIEW", "APPROVED", "PAID"):
        r = client.patch(f"{URL}/{claim['id']}/status", json={"status": status, "reason": "Synthetic review"},
                         headers=bearer(payor_token()))
        assert r.status_code == 200, r.text
        assert r.json()["status"] == status
    history = client.get(f"{URL}/{claim['id']}/history", headers=bearer(provider_token())).json()
    assert [h["status"] for h in history] == ["SUBMITTED", "UNDER_REVIEW", "APPROVED", "PAID"]


@pytest.mark.parametrize("target", ["APPROVED", "PAID", "SUBMITTED"])
def test_invalid_transitions_return_409(client, target):
    claim = submit(client)
    r = client.patch(f"{URL}/{claim['id']}/status", json={"status": target}, headers=bearer(payor_token()))
    assert r.status_code == 409


def test_provider_cannot_change_status(client):
    claim = submit(client)
    r = client.patch(f"{URL}/{claim['id']}/status", json={"status": "APPROVED"}, headers=bearer(provider_token()))
    assert r.status_code == 403


# ---------------------------------------------------------------- safe logging and headers
def test_audit_event_has_no_claim_contents(client, caplog):
    with caplog.at_level("INFO", logger="claims.audit"):
        claim = submit(client, member_number="SYN-MEM-987654", total_amount="1234.56")
    events = [json.loads(r.message) for r in caplog.records if r.name == "claims.audit"]
    submit_events = [e for e in events if e["action"] == "claim.submit"]
    assert submit_events and submit_events[-1]["resource_id"] == claim["id"]
    assert submit_events[-1]["outcome"] == "success"
    assert "SYN-MEM-987654" not in caplog.text and "1234.56" not in caplog.text and "J06.9" not in caplog.text


def test_cross_provider_attempt_is_audited(client, caplog):
    claim = submit(client, provider=PROVIDER_A)
    with caplog.at_level("INFO", logger="claims.audit"):
        client.get(f"{URL}/{claim['id']}", headers=bearer(provider_token(PROVIDER_B)))
    events = [json.loads(r.message) for r in caplog.records if r.name == "claims.audit"]
    denied = [e for e in events if e["action"] == "claim.read" and e["outcome"] == "deny"]
    assert denied and denied[-1]["provider_id"] == str(PROVIDER_B)


def test_security_headers_and_request_id(client):
    r = client.get(URL, headers={**bearer(provider_token()), "X-Request-ID": "injected\nfake-log-line"})
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "\n" not in r.headers["x-request-id"] and r.headers["x-request-id"] != "injected\nfake-log-line"
