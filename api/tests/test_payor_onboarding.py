"""Payor-led provider onboarding: security boundaries (F-014 option c, D-014; verified first by probes in T-020).

Each test checks the HTTP response AND the database and/or audit outcome. Cases already covered by
test_providers.py / test_access_matrix.py at HTTP level only are extended here with those outcomes; HTTP-only
duplicates are avoided.

Known proof-of-concept limitations are pinned by tests named `test_poc_limitation_*` (F-016, F-017). If the
data model changes, these tests must be updated on purpose. They document current behaviour; they don't endorse it.
"""
from __future__ import annotations

import json

import pytest

from tests.conftest import (
    PAYOR_1,
    PAYOR_2,
    PAYOR_SCOPES,
    PROVIDER_A,
    PROVIDER_SCOPES,
    bearer,
    payor_token,
    provider_token,
    valid_claim,
)

pytestmark = pytest.mark.db
PROVIDERS = "/api/v1/providers"
CLAIMS = "/api/v1/claims"
ALL_SCOPES = sorted(set(PROVIDER_SCOPES + PAYOR_SCOPES))


def new_provider(n: int, **extra) -> dict:
    return {
        "name": "Synthetic Onboarded Clinic",
        "provider_type": "CLINIC",
        "registration_number": f"SYN-REG-0008{n:02d}",
        "county": "Nyeri",
        "contact_email": "onboard@example.org",
        **extra,
    }


def audit_events(caplog, action: str | None = None) -> list[dict]:
    events = [json.loads(r.message) for r in caplog.records if r.name == "claims.audit"]
    return [e for e in events if action is None or e["action"] == action]


def non_seed_provider_count(admin_db) -> int:
    return admin_db.execute("SELECT count(*) FROM providers WHERE registered_by <> 'seed'").fetchone()[0]


@pytest.fixture()
def onboarded_provider(client) -> str:
    """Payor 1 onboards a new provider; returns its ID."""
    r = client.post(PROVIDERS, json=new_provider(50), headers=bearer(payor_token(PAYOR_1)))
    assert r.status_code == 201, r.text
    return r.json()["id"]


# ================================================================ onboarding: identity, scope, audit
def test_onboarding_records_token_identity_in_database_and_audit(client, admin_db, caplog):
    with caplog.at_level("INFO", logger="claims.audit"):
        r = client.post(PROVIDERS, json=new_provider(1), headers=bearer(payor_token(PAYOR_1)))
    assert r.status_code == 201
    provider_id = r.json()["id"]
    # Database: the record exists, and its attribution comes from the verified token (client ID), not the body.
    row = admin_db.execute("SELECT registered_by FROM providers WHERE id = %s", (provider_id,)).fetchone()
    assert row == ("payor-system",)
    # Audit: one success event naming the payor from the token and the new record.
    [event] = [e for e in audit_events(caplog, "provider.register") if e["outcome"] == "success"]
    assert event["payor_code"] == PAYOR_1
    assert event["client_id"] == "payor-system"
    assert event["org_type"] == "payor"
    assert event["resource_id"] == provider_id
    assert event["http_status"] == 201


def test_onboarding_without_providers_write_creates_nothing_and_is_audited(client, admin_db, caplog):
    with caplog.at_level("INFO", logger="claims.audit"):
        r = client.post(PROVIDERS, json=new_provider(2), headers=bearer(payor_token(scopes=["providers:read", "claims:read"])))
    assert r.status_code == 403 and r.json()["error"] == "insufficient_scope"
    assert non_seed_provider_count(admin_db) == 0
    [event] = audit_events(caplog, "auth.authorize")
    assert event["outcome"] == "deny"
    assert event["reason"] == "insufficient_scope:providers:write"
    assert event["payor_code"] == PAYOR_1


# ================================================================ impersonating another payor
@pytest.mark.parametrize("field,value", [
    ("payor_code", PAYOR_2),                                  # claim to act for payor 2
    ("registered_by", "payor-2-system"),                      # forge the attribution
    ("provider_id", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),  # overwrite an existing provider's identity
])
def test_identity_fields_in_body_are_rejected_and_nothing_is_stored(client, admin_db, field, value):
    r = client.post(PROVIDERS, json=new_provider(3, **{field: value}), headers=bearer(payor_token(PAYOR_1)))
    assert r.status_code == 422
    assert r.json()["details"][0]["type"] == "extra_forbidden"
    assert non_seed_provider_count(admin_db) == 0


def test_spoofed_payor_header_and_query_parameter_are_ignored(client, admin_db):
    claim = client.post(CLAIMS, json=valid_claim(payor_code=PAYOR_2), headers=bearer(provider_token())).json()
    spoof = {**bearer(payor_token(PAYOR_1)), "X-Payor-Code": PAYOR_2, "X-Forwarded-User": PAYOR_2}
    # Reading or adjudicating payor 2's claim with payor 1's token is refused, whatever the headers say.
    assert client.get(f"{CLAIMS}/{claim['id']}", headers=spoof).status_code == 404
    r = client.patch(f"{CLAIMS}/{claim['id']}/status", json={"status": "REJECTED"}, headers=spoof)
    assert r.status_code == 404
    # A query parameter can't widen the list either.
    listed = client.get(f"{CLAIMS}?payor_code={PAYOR_2}", headers=spoof).json()
    assert claim["id"] not in {c["id"] for c in listed}
    # Database: payor 2's claim is untouched and has only its submission event.
    assert admin_db.execute("SELECT status FROM claims WHERE id = %s", (claim["id"],)).fetchone() == ("SUBMITTED",)
    assert admin_db.execute("SELECT count(*) FROM claim_events WHERE claim_id = %s", (claim["id"],)).fetchone() == (1,)


# ================================================================ onboarding grants no access to the provider's claims
def test_onboarding_payor_gains_no_access_to_provider_claims_for_other_payors(client, admin_db, caplog, onboarded_provider):
    claim = client.post(CLAIMS, json=valid_claim(payor_code=PAYOR_2),
                        headers=bearer(provider_token(provider_id=onboarded_provider))).json()
    onboarder = bearer(payor_token(PAYOR_1))
    with caplog.at_level("INFO", logger="claims.audit"):
        read = client.get(f"{CLAIMS}/{claim['id']}", headers=onboarder)
        history = client.get(f"{CLAIMS}/{claim['id']}/history", headers=onboarder)
        listing = client.get(CLAIMS, headers=onboarder)
        adjudicate = client.patch(f"{CLAIMS}/{claim['id']}/status", json={"status": "UNDER_REVIEW"}, headers=onboarder)
    assert (read.status_code, history.status_code, adjudicate.status_code) == (404, 404, 404)
    assert listing.status_code == 200 and claim["id"] not in {c["id"] for c in listing.json()}
    # Database: no status change and no extra history event.
    assert admin_db.execute("SELECT status FROM claims WHERE id = %s", (claim["id"],)).fetchone() == ("SUBMITTED",)
    assert admin_db.execute("SELECT count(*) FROM claim_events WHERE claim_id = %s", (claim["id"],)).fetchone() == (1,)
    # Audit: each refused access is recorded against payor 1 and the claim ID.
    denied = [e for e in audit_events(caplog) if e["outcome"] == "deny" and e["resource_id"] == claim["id"]]
    assert {e["action"] for e in denied} == {"claim.read", "claim.history", "claim.status_change"}
    assert all(e["payor_code"] == PAYOR_1 and e["reason"] == "not_found_or_not_owner" for e in denied)
    # Control: the addressee payor can read it.
    assert client.get(f"{CLAIMS}/{claim['id']}", headers=bearer(payor_token(PAYOR_2))).status_code == 200


def test_onboarded_provider_is_isolated_from_other_providers(client, onboarded_provider):
    seeded_claim = client.post(CLAIMS, json=valid_claim(), headers=bearer(provider_token(PROVIDER_A))).json()
    new_token = bearer(provider_token(provider_id=onboarded_provider))
    assert client.get(f"{CLAIMS}/{seeded_claim['id']}", headers=new_token).status_code == 404
    assert client.get(CLAIMS, headers=new_token).json() == []
    assert client.get(f"{PROVIDERS}/{PROVIDER_A}", headers=new_token).status_code == 404


# ================================================================ provider / payor role separation (DB + audit outcomes)
@pytest.mark.parametrize("who,method,path_kind,body", [
    ("payor", "post", "claims", "claim"),             # payor -> provider-only: submit claim
    ("provider", "patch", "status", "status"),        # provider -> payor-only: adjudicate
    ("provider", "post", "providers", "provider"),    # provider -> payor-only: onboard provider
])
def test_cross_role_operations_with_every_scope_are_denied_and_write_nothing(client, admin_db, caplog, who, method, path_kind, body):
    claim = client.post(CLAIMS, json=valid_claim(), headers=bearer(provider_token())).json()
    token = payor_token(scopes=ALL_SCOPES) if who == "payor" else provider_token(scopes=ALL_SCOPES)
    path = {"claims": CLAIMS, "status": f"{CLAIMS}/{claim['id']}/status", "providers": PROVIDERS}[path_kind]
    payload = {"claim": valid_claim(), "status": {"status": "APPROVED"}, "provider": new_provider(9)}[body]
    before = admin_db.execute("SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM claim_events),"
                              " (SELECT count(*) FROM providers)").fetchone()
    with caplog.at_level("INFO", logger="claims.audit"):
        r = getattr(client, method)(path, json=payload, headers=bearer(token))
    assert r.status_code == 403 and r.json()["error"] == "forbidden"   # org-type check, not a scope check
    after = admin_db.execute("SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM claim_events),"
                             " (SELECT count(*) FROM providers)").fetchone()
    assert after == before
    assert admin_db.execute("SELECT status FROM claims WHERE id = %s", (claim["id"],)).fetchone() == ("SUBMITTED",)
    [event] = [e for e in audit_events(caplog) if e["outcome"] == "deny"]
    assert event["reason"] == ("not_provider" if who == "payor" else "not_payor")
    assert event["org_type"] == who


# ================================================================ documented proof-of-concept limitations
def test_poc_limitation_f016_attribution_is_by_client_id_not_payor_code(client, admin_db):
    """F-016 (open): two payors sharing one client ID can't be told apart in the provider record; the audit log can."""
    a = client.post(PROVIDERS, json=new_provider(11), headers=bearer(payor_token(PAYOR_1))).json()["id"]
    b = client.post(PROVIDERS, json=new_provider(12), headers=bearer(payor_token(PAYOR_2))).json()["id"]
    rows = dict(admin_db.execute("SELECT id::text, registered_by FROM providers WHERE id IN (%s, %s)", (a, b)).fetchall())
    assert rows[a] == rows[b] == "payor-system"


def test_poc_limitation_f017_no_provider_payor_network(client, onboarded_provider):
    """F-017 (documented limitation): onboarding doesn't link a provider to the onboarding payor."""
    # Another payor can see the provider in the shared directory...
    assert client.get(f"{PROVIDERS}/{onboarded_provider}", headers=bearer(payor_token(PAYOR_2))).status_code == 200
    # ...and the provider can claim against a payor that never onboarded it.
    r = client.post(CLAIMS, json=valid_claim(payor_code=PAYOR_2), headers=bearer(provider_token(provider_id=onboarded_provider)))
    assert r.status_code == 201
