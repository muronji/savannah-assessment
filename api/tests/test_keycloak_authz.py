"""B. Authorisation and tenant isolation with REAL Keycloak tokens. Run with: pytest -m keycloak

The in-process app is built exactly as production builds it (create_app() without injected keys), so
every request is validated against Keycloak's live JWKS. A few checks also go to the running API container.
"""
from __future__ import annotations

import datetime
import json

import httpx
import pytest

from tests.keycloak_support import API, bearer, get_token, real_client

pytestmark = [pytest.mark.keycloak, pytest.mark.db]
CLAIMS = "/api/v1/claims"
PROVIDERS = "/api/v1/providers"
PROV_A, PROV_B = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


def claim_body(**kw) -> dict:
    body = {"payor_code": "PAYOR-SYN-001", "member_number": "SYN-MEM-000321",
            "service_date": (datetime.date.today() - datetime.timedelta(days=5)).isoformat(),
            "diagnosis_codes": ["J06.9"], "total_amount": "2500.00", "currency": "KES"}
    body.update(kw)
    return body


def provider_body(n: int, **kw) -> dict:
    return {"name": "Synthetic Keycloak Clinic", "provider_type": "CLINIC", "registration_number": f"SYN-REG-0007{n:02d}",
            "county": "Embu", "contact_email": "kc.clinic@example.com", **kw}


def audit(caplog) -> list[dict]:
    return [json.loads(r.message) for r in caplog.records if r.name == "claims.audit"]


@pytest.fixture(scope="module")
def api():
    with real_client() as client:
        yield client


@pytest.fixture(scope="module")
def tokens():
    return {cid: get_token(cid) for cid in ("provider-a", "provider-b", "payor-a", "payor-b")}


def submit(api, tok, **kw) -> dict:
    r = api.post(CLAIMS, json=claim_body(**kw), headers=bearer(tok))
    assert r.status_code == 201, r.text
    return r.json()


# ---------------------------------------------------------------- tenant isolation
def test_providers_cannot_read_each_others_claims(api, tokens, admin_db, caplog):
    a = submit(api, tokens["provider-a"])
    b = submit(api, tokens["provider-b"], payor_code="PAYOR-SYN-002")
    assert a["provider_id"] == PROV_A and b["provider_id"] == PROV_B      # identity from the token
    with caplog.at_level("INFO", logger="claims.audit"):
        ra = api.get(f"{CLAIMS}/{b['id']}", headers=bearer(tokens["provider-a"]))
        rb = api.get(f"{CLAIMS}/{a['id']}", headers=bearer(tokens["provider-b"]))
        la = api.get(CLAIMS, headers=bearer(tokens["provider-a"]))
        lb = api.get(CLAIMS, headers=bearer(tokens["provider-b"]))
    assert (ra.status_code, rb.status_code) == (404, 404)
    assert {c["id"] for c in la.json()} == {a["id"]} and {c["id"] for c in lb.json()} == {b["id"]}
    denied = [e for e in audit(caplog) if e["outcome"] == "deny"]
    assert {(e["client_id"], e["resource_id"]) for e in denied} == {("provider-a", b["id"]), ("provider-b", a["id"])}
    assert admin_db.execute("SELECT count(*) FROM claims").fetchone()[0] == 2


def test_payors_see_only_claims_addressed_to_them(api, tokens, admin_db):
    to_a = submit(api, tokens["provider-a"], payor_code="PAYOR-SYN-001")
    to_b = submit(api, tokens["provider-a"], payor_code="PAYOR-SYN-002")
    r_cross = api.get(f"{CLAIMS}/{to_b['id']}", headers=bearer(tokens["payor-a"]))
    r_hist = api.get(f"{CLAIMS}/{to_b['id']}/history", headers=bearer(tokens["payor-a"]))
    r_adj = api.patch(f"{CLAIMS}/{to_b['id']}/status", json={"status": "REJECTED"}, headers=bearer(tokens["payor-a"]))
    r_own = api.get(f"{CLAIMS}/{to_a['id']}", headers=bearer(tokens["payor-a"]))
    listed = api.get(CLAIMS, headers=bearer(tokens["payor-a"])).json()
    assert (r_cross.status_code, r_hist.status_code, r_adj.status_code, r_own.status_code) == (404, 404, 404, 200)
    assert {c["id"] for c in listed} == {to_a["id"]}
    assert admin_db.execute("SELECT status FROM claims WHERE id = %s", (to_b["id"],)).fetchone() == ("SUBMITTED",)


# ---------------------------------------------------------------- role separation and missing scopes
@pytest.mark.parametrize("who,method,path,body,reason", [
    ("provider-a", "patch", "status", {"status": "APPROVED"}, "insufficient_scope:claims:adjudicate"),
    ("provider-b", "post", "providers", "provider", "insufficient_scope:providers:write"),
    ("payor-a", "post", "claims", "claim", "insufficient_scope:claims:submit"),
    ("payor-b", "post", "claims", "claim", "insufficient_scope:claims:submit"),
])
def test_cross_role_operations_are_refused_by_scope(api, tokens, admin_db, caplog, who, method, path, body, reason):
    claim = submit(api, tokens["provider-a"])
    url = {"status": f"{CLAIMS}/{claim['id']}/status", "providers": PROVIDERS, "claims": CLAIMS}[path]
    payload = body if isinstance(body, dict) else {"provider": provider_body(1), "claim": claim_body()}[body]
    before = admin_db.execute("SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM providers), (SELECT count(*) FROM claim_events)").fetchone()
    with caplog.at_level("INFO", logger="claims.audit"):
        r = getattr(api, method)(url, json=payload, headers=bearer(tokens[who]))
    assert r.status_code == 403 and r.json()["error"] == "insufficient_scope"
    after = admin_db.execute("SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM providers), (SELECT count(*) FROM claim_events)").fetchone()
    assert after == before
    [event] = [e for e in audit(caplog) if e["outcome"] == "deny"]
    assert event["reason"] == reason and event["client_id"] == who


# ---------------------------------------------------------------- payor-led onboarding (D-014) with real tokens
def test_payor_onboarding_works_and_is_attributed_to_the_real_client(api, tokens, admin_db, caplog):
    with caplog.at_level("INFO", logger="claims.audit"):
        r = api.post(PROVIDERS, json=provider_body(2), headers=bearer(tokens["payor-b"]))
    assert r.status_code == 201
    pid = r.json()["id"]
    assert admin_db.execute("SELECT registered_by FROM providers WHERE id = %s", (pid,)).fetchone() == ("payor-b",)
    [event] = [e for e in audit(caplog) if e["action"] == "provider.register"]
    assert (event["outcome"], event["client_id"], event["payor_code"], event["resource_id"]) == ("success", "payor-b", "PAYOR-SYN-002", pid)


# ---------------------------------------------------------------- token identity can't be overridden by the request
def test_identity_fields_in_body_cannot_override_token_identity(api, tokens, admin_db):
    r1 = api.post(CLAIMS, json=claim_body(provider_id=PROV_B), headers=bearer(tokens["provider-a"]))
    r2 = api.post(PROVIDERS, json=provider_body(3, payor_code="PAYOR-SYN-002"), headers=bearer(tokens["payor-a"]))
    r3 = api.post(PROVIDERS, json=provider_body(4, registered_by="payor-b"), headers=bearer(tokens["payor-a"]))
    assert (r1.status_code, r2.status_code, r3.status_code) == (422, 422, 422)
    assert admin_db.execute("SELECT count(*) FROM claims").fetchone()[0] == 0
    assert admin_db.execute("SELECT count(*) FROM providers WHERE registered_by <> 'seed'").fetchone()[0] == 0


# ---------------------------------------------------------------- the running API container (deployed config)
def test_live_api_container_enforces_isolation_with_real_tokens(tokens, admin_db):
    with httpx.Client(base_url=API, timeout=10) as live:
        created = live.post(CLAIMS, json=claim_body(), headers=bearer(tokens["provider-a"]))
        assert created.status_code == 201
        cid = created.json()["id"]
        cross = live.get(f"{CLAIMS}/{cid}", headers=bearer(tokens["provider-b"]))
        wrong_payor = live.get(f"{CLAIMS}/{cid}", headers=bearer(tokens["payor-b"]))
        right_payor = live.get(f"{CLAIMS}/{cid}", headers=bearer(tokens["payor-a"]))
        no_token = live.get(CLAIMS)
    assert (cross.status_code, wrong_payor.status_code, right_payor.status_code, no_token.status_code) == (404, 404, 200, 401)
    assert admin_db.execute("SELECT provider_id::text, submitted_by FROM claims WHERE id = %s", (cid,)).fetchone() == (PROV_A, "provider-a")
