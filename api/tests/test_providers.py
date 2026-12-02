"""Provider API: registration and tenant-scoped reads."""
from __future__ import annotations

import uuid

import pytest

from tests.conftest import PROVIDER_A, PROVIDER_B, bearer, payor_token, provider_token

pytestmark = pytest.mark.db
URL = "/api/v1/providers"

NEW_PROVIDER = {
    "name": "Synthetic Lakeside Pharmacy",
    "provider_type": "PHARMACY",
    "registration_number": "SYN-REG-000777",
    "county": "Kisumu",
    "contact_email": "lakeside.ops@example.com",
}


def test_payor_can_register_provider(client):
    r = client.post(URL, json=NEW_PROVIDER, headers=bearer(payor_token()))
    assert r.status_code == 201
    body = r.json()
    uuid.UUID(body["id"])  # random UUID, not a guessable sequence number
    assert body["registration_number"] == "SYN-REG-000777"


def test_duplicate_registration_returns_409(client):
    assert client.post(URL, json=NEW_PROVIDER, headers=bearer(payor_token())).status_code == 201
    assert client.post(URL, json=NEW_PROVIDER, headers=bearer(payor_token())).status_code == 409


def test_provider_system_cannot_register_providers(client):
    # provider-system tokens don't carry providers:write
    r = client.post(URL, json=NEW_PROVIDER, headers=bearer(provider_token()))
    assert r.status_code == 403


def test_provider_with_write_scope_but_wrong_org_type_is_still_denied(client):
    token = provider_token(scopes=["providers:write", "providers:read"])
    assert client.post(URL, json=NEW_PROVIDER, headers=bearer(token)).status_code == 403


def test_register_rejects_unknown_fields(client):
    r = client.post(URL, json={**NEW_PROVIDER, "registered_by": "admin"}, headers=bearer(payor_token()))
    assert r.status_code == 422


def test_provider_reads_own_record(client):
    r = client.get(f"{URL}/{PROVIDER_A}", headers=bearer(provider_token(PROVIDER_A)))
    assert r.status_code == 200
    assert r.json()["id"] == str(PROVIDER_A)


def test_provider_cannot_read_another_provider_record(client):
    r = client.get(f"{URL}/{PROVIDER_B}", headers=bearer(provider_token(PROVIDER_A)))
    assert r.status_code == 404  # 404, not 403: existence isn't confirmed


def test_provider_list_contains_only_itself(client):
    r = client.get(URL, headers=bearer(provider_token(PROVIDER_A)))
    assert [p["id"] for p in r.json()] == [str(PROVIDER_A)]


def test_payor_can_read_any_provider(client):
    assert client.get(f"{URL}/{PROVIDER_B}", headers=bearer(payor_token())).status_code == 200


def test_unknown_and_malformed_ids(client):
    assert client.get(f"{URL}/{uuid.uuid4()}", headers=bearer(payor_token())).status_code == 404
    assert client.get(f"{URL}/1 OR 1=1", headers=bearer(payor_token())).status_code == 422


def test_list_limit_is_bounded(client):
    assert client.get(f"{URL}?limit=1000", headers=bearer(payor_token())).status_code == 422
