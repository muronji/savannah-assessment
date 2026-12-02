"""Database least privilege and defence-in-depth constraints, checked as the application role."""
from __future__ import annotations

import psycopg
import pytest

pytestmark = pytest.mark.db


def test_app_role_cannot_delete_claims(app_db):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_db.execute("DELETE FROM claims")


def test_app_role_cannot_rewrite_claim_history(app_db):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_db.execute("UPDATE claim_events SET status = 'PAID'")


def test_app_role_cannot_change_schema(app_db):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_db.execute("CREATE TABLE stolen (x int)")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_db.execute("DROP TABLE claims")


def test_database_rejects_non_synthetic_member_number_even_if_api_is_bypassed(app_db):
    with pytest.raises(psycopg.errors.CheckViolation):
        app_db.execute(
            "INSERT INTO claims (provider_id, payor_code, member_number, service_date, diagnosis_codes,"
            " total_amount, currency, submitted_by) VALUES (%s, %s, %s, current_date, %s, %s, %s, %s)",
            ("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "PAYOR-SYN-001", "29384756", ["J06.9"], "10.00", "KES", "t"),
        )


def test_sql_injection_payload_is_stored_as_data_not_executed(client):
    # Parameterised queries treat the payload as a plain value. It fails validation, and the table survives.
    from tests.conftest import bearer, provider_token, valid_claim
    r = client.post("/api/v1/claims", json=valid_claim(payor_code="PAYOR-SYN-001'; DROP TABLE claims;--"),
                    headers=bearer(provider_token()))
    assert r.status_code == 422
    assert client.get("/api/v1/claims", headers=bearer(provider_token())).status_code == 200


def test_f023_api_recovers_after_database_connections_are_terminated(client, admin_db):
    """F-023: after a database restart, pooled connections are dead. The pool must replace them (no HTTP 500)."""
    from tests.conftest import bearer, provider_token
    assert client.get("/api/v1/claims", headers=bearer(provider_token())).status_code == 200   # pool is warm
    killed = admin_db.execute(
        "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = 'claims_app' AND pid <> pg_backend_pid()"
    ).fetchone()[0]
    assert killed >= 1                                                                          # simulate the restart
    r = client.get("/api/v1/claims", headers=bearer(provider_token()))
    assert r.status_code == 200
