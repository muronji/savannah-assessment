"""Optional audit-file output for SIEM collection (AUDIT_LOG_PATH, Wazuh phase).

Off by default; when enabled, every audit event is also appended as one JSON line, with the same content as stdout.
"""
from __future__ import annotations

import json
import logging

import pytest

from app.audit import enable_audit_file, logger
from tests.conftest import bearer, provider_token

pytestmark = pytest.mark.db


@pytest.fixture()
def audit_file(tmp_path):
    path = tmp_path / "claims" / "audit.jsonl"
    enable_audit_file(str(path))
    yield path
    for h in [h for h in logger.handlers if isinstance(h, logging.FileHandler)]:
        logger.removeHandler(h)
        h.close()


def test_file_output_is_off_by_default():
    assert not any(isinstance(h, logging.FileHandler) for h in logger.handlers)


def test_audit_events_are_written_as_json_lines(client, audit_file):
    client.get("/api/v1/claims")                                               # 401: audited denial
    client.get("/api/v1/claims", headers=bearer(provider_token()))             # 200: audited success
    events = [json.loads(line) for line in audit_file.read_text().splitlines()]
    assert [e["http_status"] for e in events[-2:]] == [401, 200]
    assert all(e["log_source"] == "claims_api_audit" for e in events)
    assert "Bearer" not in audit_file.read_text()                               # no tokens in the SIEM file


def test_enabling_twice_does_not_duplicate_lines(client, audit_file):
    enable_audit_file(str(audit_file))
    client.get("/api/v1/claims")
    assert len(audit_file.read_text().splitlines()) == 1
