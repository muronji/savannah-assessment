"""Security audit events: one JSON object per line on stdout, for collection by the SIEM.

What is logged: who (client ID, organisation), what (action), which record (ID), outcome, and the
request ID for correlation with gateway and WAF logs.
What is never logged: claim contents (member numbers, diagnosis codes, amounts), tokens or secrets.
That keeps the SIEM from becoming a second store of sensitive health data.
"""
from __future__ import annotations

import datetime
import json
import logging
import os
from typing import TYPE_CHECKING, Any

from fastapi import Request

if TYPE_CHECKING:
    from app.auth import Principal

logger = logging.getLogger("claims.audit")
logger.setLevel(logging.INFO)
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(_handler)
logger.propagate = True  # lets tests capture events; uvicorn's root logger does not re-print them


def enable_audit_file(path: str) -> None:
    """Also append audit events to a JSON-lines file for SIEM collection (Wazuh reads it read-only).

    Off unless AUDIT_LOG_PATH is set (create_app). Same JSON line as stdout; still no claim contents or tokens.
    """
    if any(isinstance(h, logging.FileHandler) and h.baseFilename == os.path.abspath(path) for h in logger.handlers):
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)


def audit(
    request: Request,
    action: str,
    outcome: str,
    *,
    principal: Principal | None = None,
    resource_id: Any = None,
    reason: str | None = None,
    http_status: int | None = None,
) -> None:
    event = {
        "log_source": "claims_api_audit",
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "request_id": getattr(request.state, "request_id", None),
        "client_ip": request.client.host if request.client else None,
        "method": request.method,
        "path": request.url.path,
        "action": action,
        "outcome": outcome,
        "http_status": http_status,
        "reason": reason,
        "client_id": principal.client_id if principal else None,
        "org_type": principal.kind if principal else None,
        "provider_id": str(principal.provider_id) if principal and principal.provider_id else None,
        "payor_code": principal.payor_code if principal else None,
        "resource_id": str(resource_id) if resource_id is not None else None,
    }
    logger.info(json.dumps(event, separators=(",", ":")))
