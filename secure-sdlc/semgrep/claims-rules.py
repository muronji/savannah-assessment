# Semgrep rule self-test fixture for claims-rules.yml (run: semgrep --test secure-sdlc/semgrep). Not application code.
# Lines marked `ruleid:` MUST be flagged; lines marked `ok:` must NOT be.
from fastapi import APIRouter, Depends

router = APIRouter()
SQL_BY_ID = "SELECT id FROM claims WHERE id = %s"
SQL_PREFIX = "SELECT id FROM claims"


def queries(conn, db, claim_id, table):
    # ok: claims-sql-built-at-runtime
    conn.execute(SQL_BY_ID, (claim_id,))
    # ruleid: claims-sql-built-at-runtime
    conn.execute(SQL_PREFIX + " WHERE id = %s", (claim_id,))
    # ruleid: claims-sql-built-at-runtime
    conn.execute(f"SELECT id FROM {table} WHERE id = %s", (claim_id,))
    # ruleid: claims-sql-built-at-runtime
    conn.execute("SELECT id FROM claims WHERE id = '%s'" % claim_id)
    # ruleid: claims-sql-built-at-runtime
    conn.execute("SELECT id FROM {} WHERE id = %s".format(table), (claim_id,))
    # ruleid: claims-sql-built-at-runtime
    db.fetch_one(SQL_PREFIX + " WHERE id = %s", (claim_id,))
    # ok: claims-sql-built-at-runtime
    db.fetch_all(SQL_BY_ID, (claim_id,))


def require_scopes(*scopes):
    return lambda: None


def get_caller():
    return None


# ok: claims-route-without-authorisation
@router.get("/api/v1/claims")
def list_claims(principal=Depends(require_scopes("claims:read"))):
    return []


# ok: claims-route-without-authorisation
@router.post("/api/v1/ai/assist")
def assist(body: dict, caller: dict = Depends(get_caller)):
    return {}


# ok: claims-route-without-authorisation
@router.get("/health", include_in_schema=False)
def health():
    return {"status": "ok"}


# ruleid: claims-route-without-authorisation
@router.get("/api/v1/claims/export")
def export_everything():
    return []


# ruleid: claims-route-without-authorisation
@router.delete("/api/v1/claims/{claim_id}")
def delete_claim(claim_id: str):
    return None
