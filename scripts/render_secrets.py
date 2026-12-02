#!/usr/bin/env python3
"""Write Docker Compose secret files from .env (D-018), so passwords aren't container environment variables.

Why: values in a container's `environment:` are shown by `docker inspect` (F-021). Compose file-based secrets
are bind-mounted at /run/secrets/<name> instead, and the services read them from there:
  - PostgreSQL: POSTGRES_PASSWORD_FILE (native) and APP_DB_PASSWORD_FILE (our init script)
  - Keycloak:   a two-line entrypoint wrapper reads /run/secrets/kc_admin_password

Files are written to secrets/ (git-ignored, directory mode 700). Inside it:
  - kc_admin_password             mode 600 (Keycloak runs as UID 1000, the file owner)
  - pg_admin_password, pg_app_password   mode 644 (PostgreSQL reads them as its own user, UID 70);
    the 700 directory still prevents other host users from reaching them.
Values are never printed. Run from the repository root:  python3 scripts/render_secrets.py
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "secrets"
FILES = {  # secret file -> (.env variable, mode)
    "pg_admin_password": ("POSTGRES_PASSWORD", 0o644),
    "pg_app_password": ("APP_DB_PASSWORD", 0o644),
    "kc_admin_password": ("KC_ADMIN_PASSWORD", 0o600),
}


def main() -> int:
    env = {}
    for line in (ROOT / ".env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, _, v = line.partition("=")
            env[k.strip()] = v.strip()
    OUT.mkdir(mode=0o700, exist_ok=True)
    os.chmod(OUT, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- owner-only dir; owner needs x to enter it (F-018)
    for name, (var, mode) in FILES.items():
        value = env.get(var, "")
        if len(value) < 24 or not re.fullmatch(r"[0-9a-f]+", value):
            print(f"ERROR: {var} in .env is missing, weak or not hex", file=sys.stderr)
            return 1
        path = OUT / name
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(value)  # no trailing newline
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    print(f"wrote {len(FILES)} secret files to secrets/ (dir 700; values not shown)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
