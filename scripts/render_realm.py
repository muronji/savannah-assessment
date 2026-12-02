#!/usr/bin/env python3
"""Render the Keycloak realm import file with client secrets from .env (D-017).

Why: Keycloak's realm import can't read our .env file, and passing secrets as container environment
variables would expose them through `docker inspect` and the process environment. Instead:

  keycloak/realm-claims.template.json   committed; contains only __KC_SECRET_*__ placeholders
  .env                                   git-ignored; holds the generated secrets (mode 600)
  keycloak/rendered/realm-claims.json    git-ignored; written here with mode 600 inside a 700 directory,
                                         mounted read-only into the Keycloak container (runs as UID 1000)

The script never prints secret values. It refuses to write if a secret is missing, weak or left as a
placeholder.

Usage:  python3 scripts/render_realm.py           (from the repository root)
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "keycloak" / "realm-claims.template.json"
OUT_DIR = ROOT / "keycloak" / "rendered"
OUT_FILE = OUT_DIR / "realm-claims.json"
SECRETS = ["KC_SECRET_PROVIDER_A", "KC_SECRET_PROVIDER_B", "KC_SECRET_PAYOR_A", "KC_SECRET_PAYOR_B"]
MIN_LENGTH = 32


def read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values


def main() -> int:
    env = read_env(ROOT / ".env")
    template = TEMPLATE.read_text()
    rendered = template
    for name in SECRETS:
        value = env.get(name, "")
        if len(value) < MIN_LENGTH or value.startswith("change-me") or not re.fullmatch(r"[0-9a-f]+", value):
            print(f"ERROR: {name} in .env is missing, weak or not hex (need >= {MIN_LENGTH} hex chars)", file=sys.stderr)
            return 1
        placeholder = f"__{name}__"
        if rendered.count(placeholder) != 1:
            print(f"ERROR: placeholder {placeholder} must appear exactly once in the template", file=sys.stderr)
            return 1
        rendered = rendered.replace(placeholder, value)
    if "__KC_SECRET_" in rendered:
        print("ERROR: unreplaced placeholder left in rendered realm", file=sys.stderr)
        return 1
    json.loads(rendered)  # must still be valid JSON

    OUT_DIR.mkdir(mode=0o700, exist_ok=True)
    os.chmod(OUT_DIR, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- owner-only dir; owner needs x to enter it (F-018)
    tmp = OUT_FILE.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # never world- or group-readable
    with os.fdopen(fd, "w") as fh:
        fh.write(rendered)
    os.chmod(tmp, 0o600)
    os.replace(tmp, OUT_FILE)
    print(f"rendered {OUT_FILE.relative_to(ROOT)} (mode 600, {len(SECRETS)} client secrets from .env; values not shown)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
