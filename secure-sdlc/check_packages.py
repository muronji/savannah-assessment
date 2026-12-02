#!/usr/bin/env python3
"""Supply-chain gate for pinned Python dependencies (D-014). Standard library only.

For every `name==version` line in the given lock files:
  1. The package AND that exact version must exist on PyPI. Catches typo-squats and "hallucinated" package names
     suggested by AI coding assistants (a known attack: register the hallucinated name, wait for installs).
  2. The version must be at least MIN_AGE_DAYS old (default 14), so brand-new, possibly malicious releases are not
     pulled in before the ecosystem has had time to detect them. Exceptions must be reviewed and listed, one
     `name==version` per line, in secure-sdlc/approved-recent-packages.txt.
  3. Every requirement line must be exactly pinned (`==`). Ranges are rejected.
Exit code 1 if any check fails.  Usage: check_packages.py LOCKFILE [LOCKFILE ...]
"""
from __future__ import annotations

import datetime
import json
import os
import re
import sys
import urllib.error
import urllib.request

MIN_AGE_DAYS = int(os.environ.get("MIN_PACKAGE_AGE_DAYS", "14"))
ALLOW_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "approved-recent-packages.txt")
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]+\])?==([A-Za-z0-9.+!-]+)$")


def load_allow() -> set[str]:
    if not os.path.exists(ALLOW_FILE):
        return set()
    return {l.strip().lower() for l in open(ALLOW_FILE) if l.strip() and not l.lstrip().startswith("#")}


def released(name: str, version: str) -> datetime.datetime | None:
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    try:
        with urllib.request.urlopen(url, timeout=30) as r:  # nosec B310 - fixed https PyPI URL
            data = json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    times = [datetime.datetime.fromisoformat(f["upload_time_iso_8601"].replace("Z", "+00:00")) for f in data.get("urls", [])]
    return min(times) if times else None


def main(paths: list[str]) -> int:
    allow, now, failures, checked = load_allow(), datetime.datetime.now(datetime.timezone.utc), [], 0
    for path in paths:
        for raw in open(path):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            m = PIN.match(line)
            if not m:
                failures.append(f"{path}: not exactly pinned: {line!r}")
                continue
            name, version = m.group(1), m.group(3)
            checked += 1
            when = released(name, version)
            if when is None:
                failures.append(f"{path}: {name}=={version} does NOT exist on PyPI (typo-squat or hallucinated package?)")
                continue
            age = (now - when).days
            key = f"{name}=={version}".lower()
            if age < MIN_AGE_DAYS and key not in allow:
                failures.append(f"{path}: {name}=={version} is only {age} days old (< {MIN_AGE_DAYS}); review and list it "
                                f"in approved-recent-packages.txt to accept")
            print(f"  ok  {name}=={version:<14} released {when:%Y-%m-%d} ({age} days)" if key not in allow or age >= MIN_AGE_DAYS
                  else f"  ok  {name}=={version:<14} released {when:%Y-%m-%d} ({age} days, APPROVED EXCEPTION)")
    print(f"\nchecked {checked} pinned packages in {len(paths)} files; failures: {len(failures)}")
    for f in failures:
        print("FAIL", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
