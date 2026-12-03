#!/usr/bin/env python3
"""SIEM detection demos (synthetic, harmless). Run from the repository root.

  python3 siem/simulate.py ransomware   # writes 15 synthetic claim files, "encrypts" them by renaming to .locked
                                         # (content replaced with random bytes), drops a ransom note. Only inside
                                         # siem/fim-sandbox/, which Wazuh monitors read-only. Nothing else is touched.
  python3 siem/simulate.py shadow-ai     # appends SYNTHETIC Suricata EVE events (DNS + TLS to consumer AI domains)
                                         # to siem/synthetic/suricata-eve.json. No traffic is sent anywhere.
  python3 siem/simulate.py reset         # empties the sandbox (only that directory)

Every synthetic event carries "lab_note": "SYNTHETIC" so it can never be mistaken for real telemetry.
"""
from __future__ import annotations

import datetime
import json
import os
import pathlib
import secrets
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent
SANDBOX = ROOT / "fim-sandbox"
EVE = ROOT / "synthetic" / "suricata-eve.json"


def ransomware(n: int = 15) -> None:
    SANDBOX.mkdir(exist_ok=True)
    files = []
    for i in range(n):
        f = SANDBOX / f"claim-SYN-{i:04d}.json"
        f.write_text(json.dumps({"claim": f"SYN-{i:04d}", "member_number": f"SYN-MEM-{i:06d}", "synthetic": True}))
        files.append(f)
    print(f"created {n} synthetic claim documents; waiting 5 s so FIM sees them as normal files")
    time.sleep(5)
    for f in files:                                    # the 'encryption': random bytes, new extension
        locked = f.with_name(f.name + ".locked")
        locked.write_bytes(secrets.token_bytes(256))
        f.unlink()
        time.sleep(0.2)
    (SANDBOX / "HOW_TO_DECRYPT_FILES.txt").write_text("SYNTHETIC ransom note for a SIEM detection test.\n")
    print(f"renamed {n} files to .locked and dropped HOW_TO_DECRYPT_FILES.txt")


def shadow_ai() -> None:
    EVE.parent.mkdir(exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    host = "10.20.30.41"                               # synthetic workstation address (RFC 1918)
    events = []
    for i, domain in enumerate(["chatgpt.com", "claude.ai", "gemini.google.com", "chat.deepseek.com",
                                "chatgpt.com", "perplexity.ai"]):
        ts = (now + datetime.timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
        base = {"timestamp": ts, "flow_id": 1000 + i, "src_ip": host, "src_port": 50000 + i, "proto": "TCP",
                "lab_note": "SYNTHETIC"}
        events.append({**base, "event_type": "dns", "dest_ip": "10.20.0.53", "dest_port": 53, "proto": "UDP",
                       "dns": {"type": "query", "rrname": domain, "rrtype": "A"}})
        events.append({**base, "event_type": "tls", "dest_ip": "198.51.100.10", "dest_port": 443,
                       "tls": {"sni": domain, "version": "TLS 1.3"}})
    # one sanctioned destination that must NOT alert
    events.append({"timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.%f+0000"), "event_type": "tls", "src_ip": host,
                   "dest_ip": "198.51.100.20", "dest_port": 443, "proto": "TCP", "lab_note": "SYNTHETIC",
                   "tls": {"sni": "bedrock-runtime.us-east-1.amazonaws.com", "version": "TLS 1.3"}})
    with EVE.open("a", encoding="utf-8") as fh:
        for e in events:
            fh.write(json.dumps(e, separators=(",", ":")) + "\n")
    print(f"appended {len(events)} synthetic Suricata events to {EVE.relative_to(ROOT.parent)}")


def reset() -> None:
    for f in SANDBOX.glob("*"):
        if f.is_file():
            f.unlink()
    print("sandbox emptied")


if __name__ == "__main__":
    {"ransomware": ransomware, "shadow-ai": shadow_ai, "reset": reset}.get(
        sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
    os.sync()
