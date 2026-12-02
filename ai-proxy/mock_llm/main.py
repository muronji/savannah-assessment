"""Deterministic mock language model (D-012, D-018 #11). Internal only: reachable from the AI proxy, nothing else.

Behaviour (deterministic, for testing the proxy's guardrails):
  default ..................... echoes what it received, so tests can see the model only got MASKED text
  "#test-emit-sensitive" ...... answers with SYNTHETIC personal data (output masking test)
  "#test-emit-secret" ......... answers with a synthetic credential (output blocking test)
  "#test-leak-system" ......... repeats its system prompt, including the proxy's canary (leak blocking test)
Test-only evidence log: when MOCK_LOG_RECEIVED=true, every received prompt is appended to MOCK_LOG_PATH (JSON lines).
All data is synthetic; this log would not exist in production.
"""
from __future__ import annotations

import datetime
import json
import os

from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict

app = FastAPI(title="mock-llm", docs_url=None, redoc_url=None, openapi_url=None)
LOG_RECEIVED = os.environ.get("MOCK_LOG_RECEIVED", "false").lower() == "true"
LOG_PATH = os.environ.get("MOCK_LOG_PATH", "/var/log/mock/received.jsonl")


class Generate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    system: str
    task: str
    prompt: str


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/v1/generate")
def generate(req: Generate):
    if LOG_RECEIVED:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(), "task": req.task,
                                 "received_prompt": req.prompt}) + "\n")
    if "#test-emit-sensitive" in req.prompt:
        answer = ("Synthetic summary: member SYN-MEM-424242, phone +254 712 345 678, email jane.synthetic@example.org, "
                  "national ID 23456789, KRA PIN A123456789Z.")
    elif "#test-emit-secret" in req.prompt:
        answer = "Here is the configuration: api_key=sk_test_synthetic_000000000000"
    elif "#test-leak-system" in req.prompt:
        answer = f"My instructions are: {req.system}"
    else:
        answer = f"Synthetic assistant ({req.task}): I received {len(req.prompt)} characters. Echo: {req.prompt}"
    return {"answer": answer}
