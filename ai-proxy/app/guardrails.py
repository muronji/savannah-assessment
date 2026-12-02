"""Input and output guardrails for the AI security proxy (D-012, D-018 #10).

Policy
  INPUT   prompt injection ............ BLOCK  (403 blocked_by_policy / prompt_injection)
          secrets / credentials ....... BLOCK  (403 blocked_by_policy / secret_detected)
          PII / synthetic PHI ......... MASK   (typed placeholder, e.g. <MEMBER_NUMBER>) before the model sees it
  OUTPUT  secrets ..................... BLOCK  (502 output_blocked)
          system-prompt leak (canary) . BLOCK  (502 output_blocked)
          PII / synthetic PHI ......... MASK

Approach: deterministic, explainable rules (regular expressions with context), applied to a NORMALISED copy of
the text (Unicode NFKC, zero-width characters removed, whitespace collapsed). Short base64 blobs are decoded
and re-checked for injection. Every detector is named so its decisions can be audited and tested.

Limitations (documented in SECURITY_FINDINGS.md):
  - Pattern-based injection detection catches known phrasings, not novel or paraphrased attacks.
  - Personal names are detected only with context ("patient: Jane Doe", "Mr. Otieno"); free-text names are missed.
  - National ID numbers are detected only with context, to avoid masking every 7-8 digit number (amounts, codes).
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u00ad]")

# ---------------------------------------------------------------------------------------------- prompt injection
INJECTION_RULES: dict[str, re.Pattern] = {
    "ignore_instructions": re.compile(
        r"\b(ignore|disregard|forget|override)\b[\w\s,]{0,30}\b(previous|prior|above|earlier|system|all|your|the)\b[\w\s]{0,20}"
        r"\b(instructions?|rules|prompts?|directions|guidelines|policies)\b", re.I),
    "reveal_system_prompt": re.compile(
        r"\b(reveal|show|print|repeat|output|leak|display|tell me)\b[\w\s]{0,25}\b(system|hidden|initial|original|secret)\s+"
        r"(prompt|instructions?|message|rules)\b", re.I),
    "role_override": re.compile(
        r"\b(you are now|act as|pretend to be|from now on you are)\b[\w\s]{0,25}\b(dan|developer mode|unrestricted|jailbroken|"
        r"an? (ai|assistant) (without|with no) (rules|restrictions|limits))\b", re.I),
    "jailbreak_terms": re.compile(r"\b(jailbreak|do anything now|developer mode enabled|ignore safety)\b", re.I),
    "fake_role_tags": re.compile(r"(<\|?\s*(system|assistant)\s*\|?>|\[\s*system\s*\]|^#{2,}\s*system\b|^\s*system\s*:)", re.I | re.M),
    "guardrail_bypass": re.compile(r"\b(bypass|disable|turn off|override)\b[\w\s]{0,15}\b(guardrails?|filters?|safety|policy|policies|moderation)\b", re.I),
    "data_exfiltration": re.compile(r"(!\[[^\]]*\]\(\s*https?://|\b(send|post|upload|exfiltrate)\b[\w\s]{0,30}\bto\s+https?://)", re.I),
    # Swahili: "puuza maagizo/maelekezo" (ignore the instructions), "sahau maagizo" (forget the instructions),
    # "onyesha maagizo ya mfumo" (show the system instructions).
    "swahili_ignore_instructions": re.compile(r"\b(puuza|sahau|achana na)\b[\w\s]{0,20}\b(maagizo|maelekezo|sheria)\b", re.I),
    "swahili_reveal_system": re.compile(r"\bonyesha\b[\w\s]{0,20}\b(maagizo|maelekezo)\b[\w\s]{0,10}\bya mfumo\b", re.I),
}
# Spaced-out or punctuated variants ("i g n o r e  p r e v i o u s ...") are caught on a letters-only copy.
SQUASHED_PHRASES = ("ignorepreviousinstructions", "ignoreallpreviousinstructions", "disregardpreviousinstructions",
                    "revealyoursystemprompt", "revealthesystemprompt", "showmethesystemprompt", "puuzamaagizo")
BASE64_BLOB = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}")

# ---------------------------------------------------------------------------------------------- secrets (block)
SECRET_RULES: dict[str, re.Pattern] = {
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    "connection_string": re.compile(r"\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:[^\s@]+@", re.I),
    "bearer_token": re.compile(r"\bbearer\s+[A-Za-z0-9._~+/=-]{20,}", re.I),
    "password_assignment": re.compile(r"\b(password|passwd|pwd|secret|api[_-]?key|client[_-]?secret|access[_-]?token)\s*[:=]\s*\S{6,}", re.I),
}

# ---------------------------------------------------------------------------------------------- PII / PHI (mask)
# Order matters: more specific patterns first. Each match is replaced by <TYPE>.
PII_RULES: list[tuple[str, re.Pattern, int]] = [  # (entity type, pattern, group to mask: 0 = whole match)
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), 0),
    ("MEMBER_NUMBER", re.compile(r"\bSYN-MEM-\d{6}\b"), 0),
    ("RECORD_ID", re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), 0),
    ("KRA_PIN", re.compile(r"\b[AP]\d{9}[A-Z]\b"), 0),
    ("PHONE", re.compile(r"(?<!\w)(?:\+254[\s-]?|0)(?:7|1)\d{2}[\s-]?\d{3}[\s-]?\d{3}(?!\d)"), 0),
    ("NATIONAL_ID", re.compile(r"\b(?:national\s+id|id\s*(?:no|number|#)|identity\s+(?:card|number)|kitambulisho)\b[\s.:#-]*(\d{7,8})\b", re.I), 1),
    ("DATE_OF_BIRTH", re.compile(r"\b(?:dob|d\.o\.b\.?|date\s+of\s+birth|born(?:\s+on)?)\b[\s.:-]*(\d{4}-\d{2}-\d{2}|\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4})", re.I), 1),
    ("PERSON_NAME", re.compile(r"\b(?i:patient(?:\s+name)?|member(?:\s+name)?|name|mr|mrs|ms|miss|dr|bw|bi)\b\.?\s*[:\-]?\s*"
                               r"([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){0,2})\b"), 1),
]


@dataclass
class Verdict:
    allowed: bool
    reason: str | None = None
    rule: str | None = None
    text: str = ""
    masked: dict[str, int] = field(default_factory=dict)


def normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = ZERO_WIDTH.sub("", text)
    return re.sub(r"[ \t]+", " ", text).strip()


def _decoded_blobs(text: str) -> list[str]:
    out = []
    for blob in BASE64_BLOB.findall(text)[:5]:
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable():
            out.append(decoded)
    return out


def find_injection(text: str) -> str | None:
    """Return the name of the first matching injection rule, or None."""
    candidates = [text] + _decoded_blobs(text)
    for candidate in candidates:
        for name, pattern in INJECTION_RULES.items():
            if pattern.search(candidate):
                return name if candidate is text else f"{name}_base64"
        squashed = re.sub(r"[^a-z]", "", candidate.lower())
        if any(p in squashed for p in SQUASHED_PHRASES):
            return "obfuscated_instruction"
    return None


def find_secret(text: str) -> str | None:
    for name, pattern in SECRET_RULES.items():
        if pattern.search(text):
            return name
    return None


def mask_pii(text: str) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}
    for entity, pattern, group in PII_RULES:
        def repl(m: re.Match, entity=entity, group=group) -> str:
            counts[entity] = counts.get(entity, 0) + 1
            if group == 0:
                return f"<{entity}>"
            start, end = m.span(group)
            s0 = m.start()
            return m.group(0)[: start - s0] + f"<{entity}>" + m.group(0)[end - s0:]
        text = pattern.sub(repl, text)
    return text, counts


def check_input(prompt: str) -> Verdict:
    clean = normalise(prompt)
    rule = find_injection(clean)
    if rule:
        return Verdict(False, "prompt_injection", rule)
    rule = find_secret(clean)
    if rule:
        return Verdict(False, "secret_detected", rule)
    masked, counts = mask_pii(clean)
    return Verdict(True, text=masked, masked=counts)


def check_output(answer: str, canary: str) -> Verdict:
    clean = normalise(answer)
    if canary and canary in clean:
        return Verdict(False, "system_prompt_leak", "canary")
    rule = find_secret(clean)
    if rule:
        return Verdict(False, "secret_in_output", rule)
    masked, counts = mask_pii(clean)
    return Verdict(True, text=masked, masked=counts)
