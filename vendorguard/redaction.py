"""Redaction and pseudonymization applied before any data leaves the trust boundary.

Nothing is sent to an external LLM without first passing through
:func:`prepare_for_llm`. The function:

1. replaces the vendor name, contact names, contact emails and subprocessor
   names with stable pseudonyms (VENDOR-A, CONTACT-1, SUBPROCESSOR-1 ...)
2. masks secrets and identifiers in free text: emails, phone numbers, IP
   addresses, URLs, API keys/tokens, AWS keys, card-like numbers, US SSNs
3. drops fields the model does not need (contacts, evidence file names,
   certificate IDs)

The pseudonym map stays local and is used to re-hydrate the model's output.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from .models import Questionnaire


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


# Order matters: secrets first, so a key that looks like a URL fragment is caught as a secret.
_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("secret", re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|bearer)\b\s*[:=]\s*\S+"), r"\1=[REDACTED_SECRET]"),
    ("aws_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED_PRIVATE_KEY]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("url", re.compile(r"\bhttps?://[^\s)>\]]+"), "[REDACTED_URL]"),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), "[REDACTED_IP]"),
    ("ipv6", re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}\b"), "[REDACTED_IP]"),
    ("phone", re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]?\d{3}[\s.-]?\d{3,4}(?!\w)"), "[REDACTED_PHONE]"),
]
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")


@dataclass
class RedactionResult:
    payload: dict
    pseudonyms: dict[str, str]  # pseudonym -> original
    counts: Counter = field(default_factory=Counter)


def redact_text(text: str, names: dict[str, str] | None = None, counts: Counter | None = None) -> str:
    """Mask sensitive tokens in *text*. *names* maps original -> pseudonym."""
    if not text:
        return text
    counts = counts if counts is not None else Counter()
    out = text
    # names first (longest first so "Larkspur Payroll Co." wins over "Larkspur")
    for original, pseudo in sorted((names or {}).items(), key=lambda kv: -len(kv[0])):
        if not original:
            continue
        pat = re.compile(re.escape(original), re.IGNORECASE)
        out, n = pat.subn(pseudo, out)
        counts["name"] += n

    def card_sub(m: re.Match) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            counts["card"] += 1
            return "[REDACTED_CARD]"
        return m.group(0)

    out = _CARD.sub(card_sub, out)
    for label, pat, repl in _PATTERNS:
        out, n = pat.subn(repl, out)
        counts[label] += n
    return out


def _name_map(q: Questionnaire) -> dict[str, str]:
    names: dict[str, str] = {q.vendor.name: "VENDOR-A"}
    # also the first word of the vendor name ("Larkspur") when it is distinctive
    first = q.vendor.name.split()[0]
    if len(first) >= 5:
        names.setdefault(first, "VENDOR-A")
    for i, c in enumerate(q.vendor.contacts, 1):
        names[c.name] = f"CONTACT-{i}"
        for part in c.name.split():
            if len(part) >= 3:
                names.setdefault(part, f"CONTACT-{i}")
        if c.email:
            names[c.email] = f"CONTACT-{i}-EMAIL"
    for i, s in enumerate(q.vendor.subprocessors, 1):
        names[s] = f"SUBPROCESSOR-{i}"
    return names


def prepare_for_llm(q: Questionnaire) -> RedactionResult:
    names = _name_map(q)
    counts: Counter = Counter()
    v = q.vendor
    payload = {
        "vendor": {
            "name": "VENDOR-A",
            "service": redact_text(v.service, names, counts),
            "data_types": v.data_types,
            "data_classification": v.data_classification,
            "business_criticality": v.business_criticality,
            "access_level": v.access_level,
            "record_volume": v.record_volume,
            "hosting": redact_text(v.hosting or "", names, counts),
            "regions": v.regions,
            "subprocessor_count": len(v.subprocessors),
        },
        "certifications": [
            {
                "type": c.type,
                "standard_version": c.standard_version,
                "report_type": c.report_type,
                "expires": c.expires.isoformat() if c.expires else None,
                "period_end": c.period_end.isoformat() if c.period_end else None,
                "scope_covers_service": c.scope_covers_service,
                "qualified_opinion": c.qualified_opinion,
                "exceptions_noted": c.exceptions_noted,
            }
            for c in q.certifications
        ],
        "responses": [
            {
                "id": r.id,
                "answer": r.answer,
                "comment": redact_text(r.comment, names, counts),
                "evidence_provided": bool(r.evidence),
            }
            for r in q.responses
        ],
    }
    pseudonyms: dict[str, str] = {}
    for original, pseudo in names.items():
        # keep the longest original for each pseudonym when re-hydrating
        if pseudo not in pseudonyms or len(original) > len(pseudonyms[pseudo]):
            pseudonyms[pseudo] = original
    return RedactionResult(payload=payload, pseudonyms=pseudonyms, counts=counts)


def rehydrate(text: str, pseudonyms: dict[str, str]) -> str:
    """Swap pseudonyms in model output back to real names for local display."""
    if not text:
        return text
    for pseudo in sorted(pseudonyms, key=len, reverse=True):
        if pseudo.endswith("-EMAIL"):
            continue  # never put emails back into report text
        text = text.replace(pseudo, pseudonyms[pseudo])
    return text
