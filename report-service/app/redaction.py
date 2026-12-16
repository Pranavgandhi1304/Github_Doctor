"""Defense-in-depth secret redaction for report-service."""

import re

_PATTERNS = [
    re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16,})\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,})\b"),
    re.compile(r"\b((?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{12,})\b"),
    re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b"),
    re.compile(r"\b(AIza[0-9A-Za-z\-_]{30,})\b"),
    re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
    re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
]


def redact_text(value: str | None) -> str | None:
    if value is None:
        return None
    out = value
    for pat in _PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)
    return out
