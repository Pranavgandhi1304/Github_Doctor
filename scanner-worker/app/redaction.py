"""Secret redaction before storing, displaying, or sending snippets to the LLM."""

import re

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16,})\b")),
    ("github_token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,})\b")),
    ("stripe_key", re.compile(r"\b((?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{12,})\b")),
    ("openai_key", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b")),
    ("google_api_key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{30,})\b")),
    ("slack_token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b")),
    ("jwt_token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b")),
    (
        "private_key_block",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    ),
    (
        "db_url_password",
        re.compile(r"((?:postgres|postgresql|mysql|mongodb|redis)(?:\+[a-z]+)?://[^:\s/]+:)([^@\s]+)(@)", re.IGNORECASE),
    ),
    (
        "generic_assignment",
        re.compile(
            r"""(?i)((?:password|passwd|pwd|secret|secret_key|jwt_secret|api_key|apikey|access_token|auth_token|private_key|db_password|stripe_secret)\s*[:=]\s*["'])([^"'\n]{6,})(["'])"""
        ),
    ),
]


def mask_preview(secret: str) -> str:
    """Return a non-reversible masked preview such as 'ghp_****...9a2b'."""
    cleaned = secret.strip()
    if len(cleaned) <= 8:
        return "[REDACTED]"
    return f"{cleaned[:4]}****...{cleaned[-4:]}"


def redact_secrets(text: str, extra_secrets: list[str] | None = None) -> tuple[str, list[str]]:
    """Redact all known secret formats and explicit secret strings from text.

    Returns (redacted_text, list_of_masked_previews).
    """
    if not text:
        return text, []

    previews: list[str] = []
    redacted = text

    if extra_secrets:
        for raw in sorted((s for s in extra_secrets if s and len(s) >= 6), key=len, reverse=True):
            if raw in redacted:
                previews.append(mask_preview(raw))
                redacted = redacted.replace(raw, "[REDACTED_SECRET]")

    for name, pat in _PATTERNS:
        if name == "db_url_password":
            def _sub_db(m: re.Match[str]) -> str:
                previews.append(mask_preview(m.group(2)))
                return f"{m.group(1)}[REDACTED_SECRET]{m.group(3)}"
            redacted = pat.sub(_sub_db, redacted)
        elif name == "generic_assignment":
            def _sub_assign(m: re.Match[str]) -> str:
                val = m.group(2)
                if val == "[REDACTED_SECRET]":
                    return m.group(0)
                previews.append(mask_preview(val))
                return f"{m.group(1)}[REDACTED_SECRET]{m.group(3)}"
            redacted = pat.sub(_sub_assign, redacted)
        elif name == "private_key_block":
            if pat.search(redacted):
                previews.append("PRIVATE_KEY_BLOCK")
                redacted = pat.sub("[REDACTED_PRIVATE_KEY]", redacted)
        else:
            def _sub_token(m: re.Match[str]) -> str:
                previews.append(mask_preview(m.group(1)))
                return "[REDACTED_SECRET]"
            redacted = pat.sub(_sub_token, redacted)

    # Deduplicate previews preserving order
    unique_previews = list(dict.fromkeys(previews))
    return redacted, unique_previews
