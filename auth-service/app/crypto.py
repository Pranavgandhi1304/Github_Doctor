"""Token encryption, hashing, and secret log-redaction utilities."""

import hashlib
import logging
import re
import secrets
from cryptography.fernet import Fernet, InvalidToken


_SECRET_PATTERNS = [
    re.compile(r"(gh[pousr]_[A-Za-z0-9_]{10,})"),
    re.compile(r"(github_pat_[A-Za-z0-9_]{10,})"),
    re.compile(r"(sk-[A-Za-z0-9\-_]{16,})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9\-._~+/]+=*)", re.IGNORECASE),
]


def redact_text(value: str) -> str:
    """Remove sensitive token shapes from text before logging."""
    result = value
    for pat in _SECRET_PATTERNS:
        result = pat.sub("[REDACTED]", result)
    return result


class RedactingLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        if record.args:
            record.args = tuple(
                redact_text(a) if isinstance(a, str) else a for a in record.args
            )
        return True


class TokenCipher:
    """Encrypts and decrypts OAuth tokens at rest using a validated Fernet key."""

    def __init__(self, encryption_key: str) -> None:
        if not encryption_key:
            raise ValueError("TOKEN_ENCRYPTION_KEY is required")
        self._fernet = Fernet(encryption_key.strip().encode("utf-8"))

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        try:
            return self._fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Unable to decrypt stored GitHub token") from exc


def hash_session_token(raw_token: str, session_secret: str) -> str:
    """Compute keyed SHA-256 hash so raw session tokens are never stored in DB."""
    return hashlib.sha256(f"{session_secret}:{raw_token}".encode("utf-8")).hexdigest()


def generate_random_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)
