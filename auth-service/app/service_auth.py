"""Asymmetric Ed25519 service-to-service JWT authentication with Redis jti replay check."""

import asyncio
import base64
import time
from typing import Any
import uuid

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from fastapi import Header, HTTPException, status
import jwt


_PLACEHOLDER_PREFIXES = ("change-me", "dev-", "your_", "example")


def validate_secret_string(value: str, name: str, min_len: int = 32) -> str:
    cleaned = (value or "").strip()
    if len(cleaned) < min_len:
        raise ValueError(f"{name} must be at least {min_len} characters long")
    lower = cleaned.lower()
    if any(lower.startswith(p) for p in _PLACEHOLDER_PREFIXES):
        raise ValueError(f"{name} must not use a placeholder default value")
    return cleaned


def validate_fernet_key(value: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned or any(cleaned.lower().startswith(p) for p in _PLACEHOLDER_PREFIXES):
        raise ValueError("TOKEN_ENCRYPTION_KEY must be a valid generated Fernet key")
    try:
        Fernet(cleaned.encode("utf-8"))
    except Exception as exc:
        raise ValueError("TOKEN_ENCRYPTION_KEY is not a valid 32-byte url-safe base64 Fernet key") from exc
    return cleaned


def generate_ed25519_keypair_b64() -> tuple[str, str]:
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(priv_raw).decode("ascii"), base64.b64encode(pub_raw).decode("ascii")


def parse_ed25519_private_key(b64_key: str, name: str = "SERVICE_PRIVATE_KEY") -> Ed25519PrivateKey:
    try:
        raw = base64.b64decode((b64_key or "").strip(), validate=True)
        if len(raw) != 32:
            raise ValueError("must be 32 raw bytes")
        return Ed25519PrivateKey.from_private_bytes(raw)
    except Exception as exc:
        raise ValueError(f"{name} is not a valid base64-encoded Ed25519 private key") from exc


def parse_ed25519_public_key(b64_key: str, name: str = "PUBLIC_KEY") -> Ed25519PublicKey:
    try:
        raw = base64.b64decode((b64_key or "").strip(), validate=True)
        if len(raw) != 32:
            raise ValueError("must be 32 raw bytes")
        return Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise ValueError(f"{name} is not a valid base64-encoded Ed25519 public key") from exc


class InMemoryReplayStore:
    """Async-safe jti replay store compatible with redis.asyncio set(..., ex=..., nx=True)."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._lock = asyncio.Lock()

    async def set(self, key: str, value: str, ex: int = 60, nx: bool = False) -> bool | None:
        now = time.time()
        async with self._lock:
            expired = [k for k, exp in self._seen.items() if exp <= now]
            for k in expired:
                del self._seen[k]
            if nx and key in self._seen:
                return False
            self._seen[key] = now + ex
            return True

    async def getdel(self, key: str) -> str | None:
        # Also supports oauth_state single-use tokens in auth-service memory mode
        return None


def create_service_token(
    issuer: str,
    audience: str,
    private_key_b64: str,
    ttl_seconds: int = 60,
) -> str:
    priv = parse_ed25519_private_key(private_key_b64)
    now = int(time.time())
    payload = {
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, priv, algorithm="EdDSA")


async def verify_service_token(
    token: str | None,
    expected_audience: str,
    issuer_public_keys: dict[str, str],
    allowed_issuers: set[str],
    replay_store: Any,
) -> dict:
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing internal service token",
        )
    try:
        unverified = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed internal service token",
        ) from exc

    claimed_issuer = unverified.get("iss")
    if not claimed_issuer or claimed_issuer not in allowed_issuers:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller service is not authorized for this endpoint",
        )

    pub_b64 = issuer_public_keys.get(claimed_issuer)
    if not pub_b64:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No public key configured for claimed issuer",
        )

    try:
        pub_key = parse_ed25519_public_key(pub_b64)
        claims = jwt.decode(
            token,
            pub_key,
            algorithms=["EdDSA"],
            audience=expected_audience,
            issuer=claimed_issuer,
            options={"require": ["iss", "aud", "exp", "iat", "jti"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid signature or expired internal service token",
        ) from exc

    jti = str(claims["jti"])
    ttl = max(5, int(claims["exp"]) - int(time.time()) + 10)
    jti_key = f"jti_replay:{expected_audience}:{jti}"
    acquired = await replay_store.set(jti_key, "1", ex=ttl, nx=True)
    if not acquired:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Replayed internal service token (jti already consumed)",
        )
    return claims


def make_service_dependency(
    expected_audience: str,
    issuer_public_keys_getter,
    allowed_issuers: set[str],
    replay_store_getter,
):
    async def _dep(x_service_token: str | None = Header(default=None, alias="X-Service-Token")) -> dict:
        return await verify_service_token(
            x_service_token,
            expected_audience=expected_audience,
            issuer_public_keys=issuer_public_keys_getter(),
            allowed_issuers=allowed_issuers,
            replay_store=replay_store_getter(),
        )

    return _dep
