"""Asymmetric Ed25519 service-to-service JWT creation for gateway."""

import base64
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
import jwt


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


def create_service_token(issuer: str, audience: str, private_key_b64: str, ttl_seconds: int = 60) -> str:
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
