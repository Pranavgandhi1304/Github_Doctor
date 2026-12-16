"""Generate all required cryptographic keys and Ed25519 service keypairs for .env."""

import base64
import secrets
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


def gen_ed25519_b64() -> tuple[str, str]:
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(priv_raw).decode("ascii"), base64.b64encode(pub_raw).decode("ascii")


def main() -> None:
    print("# Paste these generated secrets into your .env file")
    print(f"POSTGRES_PASSWORD={secrets.token_urlsafe(24)}")
    print(f"SESSION_SECRET={secrets.token_urlsafe(32)}")
    print(f"CSRF_SECRET={secrets.token_urlsafe(32)}")
    print(f"TOKEN_ENCRYPTION_KEY={Fernet.generate_key().decode('ascii')}")
    print("")
    for env_prefix in ("GATEWAY", "AUTH_SERVICE", "SCANNER_WORKER", "AI_SERVICE", "REPORT_SERVICE"):
        priv, pub = gen_ed25519_b64()
        print(f"{env_prefix}_PRIVATE_KEY={priv}")
        print(f"{env_prefix}_PUBLIC_KEY={pub}")


if __name__ == "__main__":
    main()
