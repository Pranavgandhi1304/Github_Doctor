"""Tests for auth-service: encryption, Ed25519 service auth, jti replay check, startup validation, and repo access."""

import asyncio
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient
import pytest

from app.config import Settings
from app.crypto import TokenCipher, redact_text
from app.github_client import GitHubClient
from app.main import create_app
from app.service_auth import create_service_token, generate_ed25519_keypair_b64


class FakeGitHubClient(GitHubClient):
    def __init__(self, admin: bool = True, push: bool = False):
        super().__init__()
        self.admin = admin
        self.push = push

    async def exchange_code(self, client_id: str, client_secret: str, code: str, redirect_uri: str) -> dict:
        return {"access_token": "gho_fake_test_token_123456789", "scope": "read:user"}

    async def get_authenticated_user(self, access_token: str) -> dict:
        return {"id": 4242, "login": "student-dev", "avatar_url": "https://avatars.githubusercontent.com/u/4242"}

    async def get_repo_details_and_permissions(self, owner: str, repo: str, access_token: str | None = None) -> dict:
        return {
            "full_name": f"{owner}/{repo}",
            "html_url": f"https://github.com/{owner}/{repo}",
            "default_branch": "main",
            "commit_sha": "abc123def456",
            "size_kb": 120,
            "private": False,
            "has_security_access": self.admin or self.push,
            "language": "Python",
        }


def test_startup_secret_and_fernet_validation():
    auth_priv, _ = generate_ed25519_keypair_b64()
    _, gw_pub = generate_ed25519_keypair_b64()
    _, sc_pub = generate_ed25519_keypair_b64()
    _, rp_pub = generate_ed25519_keypair_b64()
    valid_fernet = Fernet.generate_key().decode("ascii")

    # Placeholder / short secrets must fail validation
    with pytest.raises(ValueError):
        Settings(
            session_secret="short",
            csrf_secret="a" * 32,
            token_encryption_key=valid_fernet,
            service_private_key=auth_priv,
            gateway_public_key=gw_pub,
            scanner_worker_public_key=sc_pub,
            report_service_public_key=rp_pub,
        )

    # Invalid Fernet key must fail validation
    with pytest.raises(ValueError):
        Settings(
            session_secret="x" * 36,
            csrf_secret="y" * 36,
            token_encryption_key="not-a-valid-fernet-key",
            service_private_key=auth_priv,
            gateway_public_key=gw_pub,
            scanner_worker_public_key=sc_pub,
            report_service_public_key=rp_pub,
        )


def test_token_encryption_and_log_redaction():
    fernet_key = Fernet.generate_key().decode("ascii")
    cipher = TokenCipher(fernet_key)
    raw = "gho_superSecretTokenValue987654"
    enc = cipher.encrypt(raw)
    assert raw not in enc
    assert cipher.decrypt(enc) == raw
    assert "[REDACTED]" in redact_text(f"Authorization: Bearer {raw}")
    assert raw not in redact_text(f"token={raw}")


def test_oauth_flow_ed25519_issuer_and_jti_replay(tmp_path):
    async def _run():
        auth_priv, _ = generate_ed25519_keypair_b64()
        gw_priv, gw_pub = generate_ed25519_keypair_b64()
        sc_priv, sc_pub = generate_ed25519_keypair_b64()
        _, rp_pub = generate_ed25519_keypair_b64()

        db_file = tmp_path / "auth_test.db"
        settings = Settings(
            database_url=f"sqlite+aiosqlite:///{db_file}",
            redis_url="memory://",
            github_client_id="cid",
            github_client_secret="csec",
            session_secret="prod-session-secret-32chars-minimum!",
            csrf_secret="prod-csrf-secret-32chars-minimum-ok!",
            token_encryption_key=Fernet.generate_key().decode("ascii"),
            service_private_key=auth_priv,
            gateway_public_key=gw_pub,
            scanner_worker_public_key=sc_pub,
            report_service_public_key=rp_pub,
        )
        app = create_app(settings_override=settings, github_client_override=FakeGitHubClient(admin=False, push=False))

        async with app.router.lifespan_context(app):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                # Unauthenticated internal call must fail
                assert (await client.post("/internal/oauth/login")).status_code == 401

                # Gateway signing while spoofing iss="scanner-worker" must fail signature check
                spoofed = create_service_token("scanner-worker", "auth-service", gw_priv)
                assert (await client.post("/internal/oauth/login", headers={"X-Service-Token": spoofed})).status_code == 401

                # Valid token works once, then replay of the same jti is rejected
                gw_tok = create_service_token("gateway", "auth-service", gw_priv)
                r_login = await client.post("/internal/oauth/login", headers={"X-Service-Token": gw_tok})
                assert r_login.status_code == 200
                state = r_login.json()["state"]

                r_replay_jti = await client.post("/internal/oauth/login", headers={"X-Service-Token": gw_tok})
                assert r_replay_jti.status_code == 401

                # Callback with fresh token
                r_cb = await client.post(
                    "/internal/oauth/callback",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"code": "code123", "state": state},
                )
                assert r_cb.status_code == 200
                cb_data = r_cb.json()
                session_token = cb_data["session_token"]
                user_id = cb_data["user"]["user_id"]

                # Replay same OAuth state must fail
                r_replay_state = await client.post(
                    "/internal/oauth/callback",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"code": "code123", "state": state},
                )
                assert r_replay_state.status_code == 400

                # Verify session
                r_ver = await client.post(
                    "/internal/sessions/verify",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"session_token": session_token},
                )
                assert r_ver.status_code == 200
                assert r_ver.json()["github_user_id"] == 4242

                # Access check returns has_security_access=False for non-admin/non-push
                r_acc = await client.post(
                    "/internal/repos/check-access",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"user_id": user_id, "owner": "octocat", "repo": "hello-world"},
                )
                assert r_acc.status_code == 200
                assert r_acc.json()["has_security_access"] is False

                # Gateway cannot request clone token; only scanner-worker can
                r_clone_denied = await client.post(
                    "/internal/repos/clone-token",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"user_id": user_id},
                )
                assert r_clone_denied.status_code == 403

                r_clone_ok = await client.post(
                    "/internal/repos/clone-token",
                    headers={"X-Service-Token": create_service_token("scanner-worker", "auth-service", sc_priv)},
                    json={"user_id": user_id},
                )
                assert r_clone_ok.status_code == 200
                assert r_clone_ok.json()["github_token"] == "gho_fake_test_token_123456789"

    asyncio.run(_run())
