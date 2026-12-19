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

    async def exchange_code(
        self,
        client_id: str,
        client_secret: str,
        code: str,
        redirect_uri: str,
        code_verifier: str | None = None,
    ) -> dict:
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


def test_test_mode_blocked_in_production_and_scope_restricted():
    auth_priv, _ = generate_ed25519_keypair_b64()
    _, gw_pub = generate_ed25519_keypair_b64()
    _, sc_pub = generate_ed25519_keypair_b64()
    _, rp_pub = generate_ed25519_keypair_b64()
    fernet = Fernet.generate_key().decode("ascii")

    base_kwargs = dict(
        session_secret="prod-session-secret-32chars-minimum!",
        csrf_secret="prod-csrf-secret-32chars-minimum-ok!",
        token_encryption_key=fernet,
        service_private_key=auth_priv,
        gateway_public_key=gw_pub,
        scanner_worker_public_key=sc_pub,
        report_service_public_key=rp_pub,
    )

    for prod_override in (
        {"environment": "production"},
        {"app_env": "production"},
        {"node_env": "production"},
        {"cookie_secure": True},
    ):
        with pytest.raises(ValueError, match="TEST_MODE"):
            Settings(**base_kwargs, test_mode=True, **prod_override)

    with pytest.raises(ValueError, match="read:user"):
        Settings(**base_kwargs, github_oauth_scopes="repo read:user")


def test_oauth_http_mock_pkce_state_expiry_revocation_redaction_and_permissions(tmp_path, caplog):
    import hashlib
    import base64
    from urllib.parse import parse_qs, urlparse
    import httpx
    from sqlalchemy import update
    from datetime import datetime, timedelta, timezone
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from app.models import Session as DbSession

    async def _run():
        secret_gh_token = "gho_NEVER_LEAK_ME_9876543210abcdef"
        captured: dict = {"perms": {"admin": True, "push": False, "pull": True}, "private": False, "status": 200}

        def github_handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/login/oauth/access_token":
                body_params = parse_qs(request.content.decode("utf-8"))
                captured["exchange_form"] = {k: v[0] for k, v in body_params.items()}
                if captured["exchange_form"].get("code") == ["denied"][0]:
                    return httpx.Response(200, json={"error": "access_denied", "error_description": "User denied"})
                return httpx.Response(200, json={"access_token": secret_gh_token, "scope": "read:user"})
            if path == "/user":
                return httpx.Response(
                    200,
                    json={"id": 8888, "login": "alice-gh", "avatar_url": "https://avatars.githubusercontent.com/u/8888"},
                )
            if path == "/user/repos":
                if captured.get("token_revoked"):
                    return httpx.Response(401, json={"message": "Bad credentials"})
                return httpx.Response(
                    200,
                    json=[
                        {"full_name": "alice-gh/pub-repo", "name": "pub-repo", "html_url": "https://github.com/alice-gh/pub-repo", "private": False, "size": 50},
                        {"full_name": "alice-gh/priv-repo", "name": "priv-repo", "html_url": "https://github.com/alice-gh/priv-repo", "private": True, "size": 50},
                    ],
                )
            if path == "/repos/alice-gh/demo":
                if captured.get("rate_limited"):
                    return httpx.Response(403, headers={"X-RateLimit-Remaining": "0"}, json={"message": "rate limit"})
                if captured.get("downtime"):
                    return httpx.Response(503, json={"message": "Service unavailable"})
                if captured.get("token_revoked"):
                    return httpx.Response(401, json={"message": "Bad credentials"})
                return httpx.Response(
                    200,
                    json={
                        "full_name": "alice-gh/demo",
                        "html_url": "https://github.com/alice-gh/demo",
                        "default_branch": "main",
                        "size": 100,
                        "private": captured["private"],
                        "permissions": captured["perms"],
                        "language": "Python",
                    },
                )
            if path == "/repos/alice-gh/demo/commits/main":
                return httpx.Response(200, text="sha-abc123")
            return httpx.Response(404, json={"message": "Not Found"})

        gh_client = GitHubClient(transport=httpx.MockTransport(github_handler))
        auth_priv, _ = generate_ed25519_keypair_b64()
        gw_priv, gw_pub = generate_ed25519_keypair_b64()
        _, sc_pub = generate_ed25519_keypair_b64()
        _, rp_pub = generate_ed25519_keypair_b64()

        db_file = tmp_path / "oauth_http_test.db"
        db_url = f"sqlite+aiosqlite:///{db_file}"
        settings = Settings(
            database_url=db_url,
            redis_url="memory://",
            github_client_id="gh-client-id",
            github_client_secret="gh-client-secret",
            session_secret="prod-session-secret-32chars-minimum!",
            csrf_secret="prod-csrf-secret-32chars-minimum-ok!",
            token_encryption_key=Fernet.generate_key().decode("ascii"),
            service_private_key=auth_priv,
            gateway_public_key=gw_pub,
            scanner_worker_public_key=sc_pub,
            report_service_public_key=rp_pub,
        )
        app = create_app(settings_override=settings, github_client_override=gh_client)

        async with app.router.lifespan_context(app):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                # 1. Authorize URL has read:user only, random state, and PKCE S256 challenge
                r_login = await client.post(
                    "/internal/oauth/login",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                )
                assert r_login.status_code == 200
                auth_url = r_login.json()["authorize_url"]
                state = r_login.json()["state"]
                q = parse_qs(urlparse(auth_url).query)
                assert q["scope"] == ["read:user"]
                assert q["state"] == [state]
                assert q["code_challenge_method"] == ["S256"]
                challenge = q["code_challenge"][0]

                # 2. Wrong state rejected
                r_wrong = await client.post(
                    "/internal/oauth/callback",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"code": "good-code", "state": "wrong-state-value-123456"},
                )
                assert r_wrong.status_code == 400

                # 3. Valid callback sends matching PKCE code_verifier and NEVER returns GitHub token
                r_cb = await client.post(
                    "/internal/oauth/callback",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"code": "good-code", "state": state},
                )
                assert r_cb.status_code == 200
                assert secret_gh_token not in r_cb.text
                verifier = captured["exchange_form"]["code_verifier"]
                expected_challenge = (
                    base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
                    .rstrip(b"=")
                    .decode("ascii")
                )
                assert challenge == expected_challenge
                cb_data = r_cb.json()
                user_id = cb_data["user"]["user_id"]
                session_tok = cb_data["session_token"]

                # 4. Owned repos filters out private repos
                r_owned = await client.get(
                    "/internal/repos/owned",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    params={"user_id": user_id},
                )
                assert r_owned.status_code == 200
                assert [r["full_name"] for r in r_owned.json()["repos"]] == ["alice-gh/pub-repo"]
                assert secret_gh_token not in r_owned.text

                # 5. Permissions mapping: admin -> True, push -> True, pull-only -> False
                for perms, expected in (
                    ({"admin": True, "push": False, "pull": True}, True),
                    ({"admin": False, "push": True, "pull": True}, True),
                    ({"admin": False, "push": False, "pull": True}, False),
                    ({}, False),
                ):
                    captured["perms"] = perms
                    r_chk = await client.post(
                        "/internal/repos/check-access",
                        headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                        json={"user_id": user_id, "owner": "alice-gh", "repo": "demo"},
                    )
                    assert r_chk.status_code == 200
                    assert r_chk.json()["has_security_access"] is expected
                    assert secret_gh_token not in r_chk.text

                # 6. Private repo rejected with clear message
                captured["private"] = True
                r_priv = await client.post(
                    "/internal/repos/check-access",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"user_id": user_id, "owner": "alice-gh", "repo": "demo"},
                )
                assert r_priv.status_code == 400
                assert "private" in r_priv.json()["detail"].lower()
                captured["private"] = False

                # 7. Rate limit & downtime return friendly errors
                captured["rate_limited"] = True
                r_rl = await client.post(
                    "/internal/repos/check-access",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"user_id": user_id, "owner": "alice-gh", "repo": "demo"},
                )
                assert r_rl.status_code == 429
                assert "rate limit" in r_rl.json()["detail"].lower()
                captured["rate_limited"] = False

                captured["downtime"] = True
                r_dt = await client.post(
                    "/internal/repos/check-access",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"user_id": user_id, "owner": "alice-gh", "repo": "demo"},
                )
                assert r_dt.status_code == 502
                captured["downtime"] = False

                # 8. Revoked GitHub token returns 401 and clears sessions
                captured["token_revoked"] = True
                r_rev = await client.get(
                    "/internal/repos/owned",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    params={"user_id": user_id},
                )
                assert r_rev.status_code == 401
                assert "sign in again" in r_rev.json()["detail"].lower()
                r_after_rev = await client.post(
                    "/internal/sessions/verify",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"session_token": session_tok},
                )
                assert r_after_rev.status_code == 401
                captured["token_revoked"] = False

                # 9. Expired session rejected with 401
                r_login2 = await client.post(
                    "/internal/oauth/login",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                )
                r_cb2 = await client.post(
                    "/internal/oauth/callback",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"code": "good-code-2", "state": r_login2.json()["state"]},
                )
                sess2 = r_cb2.json()["session_token"]
                engine = create_async_engine(db_url)
                async_sess = async_sessionmaker(engine)
                async with async_sess() as db:
                    await db.execute(update(DbSession).values(expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)))
                    await db.commit()
                await engine.dispose()
                r_exp = await client.post(
                    "/internal/sessions/verify",
                    headers={"X-Service-Token": create_service_token("gateway", "auth-service", gw_priv)},
                    json={"session_token": sess2},
                )
                assert r_exp.status_code == 401

        assert secret_gh_token not in caplog.text

    asyncio.run(_run())
