"""Tests for gateway: input validation, rolling 5-hour scan/recheck limits, parallel race protection, and cache refund."""

import asyncio
from fastapi import HTTPException
import httpx
import pytest

from app.config import Settings
from app.main import create_app
from app.rate_limit import QuotaManager
from app.service_auth import generate_ed25519_keypair_b64
from app.validation import parse_and_validate_github_url


def test_gateway_github_url_validation():
    owner, repo, canonical = parse_and_validate_github_url("https://github.com/octocat/Spoon-Knife")
    assert (owner, repo, canonical) == ("octocat", "Spoon-Knife", "https://github.com/octocat/Spoon-Knife")

    for bad in [
        "http://github.com/octocat/repo",
        "https://evil.com/octocat/repo",
        "https://169.254.169.254/latest/meta-data",
        "https://github.com/octocat/repo?token=123",
        "https://user@github.com/octocat/repo",
        "https://github.com/octocat/repo/extra/path",
    ]:
        with pytest.raises(HTTPException):
            parse_and_validate_github_url(bad)


def test_atomic_scan_limit_and_rolling_window():
    async def _run():
        qm = QuotaManager(redis_client=None, scan_limit=5, scan_window_seconds=18000, recheck_limit=20)
        base_ms = 1_700_000_000_000

        # Parallel requests must never exceed 5
        results = await asyncio.gather(
            *[qm.reserve_scan_slot(999, f"scan-{i}", now_ms_override=base_ms) for i in range(8)]
        )
        allowed_count = sum(1 for ok, _ in results if ok)
        assert allowed_count == 5

        summary = await qm.get_quota_summary(999, now_ms_override=base_ms)
        assert summary["scans"]["remaining"] == 0
        assert summary["scans"]["next_slot_at"] is not None

        # Failed scan release frees a slot
        await qm.release_scan_slot(999, "scan-0")
        ok_after_release, info = await qm.reserve_scan_slot(999, "scan-new", now_ms_override=base_ms + 1000)
        assert ok_after_release is True
        assert info["remaining"] == 0

        # After 5 hours + 1 second, older slots expire
        later_ms = base_ms + (18000 * 1000) + 2000
        summary_later = await qm.get_quota_summary(999, now_ms_override=later_ms)
        assert summary_later["scans"]["remaining"] == 5

        # Separate re-check limit = 20 per 5h
        rechecks = await asyncio.gather(
            *[qm.reserve_recheck_slot(999, f"rc-{i}", now_ms_override=base_ms) for i in range(23)]
        )
        assert sum(1 for ok, _ in rechecks if ok) == 20

    asyncio.run(_run())


def test_gateway_csrf_and_cache_does_not_consume_quota():
    async def _run():
        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/internal/sessions/verify":
                return httpx.Response(
                    200,
                    json={
                        "user_id": "u1",
                        "github_user_id": 777,
                        "username": "alice",
                        "csrf_token": "csrf-secret-xyz",
                    },
                )
            if path == "/internal/repos/check-access":
                return httpx.Response(
                    200,
                    json={
                        "full_name": "alice/demo",
                        "commit_sha": "deadbeef",
                        "size_kb": 100,
                        "has_security_access": True,
                    },
                )
            if path == "/internal/scans":
                return httpx.Response(
                    200,
                    json={"scan": {"id": "s1", "status": "done"}, "cached": True},
                )
            return httpx.Response(404)

        transport = httpx.MockTransport(handler)
        mock_client = httpx.AsyncClient(transport=transport)
        gw_priv, _ = generate_ed25519_keypair_b64()
        settings = Settings(redis_url="memory://", service_private_key=gw_priv)
        app = create_app(settings_override=settings, http_client_override=mock_client)

        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                client.cookies.set("cd_session", "valid-session-token-123456")

                # Missing CSRF must fail with 403
                r_no_csrf = await client.post("/api/scans", json={"repo_url": "https://github.com/alice/demo"})
                assert r_no_csrf.status_code == 403

                # Valid CSRF + cached scan hit -> quota remains 5 of 5
                r_ok = await client.post(
                    "/api/scans",
                    headers={"X-CSRF-Token": "csrf-secret-xyz"},
                    json={"repo_url": "https://github.com/alice/demo"},
                )
                assert r_ok.status_code == 200
                data = r_ok.json()
                assert data["cached"] is True
                assert data["quota"]["scans"]["remaining"] == 5

        await mock_client.aclose()

    asyncio.run(_run())


def test_gateway_oauth_state_cookie_and_live_permission_recheck():
    async def _run():
        state_holder = {"live_access": True}

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/internal/oauth/login":
                return httpx.Response(200, json={"authorize_url": "https://github.com/login/oauth/authorize?scope=read%3Auser", "state": "state-1234567890abcdef"})
            if path == "/internal/oauth/callback":
                return httpx.Response(
                    200,
                    json={
                        "session_token": "sess-token-1234567890",
                        "csrf_token": "csrf-123",
                        "expires_in": 3600,
                        "user": {"user_id": "u1", "github_user_id": 10, "username": "alice", "scopes": "read:user"},
                    },
                )
            if path == "/internal/sessions/verify":
                return httpx.Response(
                    200,
                    json={"user_id": "u1", "github_user_id": 10, "username": "alice", "csrf_token": "csrf-123"},
                )
            if path == "/internal/repos/check-access":
                return httpx.Response(
                    200,
                    json={"full_name": "alice/demo", "private": False, "has_security_access": state_holder["live_access"]},
                )
            if path == "/internal/scans/11111111-1111-1111-1111-111111111111":
                has_sec = request.url.params.get("has_security_access") == "true"
                return httpx.Response(
                    200,
                    json={
                        "scan": {"id": "11111111-1111-1111-1111-111111111111", "repo_url": "https://github.com/alice/demo", "has_security_access": has_sec},
                        "findings": [{"id": "f1"}] if has_sec else [],
                        "security_findings_redacted_count": 0 if has_sec else 1,
                    },
                )
            if path == "/internal/repos/owned":
                return httpx.Response(200, json={"repos": [{"full_name": "alice/my-repo"}]})
            return httpx.Response(404)

        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        gw_priv, _ = generate_ed25519_keypair_b64()
        app = create_app(settings_override=Settings(redis_url="memory://", service_private_key=gw_priv), http_client_override=mock_client)

        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                # Login sets HttpOnly cd_oauth_state cookie
                r_login = await client.get("/api/auth/github/login")
                assert r_login.status_code == 200
                assert "cd_oauth_state=" in r_login.headers.get("set-cookie", "")
                assert "httponly" in r_login.headers.get("set-cookie", "").lower()

                # Callback with mismatched state cookie fails with 400
                r_bad = await client.post(
                    "/api/auth/github/callback",
                    json={"code": "abc", "state": "different-state-123456"},
                )
                assert r_bad.status_code == 400

                # Callback with matching state succeeds
                r_ok = await client.post(
                    "/api/auth/github/callback",
                    json={"code": "abc", "state": "state-1234567890abcdef"},
                )
                assert r_ok.status_code == 200
                assert "cd_session=" in r_ok.headers.get("set-cookie", "")
                assert "session_token" not in r_ok.json()

                # Report view re-checks live permissions: granted -> findings visible
                r_rep_ok = await client.get("/api/scans/11111111-1111-1111-1111-111111111111")
                assert r_rep_ok.status_code == 200
                assert len(r_rep_ok.json()["findings"]) == 1

                # Access revoked on GitHub -> next report view hides security findings
                state_holder["live_access"] = False
                r_rep_rev = await client.get("/api/scans/11111111-1111-1111-1111-111111111111")
                assert r_rep_rev.status_code == 200
                assert r_rep_rev.json()["findings"] == []
                assert r_rep_rev.json()["security_findings_redacted_count"] == 1

                # Profile health rejects someone else's repo
                r_health_denied = await client.post(
                    "/api/health-reports",
                    headers={"X-CSRF-Token": "csrf-123"},
                    json={"repo_urls": ["https://github.com/bob/other-repo"]},
                )
                assert r_health_denied.status_code == 403

        await mock_client.aclose()

    asyncio.run(_run())
