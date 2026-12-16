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
