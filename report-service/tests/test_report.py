"""Tests for report-service: access control, security filtering, Ed25519 + jti replay, caching, and feedback."""

import asyncio
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.main import create_app
from app.service_auth import create_service_token, generate_ed25519_keypair_b64


def test_access_control_and_security_finding_filtering(tmp_path):
    async def _run():
        rp_priv, _ = generate_ed25519_keypair_b64()
        gw_priv, gw_pub = generate_ed25519_keypair_b64()
        wk_priv, wk_pub = generate_ed25519_keypair_b64()
        _, ai_pub = generate_ed25519_keypair_b64()

        db_file = tmp_path / "report_test.db"
        settings = Settings(
            database_url=f"sqlite+aiosqlite:///{db_file}",
            redis_url="memory://",
            service_private_key=rp_priv,
            gateway_public_key=gw_pub,
            scanner_worker_public_key=wk_pub,
            ai_service_public_key=ai_pub,
        )
        app = create_app(settings_override=settings)

        async with app.router.lifespan_context(app):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                # Replaying the same token (jti) must fail
                one_tok = create_service_token("gateway", "report-service", gw_priv)
                r_create = await client.post(
                    "/internal/scans",
                    headers={"X-Service-Token": one_tok},
                    json={
                        "scan_id": "scan-no-sec",
                        "user_id": "user-a",
                        "github_user_id": 101,
                        "repo_full_name": "other/public-repo",
                        "repo_url": "https://github.com/other/public-repo",
                        "commit_sha": "sha111",
                        "has_security_access": False,
                    },
                )
                assert r_create.status_code == 200

                r_replay = await client.post(
                    "/internal/scans",
                    headers={"X-Service-Token": one_tok},
                    json={
                        "scan_id": "scan-replay",
                        "user_id": "user-a",
                        "github_user_id": 101,
                        "repo_full_name": "other/public-repo",
                        "repo_url": "https://github.com/other/public-repo",
                    },
                )
                assert r_replay.status_code == 401

                # Worker saves 1 security finding and 1 quality finding
                r_save = await client.post(
                    "/internal/scans/scan-no-sec/findings",
                    headers={"X-Service-Token": create_service_token("scanner-worker", "report-service", wk_priv)},
                    json={
                        "commit_sha": "sha111",
                        "rules_version": "v1",
                        "findings": [
                            {
                                "fingerprint": "fp-sec",
                                "scanners": ["semgrep"],
                                "category": "sql_injection",
                                "is_security": True,
                                "rule_id": "python.sqli",
                                "severity": "critical",
                                "file_path": "app.py",
                                "start_line": 5,
                                "end_line": 5,
                                "snippet": "cur.execute(f'SELECT {x}')",
                                "title": "SQL Injection Risk",
                                "scanner_message": "Dynamic SQL",
                            },
                            {
                                "fingerprint": "fp-qual",
                                "scanners": ["semgrep"],
                                "category": "logic_bug",
                                "is_security": False,
                                "rule_id": "python.mutable-default",
                                "severity": "low",
                                "file_path": "utils.py",
                                "start_line": 2,
                                "end_line": 2,
                                "snippet": "def f(a=[]):",
                                "title": "Code Quality / Logic Bug",
                                "scanner_message": "Mutable default arg",
                            },
                        ],
                    },
                )
                assert r_save.status_code == 200

                await client.post(
                    "/internal/scans/scan-no-sec/status",
                    headers={"X-Service-Token": create_service_token("scanner-worker", "report-service", wk_priv)},
                    json={"status": "done"},
                )

                # User A fetches report: only non-security finding is returned
                r_rep = await client.get(
                    "/internal/scans/scan-no-sec",
                    headers={"X-Service-Token": create_service_token("gateway", "report-service", gw_priv)},
                    params={"user_id": "user-a"},
                )
                assert r_rep.status_code == 200
                data = r_rep.json()
                assert len(data["findings"]) == 1
                assert data["findings"][0]["category"] == "logic_bug"
                assert data["security_findings_redacted_count"] == 1
                assert "completely safe" in data["disclaimer"].lower()

                # User B cannot view User A's report
                r_other = await client.get(
                    "/internal/scans/scan-no-sec",
                    headers={"X-Service-Token": create_service_token("gateway", "report-service", gw_priv)},
                    params={"user_id": "user-b"},
                )
                assert r_other.status_code == 403

                # User B with admin/push access gets cache hit and sees security finding
                r_cached = await client.post(
                    "/internal/scans",
                    headers={"X-Service-Token": create_service_token("gateway", "report-service", gw_priv)},
                    json={
                        "scan_id": "scan-admin-cached",
                        "user_id": "user-b",
                        "github_user_id": 202,
                        "repo_full_name": "other/public-repo",
                        "repo_url": "https://github.com/other/public-repo",
                        "commit_sha": "sha111",
                        "has_security_access": True,
                    },
                )
                assert r_cached.status_code == 200
                assert r_cached.json()["cached"] is True

                r_rep_b = await client.get(
                    "/internal/scans/scan-admin-cached",
                    headers={"X-Service-Token": create_service_token("gateway", "report-service", gw_priv)},
                    params={"user_id": "user-b"},
                )
                assert r_rep_b.status_code == 200
                assert len(r_rep_b.json()["findings"]) == 2
                assert r_rep_b.json()["security_findings_redacted_count"] == 0

                f_id = r_rep_b.json()["findings"][0]["id"]
                r_fb = await client.post(
                    f"/internal/scans/scan-admin-cached/findings/{f_id}/feedback",
                    headers={"X-Service-Token": create_service_token("gateway", "report-service", gw_priv)},
                    json={"user_id": "user-b", "not_a_bug": True, "reason": "false positive"},
                )
                assert r_fb.status_code == 200
                assert r_fb.json()["not_a_bug"] is True

                r_rc = await client.post(
                    f"/internal/scans/scan-admin-cached/findings/{f_id}/recheck-record",
                    headers={"X-Service-Token": create_service_token("gateway", "report-service", gw_priv)},
                    json={"user_id": "user-b", "still_detected": False},
                )
                assert r_rc.status_code == 200
                assert r_rc.json()["recheck_count"] == 1

                r_guide = await client.get(
                    "/internal/guides/leaked-key",
                    headers={"X-Service-Token": create_service_token("gateway", "report-service", gw_priv)},
                )
                assert r_guide.status_code == 200
                assert len(r_guide.json()["steps"]) == 4

                # Degraded scan (dependency scan unavailable) surfaces notice and is NOT cached
                r_dep_create = await client.post(
                    "/internal/scans",
                    headers={"X-Service-Token": create_service_token("gateway", "report-service", gw_priv)},
                    json={
                        "scan_id": "scan-dep-down",
                        "user_id": "user-a",
                        "github_user_id": 101,
                        "repo_full_name": "other/dep-repo",
                        "repo_url": "https://github.com/other/dep-repo",
                        "commit_sha": "sha222",
                        "has_security_access": True,
                    },
                )
                assert r_dep_create.status_code == 200

                r_dep_save = await client.post(
                    "/internal/scans/scan-dep-down/findings",
                    headers={"X-Service-Token": create_service_token("scanner-worker", "report-service", wk_priv)},
                    json={
                        "commit_sha": "sha222",
                        "rules_version": "v1",
                        "findings": [],
                        "dependency_scan_status": "unavailable",
                        "dependency_scan_error": "OSV offline database is missing",
                    },
                )
                assert r_dep_save.status_code == 200

                await client.post(
                    "/internal/scans/scan-dep-down/status",
                    headers={"X-Service-Token": create_service_token("scanner-worker", "report-service", wk_priv)},
                    json={"status": "done"},
                )

                r_dep_rep = await client.get(
                    "/internal/scans/scan-dep-down",
                    headers={"X-Service-Token": create_service_token("gateway", "report-service", gw_priv)},
                    params={"user_id": "user-a"},
                )
                assert r_dep_rep.status_code == 200
                assert "dependency scan unavailable" in (r_dep_rep.json()["dependency_scan_notice"] or "").lower()

                r_dep_retry = await client.post(
                    "/internal/scans",
                    headers={"X-Service-Token": create_service_token("gateway", "report-service", gw_priv)},
                    json={
                        "scan_id": "scan-dep-retry",
                        "user_id": "user-a",
                        "github_user_id": 101,
                        "repo_full_name": "other/dep-repo",
                        "repo_url": "https://github.com/other/dep-repo",
                        "commit_sha": "sha222",
                        "has_security_access": True,
                    },
                )
                assert r_dep_retry.status_code == 200
                assert r_dep_retry.json()["cached"] is False

    asyncio.run(_run())
