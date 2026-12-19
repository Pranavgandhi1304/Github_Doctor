"""Background scan job processor for scanner-worker."""

import asyncio
import json
import logging
from pathlib import Path
from typing import Any
import httpx

from app.config import Settings
from app.git_ops import cleanup_clone_dir, shallow_clone_repo, validate_github_repo_url
from app.merger import merge_and_redact_findings
from app.scanners import run_gitleaks, run_osv_scanner, run_semgrep
from app.service_auth import create_service_token

logger = logging.getLogger("scanner-worker")


async def _post_internal(
    url: str,
    audience: str,
    private_key: str,
    payload: dict[str, Any],
    timeout: float = 15.0,
) -> dict[str, Any]:
    token = create_service_token("scanner-worker", audience, private_key)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        resp = await client.post(url, json=payload, headers={"X-Service-Token": token})
        resp.raise_for_status()
        return resp.json()


async def process_scan_job(job: dict[str, Any], settings: Settings) -> None:
    scan_id = job["scan_id"]
    user_id = job["user_id"]
    repo_url = job["repo_url"]
    repo_full_name = job["repo_full_name"]

    async def set_status(status: str, error_message: str | None = None, commit_sha: str | None = None) -> None:
        await _post_internal(
            f"{settings.report_service_url}/internal/scans/{scan_id}/status",
            audience="report-service",
            private_key=settings.service_private_key,
            payload={
                "status": status,
                "error_message": error_message,
                "commit_sha": commit_sha,
            },
        )

    clone_parent: Path | None = None
    try:
        _, _, canonical_url = validate_github_repo_url(repo_url)
        await set_status("cloning")

        gh_token: str | None = None
        try:
            tok_resp = await _post_internal(
                f"{settings.auth_service_url}/internal/repos/clone-token",
                audience="auth-service",
                private_key=settings.service_private_key,
                payload={"user_id": user_id},
            )
            gh_token = tok_resp.get("github_token")
        except Exception:
            gh_token = None

        clone_parent, commit_sha, _stats = await asyncio.to_thread(
            shallow_clone_repo,
            canonical_url,
            gh_token,
            min(60, settings.scan_timeout_seconds),
            settings.max_repo_size_mb,
            settings.max_file_count,
        )

        # Locate the actual repo directory inside clone_parent
        subdirs = [p for p in clone_parent.iterdir() if p.is_dir()]
        repo_dir = subdirs[0] if subdirs else clone_parent

        await set_status("scanning", commit_sha=commit_sha)

        rules_dir = Path(settings.rules_dir)
        gitleaks_cfg = Path(settings.gitleaks_config)
        osv_db_dir = Path(settings.osv_db_dir) if settings.osv_db_dir else (rules_dir / "osv")

        async def _run_osv_with_status() -> tuple[str, str | None, list[dict[str, Any]]]:
            try:
                res = await asyncio.to_thread(
                    run_osv_scanner,
                    repo_dir,
                    60,
                    osv_db_dir,
                    settings.osv_db_max_age_days,
                )
                return "ok", None, res
            except Exception as exc:
                logger.error("Dependency scan (OSV-Scanner) failed for scan %s: %s", scan_id, exc)
                return "unavailable", str(exc)[:400], []

        semgrep_task = asyncio.to_thread(run_semgrep, repo_dir, rules_dir, settings.scan_timeout_seconds)
        gitleaks_task = asyncio.to_thread(run_gitleaks, repo_dir, gitleaks_cfg, 60)

        sem_res, git_res, (dependency_scan_status, dependency_scan_error, osv_res) = await asyncio.gather(
            semgrep_task,
            gitleaks_task,
            _run_osv_with_status(),
        )

        merged_findings = merge_and_redact_findings(sem_res + git_res + osv_res)

        await set_status("analysing", commit_sha=commit_sha)

        saved = await _post_internal(
            f"{settings.report_service_url}/internal/scans/{scan_id}/findings",
            audience="report-service",
            private_key=settings.service_private_key,
            payload={
                "commit_sha": commit_sha,
                "rules_version": settings.rules_version,
                "findings": merged_findings,
                "dependency_scan_status": dependency_scan_status,
                "dependency_scan_error": dependency_scan_error,
            },
            timeout=30.0,
        )
        saved_findings = saved.get("findings", [])

        # Enqueue findings for AI verification (serious findings prioritized)
        if saved_findings:
            try:
                await _post_internal(
                    f"{settings.ai_service_url}/internal/analyze-scan",
                    audience="ai-service",
                    private_key=settings.service_private_key,
                    payload={
                        "scan_id": scan_id,
                        "repo_full_name": repo_full_name,
                        "findings": saved_findings,
                    },
                    timeout=30.0,
                )
            except Exception as exc:
                logger.warning("AI service enqueue failed for scan %s: %s", scan_id, exc)
                await set_status("done", commit_sha=commit_sha)
        else:
            await set_status("done", commit_sha=commit_sha)

    except Exception as exc:
        logger.error("Scan %s failed: %s", scan_id, exc)
        try:
            await set_status("failed", error_message=str(exc)[:400])
        except Exception:
            pass
    finally:
        cleanup_clone_dir(clone_parent)


async def queue_consumer_loop(redis_client: Any, settings: Settings) -> None:
    """Poll Redis list `codedoctor:scan_jobs` and execute jobs sequentially inside worker."""
    while True:
        try:
            item = await redis_client.brpop("codedoctor:scan_jobs", timeout=2)
            if item:
                _, raw_payload = item
                job = json.loads(raw_payload)
                await process_scan_job(job, settings)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.error("Queue consumer error: %s", exc)
            await asyncio.sleep(1)
