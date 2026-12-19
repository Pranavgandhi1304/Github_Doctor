"""FastAPI entrypoint for report-service."""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, status
import httpx
from pydantic import BaseModel, Field
import redis.asyncio as aioredis
from sqlalchemy import desc, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from app.access import assert_scan_owner, compute_summary_counts, filter_findings_for_user
from app.config import Settings, get_settings
from app.guides import LEAKED_KEY_GUIDE, get_proof_of_bug
from app.models import Base, Finding, ProfileHealthReport, Scan
from app.redaction import redact_text
from app.service_auth import InMemoryReplayStore, create_service_token, make_service_dependency

SAFETY_DISCLAIMER = (
    "Code Doctor combines static scanners and AI explanations to help you learn and fix bugs, "
    "but no automated scan can guarantee any code is completely safe."
)


class InMemoryQuotaReleaser(InMemoryReplayStore):
    async def zrem(self, _key: str, _member: str) -> int:
        return 0

    async def aclose(self) -> None:
        return None


def _serialize_finding(f: Finding, include_fix: bool = True) -> dict[str, Any]:
    proof = get_proof_of_bug(f.category)
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "fingerprint": f.fingerprint,
        "scanners": f.scanners or [],
        "category": f.category,
        "is_security": f.is_security,
        "rule_id": f.rule_id,
        "severity": f.ai_severity or f.severity,
        "scanner_severity": f.severity,
        "file_path": f.file_path,
        "start_line": f.start_line,
        "end_line": f.end_line,
        "snippet": f.snippet,
        "redacted_secret_preview": f.redacted_secret_preview,
        "cwe": f.cwe,
        "title": f.title,
        "scanner_message": f.scanner_message,
        "ai_status": f.ai_status,
        "is_real_bug": f.is_real_bug,
        "confidence": f.confidence,
        "explanation": f.explanation or f.scanner_message,
        "impact": f.impact,
        "hint": f.hint,
        "suggested_fix": f.suggested_fix if include_fix else None,
        "not_a_bug": f.not_a_bug,
        "not_a_bug_reason": f.not_a_bug_reason,
        "recheck_count": f.recheck_count,
        "last_recheck_still_detected": f.last_recheck_still_detected,
        "proof_of_bug": proof,
        "has_leaked_key_guide": f.category == "hardcoded_secret",
    }


def _serialize_scan(s: Scan) -> dict[str, Any]:
    return {
        "id": s.id,
        "user_id": s.user_id,
        "github_user_id": s.github_user_id,
        "repo_full_name": s.repo_full_name,
        "repo_url": s.repo_url,
        "commit_sha": s.commit_sha,
        "status": s.status,
        "error_message": s.error_message,
        "dependency_scan_status": s.dependency_scan_status,
        "dependency_scan_error": s.dependency_scan_error,
        "has_security_access": s.has_security_access,
        "is_cached_hit": s.is_cached_hit,
        "rules_version": s.rules_version,
        "profile_health_batch_id": s.profile_health_batch_id,
        "summary_counts": s.summary_counts or {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
    }


def create_app(settings_override: Settings | None = None) -> FastAPI:
    settings = settings_override or get_settings()
    engine: AsyncEngine = create_async_engine(settings.database_url, echo=False, future=True)
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    redis_client: Any = (
        InMemoryQuotaReleaser()
        if settings.redis_url.startswith("memory://")
        else aioredis.from_url(settings.redis_url, decode_responses=True)
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            if conn.dialect.name == "postgresql":
                await conn.execute(
                    text("ALTER TABLE scans ADD COLUMN IF NOT EXISTS dependency_scan_status VARCHAR(32) NOT NULL DEFAULT 'ok'")
                )
                await conn.execute(
                    text("ALTER TABLE scans ADD COLUMN IF NOT EXISTS dependency_scan_error TEXT")
                )
        yield
        await redis_client.aclose()
        await engine.dispose()

    app = FastAPI(title="Code Doctor Report Service", lifespan=lifespan)

    require_internal = make_service_dependency(
        expected_audience="report-service",
        issuer_public_keys_getter=settings.issuer_public_keys,
        allowed_issuers={"gateway", "scanner-worker", "ai-service"},
        replay_store_getter=lambda: redis_client,
    )
    require_worker = make_service_dependency(
        expected_audience="report-service",
        issuer_public_keys_getter=settings.issuer_public_keys,
        allowed_issuers={"scanner-worker", "ai-service"},
        replay_store_getter=lambda: redis_client,
    )

    async def get_db():
        async with session_factory() as db:
            yield db

    class CreateScanIn(BaseModel):
        scan_id: str | None = None
        user_id: str
        github_user_id: int
        repo_full_name: str
        repo_url: str
        commit_sha: str | None = None
        has_security_access: bool = False
        force_rescan: bool = False
        profile_health_batch_id: str | None = None

    class UpdateStatusIn(BaseModel):
        status: str
        error_message: str | None = None
        commit_sha: str | None = None

    class SaveFindingsIn(BaseModel):
        commit_sha: str | None = None
        rules_version: str = "v1"
        findings: list[dict[str, Any]]
        dependency_scan_status: str = "ok"
        dependency_scan_error: str | None = None

    class SaveAIResultsIn(BaseModel):
        results: list[dict[str, Any]]

    class FeedbackIn(BaseModel):
        user_id: str
        not_a_bug: bool = True
        reason: str | None = Field(default=None, max_length=500)

    class RecheckUpdateIn(BaseModel):
        user_id: str
        still_detected: bool

    class HealthReportCreateIn(BaseModel):
        user_id: str
        github_user_id: int
        repos: list[dict[str, Any]] = Field(min_length=1, max_length=5)

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "service": "report-service"}

    @app.get("/internal/guides/leaked-key", dependencies=[Depends(require_internal)])
    async def leaked_key_guide() -> dict:
        return LEAKED_KEY_GUIDE

    @app.post("/internal/scans", dependencies=[Depends(require_internal)])
    async def create_or_cache_scan(payload: CreateScanIn, db: AsyncSession = Depends(get_db)) -> dict:
        # Check commit cache unless force_rescan is explicitly requested
        if payload.commit_sha and not payload.force_rescan:
            cached_stmt = (
                select(Scan)
                .where(
                    Scan.repo_full_name == payload.repo_full_name,
                    Scan.commit_sha == payload.commit_sha,
                    Scan.rules_version == settings.rules_version,
                    Scan.status == "done",
                    Scan.dependency_scan_status == "ok",
                )
                .order_by(desc(Scan.completed_at))
                .limit(1)
            )
            cached_scan = (await db.execute(cached_stmt)).scalar_one_or_none()
            if cached_scan is not None:
                cached_findings = (
                    await db.execute(select(Finding).where(Finding.scan_id == cached_scan.id))
                ).scalars().all()

                new_scan = Scan(
                    id=payload.scan_id,
                    user_id=payload.user_id,
                    github_user_id=payload.github_user_id,
                    repo_full_name=payload.repo_full_name,
                    repo_url=payload.repo_url,
                    commit_sha=payload.commit_sha,
                    status="done",
                    has_security_access=payload.has_security_access,
                    is_cached_hit=True,
                    rules_version=settings.rules_version,
                    profile_health_batch_id=payload.profile_health_batch_id,
                    completed_at=datetime.now(timezone.utc),
                )
                db.add(new_scan)
                await db.flush()

                copied_findings: list[Finding] = []
                for cf in cached_findings:
                    nf = Finding(
                        scan_id=new_scan.id,
                        fingerprint=cf.fingerprint,
                        scanners=cf.scanners,
                        category=cf.category,
                        is_security=cf.is_security,
                        rule_id=cf.rule_id,
                        severity=cf.severity,
                        file_path=cf.file_path,
                        start_line=cf.start_line,
                        end_line=cf.end_line,
                        snippet=cf.snippet,
                        redacted_secret_preview=cf.redacted_secret_preview,
                        cwe=cf.cwe,
                        title=cf.title,
                        scanner_message=cf.scanner_message,
                        ai_status=cf.ai_status,
                        is_real_bug=cf.is_real_bug,
                        confidence=cf.confidence,
                        ai_severity=cf.ai_severity,
                        explanation=cf.explanation,
                        impact=cf.impact,
                        hint=cf.hint,
                        suggested_fix=cf.suggested_fix,
                    )
                    db.add(nf)
                    copied_findings.append(nf)

                visible, _ = filter_findings_for_user(new_scan, copied_findings)
                new_scan.summary_counts = compute_summary_counts(visible)
                await db.commit()
                # Cache hit never counts toward scan quota
                await redis_client.zrem(f"scan_quota:{payload.github_user_id}", new_scan.id)
                return {"scan": _serialize_scan(new_scan), "cached": True}

        scan = Scan(
            id=payload.scan_id,
            user_id=payload.user_id,
            github_user_id=payload.github_user_id,
            repo_full_name=payload.repo_full_name,
            repo_url=payload.repo_url,
            commit_sha=payload.commit_sha,
            status="queued",
            has_security_access=payload.has_security_access,
            is_cached_hit=False,
            rules_version=settings.rules_version,
            profile_health_batch_id=payload.profile_health_batch_id,
        )
        db.add(scan)
        await db.commit()
        await db.refresh(scan)
        return {"scan": _serialize_scan(scan), "cached": False}

    @app.post("/internal/scans/{scan_id}/status", dependencies=[Depends(require_worker)])
    async def update_scan_status(
        scan_id: str, payload: UpdateStatusIn, db: AsyncSession = Depends(get_db)
    ) -> dict:
        scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        scan.status = payload.status
        if payload.error_message is not None:
            scan.error_message = redact_text(payload.error_message)
        if payload.commit_sha is not None:
            scan.commit_sha = payload.commit_sha
        if payload.status in ("done", "failed"):
            scan.completed_at = datetime.now(timezone.utc)
        if payload.status == "failed":
            # Failed scans must NOT count toward the user's quota
            await redis_client.zrem(f"scan_quota:{scan.github_user_id}", scan.id)
        await db.commit()
        return {"ok": True, "status": scan.status}

    @app.post("/internal/scans/{scan_id}/findings", dependencies=[Depends(require_worker)])
    async def save_findings(
        scan_id: str, payload: SaveFindingsIn, db: AsyncSession = Depends(get_db)
    ) -> dict:
        scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        if payload.commit_sha:
            scan.commit_sha = payload.commit_sha
        scan.rules_version = payload.rules_version
        scan.dependency_scan_status = (
            payload.dependency_scan_status
            if payload.dependency_scan_status in ("ok", "unavailable")
            else "unavailable"
        )
        scan.dependency_scan_error = redact_text(payload.dependency_scan_error)

        created: list[Finding] = []
        for item in payload.findings:
            f = Finding(
                scan_id=scan.id,
                fingerprint=item["fingerprint"],
                scanners=item.get("scanners", []),
                category=item.get("category", "security"),
                is_security=bool(item.get("is_security", True)),
                rule_id=item.get("rule_id", "unknown"),
                severity=item.get("severity", "medium"),
                file_path=item.get("file_path", "unknown"),
                start_line=int(item.get("start_line", 1)),
                end_line=int(item.get("end_line", 1)),
                snippet=redact_text(item.get("snippet", "")) or "",
                redacted_secret_preview=item.get("redacted_secret_preview"),
                cwe=item.get("cwe"),
                title=item.get("title", "Issue"),
                scanner_message=redact_text(item.get("scanner_message", "")) or "",
            )
            db.add(f)
            created.append(f)

        await db.flush()
        visible, _ = filter_findings_for_user(scan, created)
        scan.summary_counts = compute_summary_counts(visible)
        await db.commit()
        return {
            "count": len(created),
            "findings": [
                {
                    "id": f.id,
                    "file_path": f.file_path,
                    "start_line": f.start_line,
                    "end_line": f.end_line,
                    "category": f.category,
                    "rule_id": f.rule_id,
                    "cwe": f.cwe,
                    "severity": f.severity,
                    "scanner_message": f.scanner_message,
                    "snippet": f.snippet,
                }
                for f in created
            ],
        }

    @app.post("/internal/scans/{scan_id}/ai-results", dependencies=[Depends(require_worker)])
    async def save_ai_results(
        scan_id: str, payload: SaveAIResultsIn, db: AsyncSession = Depends(get_db)
    ) -> dict:
        scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")

        by_id = {r["finding_id"]: r for r in payload.results if r.get("finding_id")}
        findings = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
        for f in findings:
            res = by_id.get(f.id)
            if not res:
                continue
            f.ai_status = res.get("ai_status", "verified")
            f.is_real_bug = res.get("is_real_bug")
            f.confidence = res.get("confidence")
            f.ai_severity = res.get("ai_severity")
            f.explanation = redact_text(res.get("explanation"))
            f.impact = redact_text(res.get("impact"))
            f.hint = redact_text(res.get("hint"))
            f.suggested_fix = redact_text(res.get("suggested_fix"))

        visible, _ = filter_findings_for_user(scan, findings)
        scan.summary_counts = compute_summary_counts(visible)
        scan.status = "done"
        scan.completed_at = datetime.now(timezone.utc)
        await db.commit()
        return {"ok": True}

    @app.get("/internal/scans", dependencies=[Depends(require_internal)])
    async def list_user_scans(user_id: str = Query(...), db: AsyncSession = Depends(get_db)) -> dict:
        stmt = (
            select(Scan)
            .where(Scan.user_id == user_id)
            .order_by(desc(Scan.created_at))
            .limit(50)
        )
        scans = (await db.execute(stmt)).scalars().all()
        return {"scans": [_serialize_scan(s) for s in scans]}

    @app.get("/internal/scans/{scan_id}", dependencies=[Depends(require_internal)])
    async def get_scan_report(
        scan_id: str,
        user_id: str = Query(...),
        has_security_access: bool | None = Query(default=None),
        db: AsyncSession = Depends(get_db),
    ) -> dict:
        scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
        scan = assert_scan_owner(scan, user_id)
        effective_access = scan.has_security_access if has_security_access is None else has_security_access
        all_findings = (
            await db.execute(select(Finding).where(Finding.scan_id == scan.id))
        ).scalars().all()
        if effective_access:
            visible_findings, redacted_count = all_findings, 0
        else:
            visible_findings = [f for f in all_findings if not f.is_security]
            redacted_count = len(all_findings) - len(visible_findings)
        summary = compute_summary_counts(visible_findings)

        return {
            "scan": {
                **_serialize_scan(scan),
                "has_security_access": effective_access,
                "summary_counts": summary,
            },
            "findings": [_serialize_finding(f) for f in visible_findings],
            "security_findings_redacted_count": redacted_count,
            "security_access_notice": (
                None
                if effective_access or redacted_count == 0
                else (
                    f"{redacted_count} security finding(s) hidden. "
                    "Security findings are only visible to repository admins or collaborators with push access."
                )
            ),
            "dependency_scan_notice": (
                None
                if scan.dependency_scan_status != "unavailable"
                else (
                    f"Dependency scan unavailable: {scan.dependency_scan_error}"
                    if scan.dependency_scan_error
                    else "Dependency scan unavailable: OSV-Scanner could not complete offline vulnerability checks."
                )
            ),
            "disclaimer": SAFETY_DISCLAIMER,
        }

    @app.post("/internal/scans/{scan_id}/findings/{finding_id}/feedback", dependencies=[Depends(require_internal)])
    async def mark_not_a_bug(
        scan_id: str,
        finding_id: str,
        payload: FeedbackIn,
        db: AsyncSession = Depends(get_db),
    ) -> dict:
        scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
        scan = assert_scan_owner(scan, payload.user_id)
        finding = (
            await db.execute(
                select(Finding).where(Finding.id == finding_id, Finding.scan_id == scan.id)
            )
        ).scalar_one_or_none()
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        if finding.is_security and not scan.has_security_access:
            raise HTTPException(status_code=403, detail="Access denied")
        finding.not_a_bug = payload.not_a_bug
        finding.not_a_bug_reason = payload.reason
        all_findings = (await db.execute(select(Finding).where(Finding.scan_id == scan.id))).scalars().all()
        visible, _ = filter_findings_for_user(scan, all_findings)
        scan.summary_counts = compute_summary_counts(visible)
        await db.commit()
        return {"ok": True, "finding_id": finding.id, "not_a_bug": finding.not_a_bug}

    @app.post("/internal/scans/{scan_id}/findings/{finding_id}/recheck-record", dependencies=[Depends(require_internal)])
    async def record_recheck_result(
        scan_id: str,
        finding_id: str,
        payload: RecheckUpdateIn,
        db: AsyncSession = Depends(get_db),
    ) -> dict:
        scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
        scan = assert_scan_owner(scan, payload.user_id)
        finding = (
            await db.execute(
                select(Finding).where(Finding.id == finding_id, Finding.scan_id == scan.id)
            )
        ).scalar_one_or_none()
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        finding.recheck_count += 1
        finding.last_recheck_still_detected = payload.still_detected
        await db.commit()
        return {"ok": True, "recheck_count": finding.recheck_count}

    async def _run_health_batch(report_id: str, user_id: str, github_user_id: int, repos: list[dict[str, Any]]) -> None:
        async with session_factory() as db:
            report = (
                await db.execute(select(ProfileHealthReport).where(ProfileHealthReport.id == report_id))
            ).scalar_one_or_none()
            if not report:
                return
            report.status = "running"
            await db.commit()

        completed = 0
        for repo in repos:
            scan_id = repo["scan_id"]
            token = create_service_token("report-service", "scanner-worker", settings.service_private_key)
            try:
                async with httpx.AsyncClient(timeout=20.0, follow_redirects=False) as client:
                    await client.post(
                        f"{settings.scanner_service_url}/internal/scans/enqueue",
                        headers={"X-Service-Token": token},
                        json={
                            "scan_id": scan_id,
                            "user_id": user_id,
                            "github_user_id": github_user_id,
                            "repo_full_name": repo["full_name"],
                            "repo_url": repo["html_url"],
                        },
                    )
                # Poll sequentially until this repo finishes before starting the next
                for _ in range(90):
                    await asyncio.sleep(2)
                    async with session_factory() as db:
                        sc = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
                        if sc and sc.status in ("done", "failed"):
                            break
                completed += 1
                async with session_factory() as db:
                    rep = (
                        await db.execute(select(ProfileHealthReport).where(ProfileHealthReport.id == report_id))
                    ).scalar_one_or_none()
                    if rep:
                        rep.completed_repos = completed
                        await db.commit()
            except Exception:
                completed += 1

        # Compute aggregate profile health summary across user's scans
        async with session_factory() as db:
            rep = (
                await db.execute(select(ProfileHealthReport).where(ProfileHealthReport.id == report_id))
            ).scalar_one_or_none()
            if not rep:
                return
            all_scans = (
                await db.execute(
                    select(Scan)
                    .where(Scan.user_id == user_id, Scan.status == "done")
                    .order_by(Scan.created_at)
                )
            ).scalars().all()
            batch_scans = [s for s in all_scans if s.profile_health_batch_id == report_id]
            batch_scan_ids = [s.id for s in batch_scans]
            batch_findings = (
                await db.execute(select(Finding).where(Finding.scan_id.in_(batch_scan_ids)))
            ).scalars().all() if batch_scan_ids else []

            severity_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            category_counts: dict[str, int] = {}
            for f in batch_findings:
                if f.not_a_bug:
                    continue
                sev = (f.ai_severity or f.severity or "medium").lower()
                if sev in severity_totals:
                    severity_totals[sev] += 1
                category_counts[f.category] = category_counts.get(f.category, 0) + 1

            repeated = [
                {"category": cat, "count": cnt}
                for cat, cnt in sorted(category_counts.items(), key=lambda x: -x[1])
            ]
            timeline = [
                {
                    "date": s.created_at.isoformat() if s.created_at else "",
                    "repo": s.repo_full_name,
                    "total_issues": sum((s.summary_counts or {}).values()),
                    "critical": (s.summary_counts or {}).get("critical", 0),
                    "high": (s.summary_counts or {}).get("high", 0),
                }
                for s in all_scans[-15:]
            ]
            rep.status = "done"
            rep.completed_at = datetime.now(timezone.utc)
            rep.aggregate_summary = {
                "severity_counts": severity_totals,
                "repeated_mistakes": repeated,
                "progress_over_time": timeline,
                "disclaimer": SAFETY_DISCLAIMER,
            }
            await db.commit()

    @app.post("/internal/health-reports", dependencies=[Depends(require_internal)])
    async def create_health_report(
        payload: HealthReportCreateIn,
        background_tasks: BackgroundTasks,
        db: AsyncSession = Depends(get_db),
    ) -> dict:
        report = ProfileHealthReport(
            user_id=payload.user_id,
            github_user_id=payload.github_user_id,
            status="queued",
            repo_list=payload.repos,
            total_repos=len(payload.repos),
        )
        db.add(report)
        await db.commit()
        await db.refresh(report)

        background_tasks.add_task(
            _run_health_batch,
            report.id,
            payload.user_id,
            payload.github_user_id,
            payload.repos,
        )
        return {
            "id": report.id,
            "status": report.status,
            "total_repos": report.total_repos,
            "completed_repos": report.completed_repos,
            "repo_list": report.repo_list,
        }

    @app.get("/internal/health-reports", dependencies=[Depends(require_internal)])
    async def list_health_reports(user_id: str = Query(...), db: AsyncSession = Depends(get_db)) -> dict:
        rows = (
            await db.execute(
                select(ProfileHealthReport)
                .where(ProfileHealthReport.user_id == user_id)
                .order_by(desc(ProfileHealthReport.created_at))
                .limit(10)
            )
        ).scalars().all()
        return {
            "reports": [
                {
                    "id": r.id,
                    "status": r.status,
                    "total_repos": r.total_repos,
                    "completed_repos": r.completed_repos,
                    "repo_list": r.repo_list,
                    "aggregate_summary": r.aggregate_summary,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                    "completed_at": r.completed_at.isoformat() if r.completed_at else None,
                }
                for r in rows
            ]
        }

    return app


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(create_app(), host="0.0.0.0", port=8006)
