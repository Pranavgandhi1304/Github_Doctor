"""Priority queue worker & FastAPI entrypoint for ai-service."""

import asyncio
from contextlib import asynccontextmanager, suppress
import heapq
import logging
from typing import Any

from fastapi import BackgroundTasks, Depends, FastAPI
import httpx
from pydantic import BaseModel
import redis.asyncio as aioredis

from app.config import Settings, get_settings
from app.prompts import build_fallback_analysis, build_user_prompt, parse_llm_json, SYSTEM_PROMPT
from app.providers import call_with_rate_limit_retry
from app.service_auth import InMemoryReplayStore, create_service_token, make_service_dependency

logger = logging.getLogger("ai-service")

SEVERITY_PRIORITY = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


class AnalyzeScanIn(BaseModel):
    scan_id: str
    repo_full_name: str
    findings: list[dict[str, Any]]


async def analyze_findings_batch(
    scan_id: str,
    findings: list[dict[str, Any]],
    settings: Settings,
    llm_caller=None,
) -> list[dict[str, Any]]:
    """Prioritize serious findings first, enforce MAX_LLM_CALLS_PER_SCAN, and fall back gracefully."""
    heap: list[tuple[int, int, dict[str, Any]]] = []
    for idx, f in enumerate(findings):
        prio = SEVERITY_PRIORITY.get(str(f.get("severity", "medium")).lower(), 2)
        heapq.heappush(heap, (prio, idx, f))

    ordered_findings: list[dict[str, Any]] = []
    while heap:
        _, _, f = heapq.heappop(heap)
        ordered_findings.append(f)

    results: list[dict[str, Any]] = []
    llm_calls_used = 0
    max_calls = max(0, settings.max_llm_calls_per_scan)

    for finding in ordered_findings:
        finding_id = finding.get("id")
        if llm_calls_used >= max_calls:
            fb = build_fallback_analysis(finding)
            fb["finding_id"] = finding_id
            results.append(fb)
            continue

        llm_calls_used += 1
        try:
            user_prompt = build_user_prompt(finding)
            kwargs = {"caller": llm_caller} if llm_caller is not None else {}
            raw = await call_with_rate_limit_retry(SYSTEM_PROMPT, user_prompt, settings, **kwargs)
            parsed = parse_llm_json(raw, fallback_severity=str(finding.get("severity", "medium")))
            results.append({
                "finding_id": finding_id,
                "ai_status": "verified",
                "is_real_bug": parsed["is_real_bug"],
                "confidence": parsed["confidence"],
                "ai_severity": parsed["severity"],
                "explanation": parsed["explanation"],
                "impact": parsed["impact"],
                "hint": parsed["hint"],
                "suggested_fix": parsed["suggested_fix"],
            })
        except Exception as exc:
            logger.info("LLM fallback for finding %s: %s", finding_id, type(exc).__name__)
            fb = build_fallback_analysis(finding)
            fb["finding_id"] = finding_id
            results.append(fb)

    return results


async def _dispatch_to_report_service(scan_id: str, results: list[dict[str, Any]], settings: Settings) -> None:
    token = create_service_token("ai-service", "report-service", settings.service_private_key)
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=False) as client:
        resp = await client.post(
            f"{settings.report_service_url}/internal/scans/{scan_id}/ai-results",
            headers={"X-Service-Token": token},
            json={"results": results},
        )
        resp.raise_for_status()


def create_app(settings_override: Settings | None = None) -> FastAPI:
    settings = settings_override or get_settings()
    job_queue: asyncio.PriorityQueue = asyncio.PriorityQueue()
    redis_client = (
        None
        if settings.redis_url.startswith("memory://")
        else aioredis.from_url(settings.redis_url, decode_responses=True)
    )
    replay_store: Any = redis_client if redis_client is not None else InMemoryReplayStore()

    async def worker_loop() -> None:
        while True:
            try:
                _, _, payload = await job_queue.get()
                try:
                    results = await analyze_findings_batch(
                        payload["scan_id"],
                        payload["findings"],
                        settings,
                    )
                    await _dispatch_to_report_service(payload["scan_id"], results, settings)
                except Exception as exc:
                    logger.error("Failed AI analysis for scan %s: %s", payload["scan_id"], exc)
                finally:
                    job_queue.task_done()
            except asyncio.CancelledError:
                break

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        task = asyncio.create_task(worker_loop())
        yield
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        if redis_client is not None:
            await redis_client.aclose()

    app = FastAPI(title="Code Doctor AI Service", lifespan=lifespan)

    require_scanner_or_gateway = make_service_dependency(
        expected_audience="ai-service",
        issuer_public_keys_getter=settings.issuer_public_keys,
        allowed_issuers={"scanner-worker", "gateway", "report-service"},
        replay_store_getter=lambda: replay_store,
    )

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "service": "ai-service"}

    @app.post("/internal/analyze-scan", dependencies=[Depends(require_scanner_or_gateway)])
    async def enqueue_analysis(payload: AnalyzeScanIn, background_tasks: BackgroundTasks) -> dict:
        top_prio = min(
            (SEVERITY_PRIORITY.get(str(f.get("severity", "medium")).lower(), 2) for f in payload.findings),
            default=3,
        )
        await job_queue.put((top_prio, payload.scan_id, payload.model_dump()))
        return {"queued": True, "scan_id": payload.scan_id, "finding_count": len(payload.findings)}

    return app
