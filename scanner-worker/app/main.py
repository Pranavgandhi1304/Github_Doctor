"""FastAPI entrypoint for scanner-worker."""

import asyncio
from contextlib import asynccontextmanager, suppress
import json
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, Depends, FastAPI
from pydantic import BaseModel, Field
import redis.asyncio as aioredis

from app.config import Settings, get_settings
from app.scanners import rescan_pasted_fix
from app.service_auth import InMemoryReplayStore, make_service_dependency
from app.worker import process_scan_job, queue_consumer_loop


class EnqueueScanIn(BaseModel):
    scan_id: str
    user_id: str
    github_user_id: int
    repo_full_name: str
    repo_url: str


class RecheckFixIn(BaseModel):
    language: str = Field(pattern="^(python|javascript|typescript)$")
    code_snippet: str = Field(min_length=1, max_length=20000)


def create_app(settings_override: Settings | None = None) -> FastAPI:
    settings = settings_override or get_settings()
    use_redis = not settings.redis_url.startswith("memory://")
    redis_client: Any = (
        aioredis.from_url(settings.redis_url, decode_responses=True) if use_redis else None
    )
    replay_store: Any = redis_client if redis_client is not None else InMemoryReplayStore()

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        consumer_task = None
        if redis_client is not None:
            consumer_task = asyncio.create_task(queue_consumer_loop(redis_client, settings))
        yield
        if consumer_task is not None:
            consumer_task.cancel()
            with suppress(asyncio.CancelledError):
                await consumer_task
        if redis_client is not None:
            await redis_client.aclose()

    app = FastAPI(title="Code Doctor Scanner Worker", lifespan=lifespan)

    require_gateway_or_report = make_service_dependency(
        expected_audience="scanner-worker",
        issuer_public_keys_getter=settings.issuer_public_keys,
        allowed_issuers={"gateway", "report-service"},
        replay_store_getter=lambda: replay_store,
    )

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "service": "scanner-worker"}

    @app.post("/internal/scans/enqueue", dependencies=[Depends(require_gateway_or_report)])
    async def enqueue_scan(payload: EnqueueScanIn, background_tasks: BackgroundTasks) -> dict:
        job = payload.model_dump()
        if redis_client is not None:
            await redis_client.lpush("codedoctor:scan_jobs", json.dumps(job))
        else:
            background_tasks.add_task(process_scan_job, job, settings)
        return {"queued": True, "scan_id": payload.scan_id}

    @app.post("/internal/recheck-fix", dependencies=[Depends(require_gateway_or_report)])
    async def recheck_fix(payload: RecheckFixIn) -> dict:
        result = await asyncio.to_thread(
            rescan_pasted_fix,
            payload.code_snippet,
            payload.language,
            Path(settings.rules_dir),
            Path(settings.gitleaks_config),
        )
        return result

    return app
