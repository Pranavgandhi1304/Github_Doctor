"""FastAPI entrypoint for Code Doctor API Gateway."""

from contextlib import asynccontextmanager
import hmac
from typing import Any
import uuid

from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
import httpx
from pydantic import BaseModel, Field
import redis.asyncio as aioredis

from app.config import Settings, get_settings
from app.rate_limit import QuotaManager
from app.service_auth import create_service_token
from app.validation import (
    parse_and_validate_github_url,
    validate_github_username,
    validate_resource_id,
)

SESSION_COOKIE_NAME = "cd_session"
OAUTH_STATE_COOKIE_NAME = "cd_oauth_state"


def create_app(
    settings_override: Settings | None = None,
    http_client_override: httpx.AsyncClient | None = None,
) -> FastAPI:
    settings = settings_override or get_settings()
    redis_client = (
        None
        if settings.redis_url.startswith("memory://")
        else aioredis.from_url(settings.redis_url, decode_responses=True)
    )
    quota = QuotaManager(
        redis_client=redis_client,
        scan_limit=settings.scan_quota_max,
        scan_window_seconds=settings.scan_quota_window_seconds,
        recheck_limit=settings.recheck_quota_max,
        recheck_window_seconds=settings.recheck_quota_window_seconds,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        yield
        await quota.aclose()

    app = FastAPI(title="Code Doctor API Gateway", lifespan=lifespan)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.app_base_url],
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
    )

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next):
        client_ip = request.client.host if request.client else "unknown"
        if request.url.path != "/health":
            allowed = await quota.check_ip_rate_limit(client_ip, settings.ip_rate_limit_per_minute)
            if not allowed:
                return Response(
                    content='{"detail":"Too many requests from your IP. Please slow down."}',
                    status_code=429,
                    media_type="application/json",
                )

        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response

    async def call_service(
        method: str,
        base_url: str,
        path: str,
        audience: str,
        json_body: dict | None = None,
        params: dict | None = None,
    ) -> dict:
        token = create_service_token("gateway", audience, settings.service_private_key)
        headers = {"X-Service-Token": token}
        if http_client_override is not None:
            resp = await http_client_override.request(
                method, f"{base_url}{path}", headers=headers, json=json_body, params=params
            )
        else:
            async with httpx.AsyncClient(timeout=25.0, follow_redirects=False) as client:
                resp = await client.request(
                    method, f"{base_url}{path}", headers=headers, json=json_body, params=params
                )
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", "Upstream service error")
            except Exception:
                detail = "Upstream service error"
            raise HTTPException(status_code=resp.status_code, detail=detail)
        return resp.json()

    async def get_current_user(
        cd_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict[str, Any]:
        if not cd_session:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not signed in")
        return await call_service(
            "POST",
            settings.auth_service_url,
            "/internal/sessions/verify",
            "auth-service",
            json_body={"session_token": cd_session},
        )

    def require_csrf(
        user: dict[str, Any] = Depends(get_current_user),
        x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
    ) -> dict[str, Any]:
        expected = user.get("csrf_token", "")
        if not x_csrf_token or not expected or not hmac.compare_digest(x_csrf_token, expected):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or missing CSRF token")
        return user

    class OAuthCallbackIn(BaseModel):
        code: str = Field(min_length=1, max_length=512)
        state: str = Field(min_length=16, max_length=256)

    class CreateScanIn(BaseModel):
        repo_url: str = Field(min_length=10, max_length=300)
        force_rescan: bool = False

    class FeedbackIn(BaseModel):
        not_a_bug: bool = True
        reason: str | None = Field(default=None, max_length=500)

    class RecheckFixIn(BaseModel):
        language: str = Field(pattern="^(python|javascript|typescript)$")
        code_snippet: str = Field(min_length=1, max_length=20000)

    class HealthReportIn(BaseModel):
        repo_urls: list[str] = Field(min_length=1, max_length=5)

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "service": "gateway"}

    @app.get("/api/auth/github/login")
    async def github_login(response: Response) -> dict:
        data = await call_service("POST", settings.auth_service_url, "/internal/oauth/login", "auth-service")
        response.set_cookie(
            key=OAUTH_STATE_COOKIE_NAME,
            value=data["state"],
            httponly=True,
            samesite="lax",
            secure=settings.cookie_secure,
            max_age=600,
            path="/",
        )
        return data

    @app.post("/api/auth/github/callback")
    async def github_callback(
        payload: OAuthCallbackIn,
        response: Response,
        cd_oauth_state: str | None = Cookie(default=None, alias=OAUTH_STATE_COOKIE_NAME),
    ) -> dict:
        response.delete_cookie(key=OAUTH_STATE_COOKIE_NAME, path="/")
        if not cd_oauth_state or not hmac.compare_digest(cd_oauth_state, payload.state):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired OAuth state. Please try signing in again.",
            )
        data = await call_service(
            "POST",
            settings.auth_service_url,
            "/internal/oauth/callback",
            "auth-service",
            json_body=payload.model_dump(),
        )
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=data["session_token"],
            httponly=True,
            samesite="lax",
            secure=settings.cookie_secure,
            max_age=data["expires_in"],
            path="/",
        )
        summary = await quota.get_quota_summary(data["user"]["github_user_id"])
        return {
            "user": data["user"],
            "csrf_token": data["csrf_token"],
            "quota": summary,
        }

    @app.get("/api/auth/me")
    async def auth_me(user: dict[str, Any] = Depends(get_current_user)) -> dict:
        summary = await quota.get_quota_summary(user["github_user_id"])
        return {
            "user": {
                "user_id": user["user_id"],
                "github_user_id": user["github_user_id"],
                "username": user["username"],
                "avatar_url": user.get("avatar_url"),
                "scopes": user.get("scopes", ""),
            },
            "csrf_token": user["csrf_token"],
            "quota": summary,
        }

    @app.post("/api/auth/logout")
    async def auth_logout(
        response: Response,
        user: dict[str, Any] = Depends(require_csrf),
        cd_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict:
        if cd_session:
            await call_service(
                "POST",
                settings.auth_service_url,
                "/internal/sessions/logout",
                "auth-service",
                json_body={"session_token": cd_session},
            )
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return {"ok": True}

    @app.get("/api/quota")
    async def get_quota(user: dict[str, Any] = Depends(get_current_user)) -> dict:
        return await quota.get_quota_summary(user["github_user_id"])

    @app.get("/api/github/users/{username}/repos")
    async def list_repos_by_username(
        username: str,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict:
        clean_user = validate_github_username(username)
        return await call_service(
            "GET",
            settings.auth_service_url,
            f"/internal/repos/by-username/{clean_user}",
            "auth-service",
            params={"user_id": user["user_id"]},
        )

    @app.get("/api/github/owned-repos")
    async def list_owned_repos(user: dict[str, Any] = Depends(get_current_user)) -> dict:
        return await call_service(
            "GET",
            settings.auth_service_url,
            "/internal/repos/owned",
            "auth-service",
            params={"user_id": user["user_id"]},
        )

    @app.post("/api/scans")
    async def create_scan(payload: CreateScanIn, user: dict[str, Any] = Depends(require_csrf)) -> dict:
        owner, repo, canonical_url = parse_and_validate_github_url(payload.repo_url)
        repo_details = await call_service(
            "POST",
            settings.auth_service_url,
            "/internal/repos/check-access",
            "auth-service",
            json_body={"user_id": user["user_id"], "owner": owner, "repo": repo},
        )
        if repo_details.get("private"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Private repositories are not supported yet. Please select a public repository.",
            )
        if int(repo_details.get("size_kb", 0)) > settings.max_repo_size_mb * 1024:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Repository exceeds the {settings.max_repo_size_mb} MB scan limit.",
            )

        scan_id = str(uuid.uuid4())
        github_user_id = int(user["github_user_id"])
        reserved, scan_quota_info = await quota.reserve_scan_slot(github_user_id, scan_id)
        if not reserved:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={
                    "message": "Scan limit reached (5 scans per 5-hour rolling window).",
                    "quota": scan_quota_info,
                },
            )

        try:
            created = await call_service(
                "POST",
                settings.report_service_url,
                "/internal/scans",
                "report-service",
                json_body={
                    "scan_id": scan_id,
                    "user_id": user["user_id"],
                    "github_user_id": github_user_id,
                    "repo_full_name": repo_details["full_name"],
                    "repo_url": canonical_url,
                    "commit_sha": repo_details.get("commit_sha"),
                    "has_security_access": repo_details.get("has_security_access", False),
                    "force_rescan": payload.force_rescan,
                },
            )
            if created.get("cached"):
                # Reopening/cache hit does NOT consume a scan quota slot
                await quota.release_scan_slot(github_user_id, scan_id)
            else:
                await call_service(
                    "POST",
                    settings.scanner_service_url,
                    "/internal/scans/enqueue",
                    "scanner-worker",
                    json_body={
                        "scan_id": scan_id,
                        "user_id": user["user_id"],
                        "github_user_id": github_user_id,
                        "repo_full_name": repo_details["full_name"],
                        "repo_url": canonical_url,
                    },
                )
        except Exception:
            await quota.release_scan_slot(github_user_id, scan_id)
            raise

        summary = await quota.get_quota_summary(github_user_id)
        return {**created, "quota": summary}

    @app.get("/api/scans")
    async def list_scans(user: dict[str, Any] = Depends(get_current_user)) -> dict:
        return await call_service(
            "GET",
            settings.report_service_url,
            "/internal/scans",
            "report-service",
            params={"user_id": user["user_id"]},
        )

    @app.get("/api/scans/{scan_id}")
    async def get_scan(scan_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict:
        clean_id = validate_resource_id(scan_id, "scan_id")
        # Fetch initial report to enforce ownership before making GitHub permission check
        initial = await call_service(
            "GET",
            settings.report_service_url,
            f"/internal/scans/{clean_id}",
            "report-service",
            params={"user_id": user["user_id"], "has_security_access": "false"},
        )
        repo_url = (initial.get("scan") or {}).get("repo_url", "")
        live_has_security_access = False
        if repo_url:
            try:
                owner, repo, _ = parse_and_validate_github_url(repo_url)
                perms = await call_service(
                    "POST",
                    settings.auth_service_url,
                    "/internal/repos/check-access",
                    "auth-service",
                    json_body={"user_id": user["user_id"], "owner": owner, "repo": repo},
                )
                live_has_security_access = bool(perms.get("has_security_access", False)) and not bool(
                    perms.get("private", False)
                )
            except HTTPException as exc:
                if exc.status_code == status.HTTP_401_UNAUTHORIZED:
                    raise
                # Fail closed on GitHub errors/rate-limits/revoked access
                live_has_security_access = False

        if not live_has_security_access:
            return initial
        return await call_service(
            "GET",
            settings.report_service_url,
            f"/internal/scans/{clean_id}",
            "report-service",
            params={"user_id": user["user_id"], "has_security_access": "true"},
        )

    @app.post("/api/scans/{scan_id}/findings/{finding_id}/feedback")
    async def finding_feedback(
        scan_id: str,
        finding_id: str,
        payload: FeedbackIn,
        user: dict[str, Any] = Depends(require_csrf),
    ) -> dict:
        clean_scan = validate_resource_id(scan_id, "scan_id")
        clean_finding = validate_resource_id(finding_id, "finding_id")
        return await call_service(
            "POST",
            settings.report_service_url,
            f"/internal/scans/{clean_scan}/findings/{clean_finding}/feedback",
            "report-service",
            json_body={"user_id": user["user_id"], **payload.model_dump()},
        )

    @app.post("/api/scans/{scan_id}/findings/{finding_id}/recheck")
    async def recheck_finding_fix(
        scan_id: str,
        finding_id: str,
        payload: RecheckFixIn,
        user: dict[str, Any] = Depends(require_csrf),
    ) -> dict:
        clean_scan = validate_resource_id(scan_id, "scan_id")
        clean_finding = validate_resource_id(finding_id, "finding_id")
        # Verify user owns this scan before consuming recheck quota
        await call_service(
            "GET",
            settings.report_service_url,
            f"/internal/scans/{clean_scan}",
            "report-service",
            params={"user_id": user["user_id"]},
        )

        github_user_id = int(user["github_user_id"])
        attempt_id = str(uuid.uuid4())
        allowed, recheck_info = await quota.reserve_recheck_slot(github_user_id, attempt_id)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={
                    "message": "Pasted-fix re-check limit reached (20 per 5-hour rolling window).",
                    "quota": recheck_info,
                },
            )

        res = await call_service(
            "POST",
            settings.scanner_service_url,
            "/internal/recheck-fix",
            "scanner-worker",
            json_body=payload.model_dump(),
        )
        await call_service(
            "POST",
            settings.report_service_url,
            f"/internal/scans/{clean_scan}/findings/{clean_finding}/recheck-record",
            "report-service",
            json_body={"user_id": user["user_id"], "still_detected": bool(res.get("still_detected", False))},
        )
        summary = await quota.get_quota_summary(github_user_id)
        return {**res, "quota": summary}

    @app.get("/api/guides/leaked-key")
    async def leaked_key_guide(user: dict[str, Any] = Depends(get_current_user)) -> dict:
        return await call_service(
            "GET",
            settings.report_service_url,
            "/internal/guides/leaked-key",
            "report-service",
        )

    @app.post("/api/health-reports")
    async def create_health_report(
        payload: HealthReportIn, user: dict[str, Any] = Depends(require_csrf)
    ) -> dict:
        github_user_id = int(user["github_user_id"])
        owned_data = await call_service(
            "GET",
            settings.auth_service_url,
            "/internal/repos/owned",
            "auth-service",
            params={"user_id": user["user_id"]},
        )
        owned_names = {r["full_name"].lower() for r in owned_data.get("repos", [])}

        batch_id = str(uuid.uuid4())
        prepared_repos: list[dict[str, Any]] = []
        reserved_scan_ids: list[str] = []

        try:
            for url in payload.repo_urls:
                owner, repo, canonical_url = parse_and_validate_github_url(url)
                if f"{owner}/{repo}".lower() not in owned_names:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=f"Profile health report only scans repositories you own ({owner}/{repo} is not owned).",
                    )
                details = await call_service(
                    "POST",
                    settings.auth_service_url,
                    "/internal/repos/check-access",
                    "auth-service",
                    json_body={"user_id": user["user_id"], "owner": owner, "repo": repo},
                )
                if int(details.get("size_kb", 0)) > settings.max_repo_size_mb * 1024:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"{details['full_name']} exceeds {settings.max_repo_size_mb} MB limit.",
                    )
                if details.get("private"):
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Private repositories are not supported yet. Please select a public repository.",
                    )
                scan_id = str(uuid.uuid4())
                ok, info = await quota.reserve_scan_slot(github_user_id, scan_id)
                if not ok:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail={
                            "message": "Not enough scan quota slots remaining for all selected repositories.",
                            "quota": info,
                        },
                    )
                reserved_scan_ids.append(scan_id)

                created = await call_service(
                    "POST",
                    settings.report_service_url,
                    "/internal/scans",
                    "report-service",
                    json_body={
                        "scan_id": scan_id,
                        "user_id": user["user_id"],
                        "github_user_id": github_user_id,
                        "repo_full_name": details["full_name"],
                        "repo_url": canonical_url,
                        "commit_sha": details.get("commit_sha"),
                        "has_security_access": details.get("has_security_access", False),
                        "force_rescan": True,
                        "profile_health_batch_id": batch_id,
                    },
                )
                prepared_repos.append({
                    "scan_id": scan_id,
                    "full_name": details["full_name"],
                    "html_url": canonical_url,
                    "cached": created.get("cached", False),
                })

            health_report = await call_service(
                "POST",
                settings.report_service_url,
                "/internal/health-reports",
                "report-service",
                json_body={
                    "user_id": user["user_id"],
                    "github_user_id": github_user_id,
                    "repos": prepared_repos,
                },
            )
            summary = await quota.get_quota_summary(github_user_id)
            return {"report": health_report, "quota": summary}
        except Exception:
            for sid in reserved_scan_ids:
                await quota.release_scan_slot(github_user_id, sid)
            raise

    @app.get("/api/health-reports")
    async def list_health_reports(user: dict[str, Any] = Depends(get_current_user)) -> dict:
        return await call_service(
            "GET",
            settings.report_service_url,
            "/internal/health-reports",
            "report-service",
            params={"user_id": user["user_id"]},
        )

    return app


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(create_app(), host="0.0.0.0", port=8000)
