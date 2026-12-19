"""FastAPI entrypoint for auth-service."""

import base64
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import re
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, status
from pydantic import BaseModel, Field
import redis.asyncio as aioredis
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from app.config import Settings, get_settings
from app.crypto import (
    RedactingLogFilter,
    TokenCipher,
    generate_random_token,
    hash_session_token,
)
from app.github_client import GitHubClient
from app.models import AuditLog, Base, Session, User
from app.service_auth import make_service_dependency

logger = logging.getLogger("auth-service")
logger.addFilter(RedactingLogFilter())

_USERNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_PART_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


class InMemoryStateStore:
    """Lightweight async Redis-compatible fallback for isolated unit tests."""

    def __init__(self) -> None:
        self._store: dict[str, tuple[str, float]] = {}

    async def set(self, key: str, value: str, ex: int = 600, nx: bool = False) -> bool:
        import time
        now = time.time()
        expired = [k for k, (_, exp) in self._store.items() if exp <= now]
        for k in expired:
            del self._store[k]
        if nx and key in self._store:
            return False
        self._store[key] = (value, now + ex)
        return True

    async def getdel(self, key: str) -> str | None:
        import time
        item = self._store.pop(key, None)
        if not item:
            return None
        val, exp = item
        if time.time() > exp:
            return None
        return val

    async def aclose(self) -> None:
        return None


def create_app(settings_override: Settings | None = None, github_client_override: GitHubClient | None = None) -> FastAPI:
    settings = settings_override or get_settings()
    engine: AsyncEngine = create_async_engine(settings.database_url, echo=False, future=True)
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    cipher = TokenCipher(settings.token_encryption_key)
    gh_client = github_client_override or GitHubClient(settings.github_api_base, settings.github_oauth_base)

    state_store: Any = (
        InMemoryStateStore()
        if settings.redis_url.startswith("memory://")
        else aioredis.from_url(settings.redis_url, decode_responses=True)
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        yield
        await state_store.aclose()
        await engine.dispose()

    app = FastAPI(title="Code Doctor Auth Service", lifespan=lifespan)

    require_gateway_or_internal = make_service_dependency(
        expected_audience="auth-service",
        issuer_public_keys_getter=settings.issuer_public_keys,
        allowed_issuers={"gateway", "report-service", "scanner-worker"},
        replay_store_getter=lambda: state_store,
    )
    require_scanner_only = make_service_dependency(
        expected_audience="auth-service",
        issuer_public_keys_getter=settings.issuer_public_keys,
        allowed_issuers={"scanner-worker"},
        replay_store_getter=lambda: state_store,
    )

    async def get_db():
        async with session_factory() as db:
            yield db

    async def write_audit(
        db: AsyncSession,
        action: str,
        outcome: str,
        actor_user_id: str | None = None,
        actor_github_id: int | None = None,
        target: str | None = None,
        meta: dict | None = None,
    ) -> None:
        entry = AuditLog(
            actor_user_id=actor_user_id,
            actor_github_id=actor_github_id,
            service_name="auth-service",
            action=action,
            target_resource=target,
            outcome=outcome,
            metadata_json=json.dumps(meta or {}),
        )
        db.add(entry)

    class OAuthCallbackIn(BaseModel):
        code: str = Field(min_length=1, max_length=512)
        state: str = Field(min_length=16, max_length=256)

    class SessionVerifyIn(BaseModel):
        session_token: str = Field(min_length=16, max_length=512)

    class CheckAccessIn(BaseModel):
        user_id: str
        owner: str
        repo: str

    class CloneTokenIn(BaseModel):
        user_id: str

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "service": "auth-service"}

    @app.post("/internal/oauth/login", dependencies=[Depends(require_gateway_or_internal)])
    async def oauth_login() -> dict:
        if not settings.github_client_id:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="GitHub OAuth is not configured (missing GITHUB_CLIENT_ID)",
            )
        state = generate_random_token(24)
        code_verifier = generate_random_token(48)
        code_challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
            .rstrip(b"=")
            .decode("ascii")
        )
        await state_store.set(
            f"oauth_state:{state}",
            json.dumps({"code_verifier": code_verifier}),
            ex=600,
        )
        url = gh_client.build_authorize_url(
            client_id=settings.github_client_id,
            redirect_uri=settings.github_oauth_redirect_uri,
            scopes="read:user",
            state=state,
            code_challenge=code_challenge,
            code_challenge_method="S256",
        )
        return {"authorize_url": url, "state": state}

    @app.post("/internal/oauth/callback", dependencies=[Depends(require_gateway_or_internal)])
    async def oauth_callback(payload: OAuthCallbackIn, db: AsyncSession = Depends(get_db)) -> dict:
        if not settings.github_client_id or not settings.github_client_secret:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="GitHub OAuth is not configured",
            )
        state_val = await state_store.getdel(f"oauth_state:{payload.state}")
        if not state_val:
            await write_audit(db, "oauth_callback", "denied", meta={"reason": "invalid_state"})
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired OAuth state. Please try signing in again.",
            )

        code_verifier: str | None = None
        try:
            parsed_state = json.loads(state_val)
            if isinstance(parsed_state, dict):
                code_verifier = parsed_state.get("code_verifier")
        except (TypeError, ValueError):
            code_verifier = None

        token_data = await gh_client.exchange_code(
            client_id=settings.github_client_id,
            client_secret=settings.github_client_secret,
            code=payload.code,
            redirect_uri=settings.github_oauth_redirect_uri,
            code_verifier=code_verifier,
        )
        gh_access_token = token_data["access_token"]
        gh_scopes = token_data.get("scope", "read:user")
        gh_user = await gh_client.get_authenticated_user(gh_access_token)

        github_user_id = int(gh_user["id"])
        username = str(gh_user["login"])
        avatar_url = gh_user.get("avatar_url")
        encrypted_token = cipher.encrypt(gh_access_token)

        stmt = select(User).where(User.github_user_id == github_user_id)
        existing = (await db.execute(stmt)).scalar_one_or_none()
        if existing:
            existing.username = username
            existing.avatar_url = avatar_url
            existing.encrypted_github_token = encrypted_token
            existing.token_scopes = gh_scopes
            user = existing
        else:
            user = User(
                github_user_id=github_user_id,
                username=username,
                avatar_url=avatar_url,
                encrypted_github_token=encrypted_token,
                token_scopes=gh_scopes,
            )
            db.add(user)
            await db.flush()

        raw_session = generate_random_token(32)
        csrf_token = generate_random_token(24)
        session = Session(
            user_id=user.id,
            session_token_hash=hash_session_token(raw_session, settings.session_secret),
            csrf_token=csrf_token,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=settings.session_ttl_seconds),
        )
        db.add(session)
        await write_audit(
            db,
            action="oauth_login",
            outcome="success",
            actor_user_id=user.id,
            actor_github_id=github_user_id,
            meta={"scopes": gh_scopes},
        )
        await db.commit()

        return {
            "session_token": raw_session,
            "csrf_token": csrf_token,
            "expires_in": settings.session_ttl_seconds,
            "user": {
                "user_id": user.id,
                "github_user_id": user.github_user_id,
                "username": user.username,
                "avatar_url": user.avatar_url,
                "scopes": user.token_scopes,
            },
        }

    @app.post("/internal/sessions/verify", dependencies=[Depends(require_gateway_or_internal)])
    async def verify_session(payload: SessionVerifyIn, db: AsyncSession = Depends(get_db)) -> dict:
        token_hash = hash_session_token(payload.session_token, settings.session_secret)
        stmt = select(Session, User).join(User, Session.user_id == User.id).where(
            Session.session_token_hash == token_hash
        )
        row = (await db.execute(stmt)).first()
        if not row:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session")
        session_obj, user_obj = row
        exp = session_obj.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= datetime.now(timezone.utc):
            await db.execute(delete(Session).where(Session.id == session_obj.id))
            await db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired")

        return {
            "user_id": user_obj.id,
            "github_user_id": user_obj.github_user_id,
            "username": user_obj.username,
            "avatar_url": user_obj.avatar_url,
            "csrf_token": session_obj.csrf_token,
            "scopes": user_obj.token_scopes,
        }

    @app.post("/internal/sessions/logout", dependencies=[Depends(require_gateway_or_internal)])
    async def logout(payload: SessionVerifyIn, db: AsyncSession = Depends(get_db)) -> dict:
        token_hash = hash_session_token(payload.session_token, settings.session_secret)
        stmt = select(Session).where(Session.session_token_hash == token_hash)
        sess = (await db.execute(stmt)).scalar_one_or_none()
        if sess:
            await write_audit(db, action="logout", outcome="success", actor_user_id=sess.user_id)
            await db.delete(sess)
            await db.commit()
        return {"ok": True}

    async def _revoke_user_sessions(db: AsyncSession, user_id: str) -> None:
        await db.execute(delete(Session).where(Session.user_id == user_id))
        await write_audit(db, action="token_revoked", outcome="sessions_cleared", actor_user_id=user_id)
        await db.commit()

    @app.get("/internal/repos/by-username/{username}", dependencies=[Depends(require_gateway_or_internal)])
    async def repos_by_username(
        username: str,
        user_id: str = Query(...),
        db: AsyncSession = Depends(get_db),
    ) -> dict:
        if not _USERNAME_RE.match(username):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid GitHub username")
        user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
        token = cipher.decrypt(user.encrypted_github_token) if user else None
        try:
            repos = await gh_client.list_user_repos(username, access_token=token)
        except HTTPException as exc:
            if exc.status_code == status.HTTP_401_UNAUTHORIZED and user is not None:
                await _revoke_user_sessions(db, user.id)
            raise
        return {
            "repos": [
                {
                    "full_name": r["full_name"],
                    "name": r["name"],
                    "html_url": r["html_url"],
                    "description": r.get("description"),
                    "language": r.get("language"),
                    "size_kb": r.get("size", 0),
                    "private": False,
                    "updated_at": r.get("updated_at"),
                }
                for r in repos
                if not r.get("fork", False) and not r.get("private", False)
            ]
        }

    @app.get("/internal/repos/owned", dependencies=[Depends(require_gateway_or_internal)])
    async def repos_owned(user_id: str = Query(...), db: AsyncSession = Depends(get_db)) -> dict:
        user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        token = cipher.decrypt(user.encrypted_github_token)
        try:
            repos = await gh_client.list_owned_repos(token)
        except HTTPException as exc:
            if exc.status_code == status.HTTP_401_UNAUTHORIZED:
                await _revoke_user_sessions(db, user.id)
            raise
        return {
            "repos": [
                {
                    "full_name": r["full_name"],
                    "name": r["name"],
                    "html_url": r["html_url"],
                    "language": r.get("language"),
                    "size_kb": r.get("size", 0),
                    "private": False,
                    "updated_at": r.get("updated_at"),
                }
                for r in repos
                if not r.get("private", False)
            ]
        }

    @app.post("/internal/repos/check-access", dependencies=[Depends(require_gateway_or_internal)])
    async def check_repo_access(payload: CheckAccessIn, db: AsyncSession = Depends(get_db)) -> dict:
        if not _USERNAME_RE.match(payload.owner) or not _REPO_PART_RE.match(payload.repo):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid repository owner or name")
        user = (await db.execute(select(User).where(User.id == payload.user_id))).scalar_one_or_none()
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        token = cipher.decrypt(user.encrypted_github_token)
        try:
            details = await gh_client.get_repo_details_and_permissions(payload.owner, payload.repo, access_token=token)
        except HTTPException as exc:
            if exc.status_code == status.HTTP_401_UNAUTHORIZED:
                await _revoke_user_sessions(db, user.id)
            raise
        await write_audit(
            db,
            action="repo_access_check",
            outcome="success",
            actor_user_id=user.id,
            actor_github_id=user.github_user_id,
            target=details["full_name"],
            meta={"has_security_access": details["has_security_access"]},
        )
        await db.commit()
        return details

    @app.post("/internal/repos/clone-token", dependencies=[Depends(require_scanner_only)])
    async def get_clone_token(payload: CloneTokenIn, db: AsyncSession = Depends(get_db)) -> dict:
        user = (await db.execute(select(User).where(User.id == payload.user_id))).scalar_one_or_none()
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        token = cipher.decrypt(user.encrypted_github_token)
        return {"github_token": token}

    return app


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(create_app(), host="0.0.0.0", port=8003)
