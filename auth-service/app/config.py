"""Configuration and strict startup validation for auth-service."""

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings

from app.service_auth import (
    parse_ed25519_private_key,
    parse_ed25519_public_key,
    validate_fernet_key,
    validate_secret_string,
)

_PROD_ENV_VALUES = {"prod", "production"}


def _is_truthy(val: str | bool) -> bool:
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


class Settings(BaseSettings):
    service_name: str = "auth-service"
    database_url: str = "sqlite+aiosqlite:///./auth_dev.db"
    redis_url: str = "memory://"
    github_client_id: str = ""
    github_client_secret: str = ""
    github_oauth_redirect_uri: str = "http://localhost:3000/auth/callback"
    github_oauth_scopes: str = "read:user"
    session_secret: str
    csrf_secret: str
    token_encryption_key: str

    # Asymmetric Ed25519 service auth keys
    service_private_key: str
    gateway_public_key: str
    scanner_worker_public_key: str
    report_service_public_key: str

    session_ttl_seconds: int = 86400 * 7
    github_api_base: str = "https://api.github.com"
    github_oauth_base: str = "https://github.com"
    test_mode: bool = False
    environment: str = "development"
    app_env: str = ""
    node_env: str = ""
    cookie_secure: bool = False

    model_config = {"env_prefix": "", "extra": "ignore"}

    @model_validator(mode="after")
    def _block_test_mode_in_production(self) -> "Settings":
        is_prod = (
            self.environment.strip().lower() in _PROD_ENV_VALUES
            or self.app_env.strip().lower() in _PROD_ENV_VALUES
            or self.node_env.strip().lower() in _PROD_ENV_VALUES
            or _is_truthy(self.cookie_secure)
        )
        if _is_truthy(self.test_mode) and is_prod:
            raise ValueError("TEST_MODE cannot be enabled when a production flag or COOKIE_SECURE=true is set")
        return self

    @field_validator("github_oauth_scopes")
    @classmethod
    def _enforce_min_scope(cls, v: str) -> str:
        scopes = [s.strip() for s in v.split() if s.strip()]
        if scopes != ["read:user"]:
            raise ValueError("Only minimum GitHub OAuth scope 'read:user' is allowed")
        return "read:user"

    @field_validator("session_secret")
    @classmethod
    def _check_session_secret(cls, v: str) -> str:
        return validate_secret_string(v, "SESSION_SECRET", min_len=32)

    @field_validator("csrf_secret")
    @classmethod
    def _check_csrf_secret(cls, v: str) -> str:
        return validate_secret_string(v, "CSRF_SECRET", min_len=32)

    @field_validator("token_encryption_key")
    @classmethod
    def _check_fernet_key(cls, v: str) -> str:
        return validate_fernet_key(v)

    @field_validator("service_private_key")
    @classmethod
    def _check_priv_key(cls, v: str) -> str:
        parse_ed25519_private_key(v, "SERVICE_PRIVATE_KEY")
        return v

    @field_validator("gateway_public_key", "scanner_worker_public_key", "report_service_public_key")
    @classmethod
    def _check_pub_keys(cls, v: str, info) -> str:
        parse_ed25519_public_key(v, str(info.field_name).upper())
        return v

    def issuer_public_keys(self) -> dict[str, str]:
        return {
            "gateway": self.gateway_public_key,
            "scanner-worker": self.scanner_worker_public_key,
            "report-service": self.report_service_public_key,
        }


def get_settings() -> Settings:
    return Settings()
