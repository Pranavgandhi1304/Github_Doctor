"""Configuration and strict startup validation for gateway."""

from pydantic import field_validator
from pydantic_settings import BaseSettings

from app.service_auth import parse_ed25519_private_key


class Settings(BaseSettings):
    service_name: str = "gateway"
    app_base_url: str = "http://localhost:3000"
    redis_url: str = "memory://"
    service_private_key: str

    auth_service_url: str = "http://auth-service:8003"
    scanner_service_url: str = "http://scanner-worker:8004"
    ai_service_url: str = "http://ai-service:8005"
    report_service_url: str = "http://report-service:8006"
    scan_quota_max: int = 5
    scan_quota_window_seconds: int = 18000
    recheck_quota_max: int = 20
    recheck_quota_window_seconds: int = 18000
    max_repo_size_mb: int = 50
    ip_rate_limit_per_minute: int = 120
    cookie_secure: bool = False

    model_config = {"env_prefix": "", "extra": "ignore"}

    @field_validator("service_private_key")
    @classmethod
    def _check_priv_key(cls, v: str) -> str:
        parse_ed25519_private_key(v, "SERVICE_PRIVATE_KEY")
        return v


def get_settings() -> Settings:
    return Settings()
