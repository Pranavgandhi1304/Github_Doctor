"""Configuration and strict startup validation for report-service."""

from pydantic import field_validator
from pydantic_settings import BaseSettings

from app.service_auth import parse_ed25519_private_key, parse_ed25519_public_key


class Settings(BaseSettings):
    service_name: str = "report-service"
    database_url: str = "sqlite+aiosqlite:///./report_dev.db"
    redis_url: str = "memory://"
    service_private_key: str
    gateway_public_key: str
    scanner_worker_public_key: str
    ai_service_public_key: str

    scanner_service_url: str = "http://scanner-worker:8004"
    ai_service_url: str = "http://ai-service:8005"
    auth_service_url: str = "http://auth-service:8003"
    rules_version: str = "v1"

    model_config = {"env_prefix": "", "extra": "ignore"}

    @field_validator("service_private_key")
    @classmethod
    def _check_priv_key(cls, v: str) -> str:
        parse_ed25519_private_key(v, "SERVICE_PRIVATE_KEY")
        return v

    @field_validator("gateway_public_key", "scanner_worker_public_key", "ai_service_public_key")
    @classmethod
    def _check_pub_keys(cls, v: str, info) -> str:
        parse_ed25519_public_key(v, str(info.field_name).upper())
        return v

    def issuer_public_keys(self) -> dict[str, str]:
        return {
            "gateway": self.gateway_public_key,
            "scanner-worker": self.scanner_worker_public_key,
            "ai-service": self.ai_service_public_key,
        }


def get_settings() -> Settings:
    return Settings()
