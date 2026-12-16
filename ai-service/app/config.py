"""Configuration and strict startup validation for ai-service."""

from pydantic import field_validator
from pydantic_settings import BaseSettings

from app.service_auth import parse_ed25519_private_key, parse_ed25519_public_key


class Settings(BaseSettings):
    service_name: str = "ai-service"
    redis_url: str = "memory://"
    service_private_key: str
    scanner_worker_public_key: str
    gateway_public_key: str
    report_service_public_key: str

    report_service_url: str = "http://report-service:8006"
    llm_provider: str = "openai"
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_base_url: str = ""
    llm_timeout_seconds: int = 30
    max_llm_calls_per_scan: int = 25

    model_config = {"env_prefix": "", "extra": "ignore"}

    @field_validator("service_private_key")
    @classmethod
    def _check_priv_key(cls, v: str) -> str:
        parse_ed25519_private_key(v, "SERVICE_PRIVATE_KEY")
        return v

    @field_validator("scanner_worker_public_key", "gateway_public_key", "report_service_public_key")
    @classmethod
    def _check_pub_keys(cls, v: str, info) -> str:
        parse_ed25519_public_key(v, str(info.field_name).upper())
        return v

    def issuer_public_keys(self) -> dict[str, str]:
        return {
            "scanner-worker": self.scanner_worker_public_key,
            "gateway": self.gateway_public_key,
            "report-service": self.report_service_public_key,
        }


def get_settings() -> Settings:
    return Settings()
