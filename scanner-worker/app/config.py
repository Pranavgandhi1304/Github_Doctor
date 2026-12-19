"""Configuration and strict startup validation for scanner-worker."""

from pydantic import field_validator
from pydantic_settings import BaseSettings

from app.service_auth import parse_ed25519_private_key, parse_ed25519_public_key


class Settings(BaseSettings):
    service_name: str = "scanner-worker"
    redis_url: str = "memory://"
    service_private_key: str
    gateway_public_key: str
    report_service_public_key: str

    auth_service_url: str = "http://auth-service:8003"
    report_service_url: str = "http://report-service:8006"
    ai_service_url: str = "http://ai-service:8005"
    rules_dir: str = "./rules"
    gitleaks_config: str = "./gitleaks.toml"
    osv_db_dir: str = ""
    osv_db_max_age_days: int = 7
    max_repo_size_mb: int = 50
    max_file_count: int = 2000
    scan_timeout_seconds: int = 120
    rules_version: str = "v1"

    model_config = {"env_prefix": "", "extra": "ignore"}

    @field_validator("service_private_key")
    @classmethod
    def _check_priv_key(cls, v: str) -> str:
        parse_ed25519_private_key(v, "SERVICE_PRIVATE_KEY")
        return v

    @field_validator("gateway_public_key", "report_service_public_key")
    @classmethod
    def _check_pub_keys(cls, v: str, info) -> str:
        parse_ed25519_public_key(v, str(info.field_name).upper())
        return v

    def issuer_public_keys(self) -> dict[str, str]:
        return {
            "gateway": self.gateway_public_key,
            "report-service": self.report_service_public_key,
        }


def get_settings() -> Settings:
    return Settings()
