"""Application settings, read from NOXGUARD_* environment variables or .env."""
from pathlib import Path
from typing import Literal

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_DIR = BACKEND_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="NOXGUARD_", env_file=REPO_DIR / ".env", extra="ignore"
    )

    environment: Literal["development", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    rules_dir: Path = REPO_DIR / "rules"
    agent_timeout_seconds: int = 120
    detection_interval_seconds: int = 30  # 0 disables the background check
    database_url: str = f"sqlite:///{(BACKEND_DIR / 'noxguard.db').as_posix()}"
    jwt_secret: SecretStr | None = None
    token_minutes: int = 60
    abuseipdb_api_key: SecretStr | None = None  # optional

    @field_validator("abuseipdb_api_key")
    @classmethod
    def blank_is_unset(cls, value):
        return value if value and value.get_secret_value().strip() else None

    @field_validator("jwt_secret")
    @classmethod
    def long_secret(cls, value):
        if value is not None and len(value.get_secret_value()) < 32:
            raise ValueError("jwt_secret must be at least 32 characters")
        return value
