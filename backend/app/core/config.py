"""Application settings, read from NOXGUARD_* environment variables or .env."""
from pathlib import Path
from typing import Literal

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
