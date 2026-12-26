import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_environment_variable_overrides_default(monkeypatch):
    monkeypatch.setenv("NOXGUARD_DATABASE_URL", "sqlite:///other.db")
    assert Settings(_env_file=None).database_url == "sqlite:///other.db"


def test_invalid_environment_is_rejected():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, environment="staging")
