import pytest
from alembic import command
from alembic.config import Config

from app.core.config import BACKEND_DIR


@pytest.fixture
def database_url(tmp_path):
    return f"sqlite:///{(tmp_path / 'test.db').as_posix()}"


@pytest.fixture
def alembic_config(database_url):
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return config


@pytest.fixture
def migrated_url(alembic_config, database_url):
    command.upgrade(alembic_config, "head")
    return database_url
