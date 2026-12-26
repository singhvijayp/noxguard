import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import models
from app.db.base import Base, utcnow
from app.db.session import build_engine


@pytest.fixture
def engine(migrated_url):
    engine = build_engine(migrated_url)
    yield engine
    engine.dispose()


def test_migration_matches_models(engine):
    with engine.connect() as connection:
        differences = compare_metadata(
            MigrationContext.configure(connection), Base.metadata
        )
    assert differences == []


def test_downgrade_removes_tables(alembic_config, engine):
    command.downgrade(alembic_config, "base")
    assert set(inspect(engine).get_table_names()) <= {"alembic_version"}


def test_foreign_keys_are_enforced(engine):
    with Session(engine) as session:
        session.add(models.IncidentNote(incident_id=99, author_id=99, body="x"))
        with pytest.raises(IntegrityError):
            session.commit()


def test_invalid_role_is_rejected(engine):
    with Session(engine) as session:
        session.add(models.User(username="a", password_hash="h", role="root"))
        with pytest.raises(IntegrityError):
            session.commit()


def test_timestamps_round_trip_as_utc(engine):
    with Session(engine) as session:
        user = models.User(username="a", password_hash="h")
        session.add(user)
        session.commit()
        session.refresh(user)
        assert user.created_at.utcoffset().total_seconds() == 0
        assert user.created_at <= utcnow()
