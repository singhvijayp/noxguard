from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def make_client(**overrides):
    return TestClient(create_app(Settings(_env_file=None, **overrides)))


def test_health_ok(migrated_url):
    with make_client(database_url=migrated_url) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok"}


def test_health_reports_unreachable_database(tmp_path):
    url = f"sqlite:///{(tmp_path / 'missing' / 'x.db').as_posix()}"
    with make_client(database_url=url) as client:
        response = client.get("/health")
    assert response.status_code == 503
    assert response.json() == {"status": "degraded", "database": "unavailable"}


def test_docs_disabled_in_production(database_url):
    with make_client(database_url=database_url, environment="production") as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404
