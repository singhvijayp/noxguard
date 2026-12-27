"""Logins, roles, alert workflow and incidents."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cli import create_user, init_secret
from app.core.config import Settings
from app.main import create_app
from app.models import Alert, DetectionRule, User

PASSWORD = "correct-horse-battery"
SECRET = "test-only-secret-" + "x" * 32


@pytest.fixture
def client(migrated_url):
    app = create_app(Settings(_env_file=None, database_url=migrated_url,
                              jwt_secret=SECRET, detection_interval_seconds=0))
    for role in ("admin", "analyst", "viewer"):
        create_user(migrated_url, role, PASSWORD, role)
    with TestClient(app) as client:
        with Session(app.state.engine) as session:
            rule = session.scalar(select(DetectionRule))
            for number in (1, 2):
                session.add(Alert(rule_id=rule.id, title=f"test {number}",
                                  description="d", severity="high", dedup_key=str(number)))
            session.commit()
        yield client


def login(client, name, password=PASSWORD):
    return client.post("/api/v1/auth/login", json={"username": name, "password": password})


def as_role(client, role):
    return {"Authorization": f"Bearer {login(client, role).json()['access_token']}"}


def test_login_and_identity(client):
    headers = as_role(client, "analyst")
    assert client.get("/api/v1/auth/me", headers=headers).json()["role"] == "analyst"


@pytest.mark.parametrize("name,password", [("admin", "wrong"), ("nobody", PASSWORD)])
def test_bad_login(client, name, password):
    assert login(client, name, password).status_code == 401


def test_login_is_throttled(client):
    codes = [login(client, "admin", "wrong").status_code for _ in range(11)]
    assert codes[-1] == 429


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer forged.token.value"}])
def test_alerts_need_a_valid_token(client, headers):
    assert client.get("/api/v1/alerts", headers=headers).status_code == 401


def test_disabled_user_loses_access(client):
    headers = as_role(client, "analyst")
    with Session(client.app.state.engine) as session:
        session.scalar(select(User).where(User.username == "analyst")).is_active = False
        session.commit()
    assert client.get("/api/v1/alerts", headers=headers).status_code == 401


def test_viewer_is_read_only(client):
    headers = as_role(client, "viewer")
    assert client.get("/api/v1/alerts", headers=headers).status_code == 200
    response = client.patch("/api/v1/alerts/1", json={"status": "acknowledged"}, headers=headers)
    assert response.status_code == 403


def test_alert_lifecycle_and_notes(client):
    headers = as_role(client, "analyst")

    def move(status):
        return client.patch("/api/v1/alerts/1", json={"status": status}, headers=headers)

    assert move("acknowledged").status_code == 200
    assert move("resolved").status_code == 200
    assert move("acknowledged").status_code == 409
    result = client.post("/api/v1/alerts/1/notes", json={"body": "checked"}, headers=headers)
    assert "analyst: checked" in result.json()["investigation_notes"]


def test_incident_workflow(client):
    headers = as_role(client, "analyst")
    created = client.post("/api/v1/incidents", headers=headers, json={
        "title": "Brute force", "severity": "high", "alert_ids": [1]})
    assert created.status_code == 201
    url = f"/api/v1/incidents/{created.json()['id']}"

    def change(**body):
        return client.patch(url, json=body, headers=headers)

    assert change(status="resolved").status_code == 409  # no resolution yet
    client.post(f"{url}/alerts", json={"alert_ids": [2]}, headers=headers)
    client.post(f"{url}/notes", json={"body": "looking"}, headers=headers)
    client.post(f"{url}/evidence", json={"reference": "journal 11:46"}, headers=headers)
    done = change(status="resolved", resolution="Lab test").json()
    assert done["resolved_at"] and len(done["alerts"]) == 2
    assert done["notes"][0]["author"] == "analyst"
    assert done["evidence_references"] == ["journal 11:46"]
    assert change(status="closed").status_code == 200
    assert client.post(f"{url}/notes", json={"body": "late"}, headers=headers).status_code == 409


def test_alert_cannot_join_two_incidents(client):
    headers = as_role(client, "analyst")
    body = {"title": "a", "severity": "low", "alert_ids": [1]}
    assert client.post("/api/v1/incidents", json=body, headers=headers).status_code == 201
    assert client.post("/api/v1/incidents", json=body, headers=headers).status_code == 409
    assert len(client.get("/api/v1/incidents", headers=headers).json()) == 1


def test_only_admin_changes_rules_and_reads_audit(client):
    analyst, admin = as_role(client, "analyst"), as_role(client, "admin")
    change = {"enabled": False}
    assert client.patch("/api/v1/rules/NG-001", json=change, headers=analyst).status_code == 403
    assert client.patch("/api/v1/rules/NG-001", json=change, headers=admin).status_code == 200
    assert client.get("/api/v1/audit", headers=analyst).status_code == 403
    actions = [a["action"] for a in client.get("/api/v1/audit", headers=admin).json()]
    assert "rule.changed" in actions and "auth.login" in actions


def test_login_is_unavailable_without_secret(migrated_url):
    app = create_app(Settings(_env_file=None, database_url=migrated_url,
                              detection_interval_seconds=0))
    with TestClient(app) as client:
        assert login(client, "admin").status_code == 503


def test_init_secret_runs_once(tmp_path):
    env = tmp_path / ".env"
    env.write_text("NOXGUARD_LOG_LEVEL=INFO")
    init_secret(env)
    first = env.read_text()
    init_secret(env)
    assert env.read_text() == first
    assert Settings(_env_file=env).jwt_secret is not None
