"""Dashboard endpoints, live updates and security headers."""
import uuid

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.cli import create_enrollment_token, create_user
from app.core.config import Settings
from app.main import create_app

PASSWORD = "correct-horse-battery"


@pytest.fixture
def client(migrated_url):
    app = create_app(Settings(_env_file=None, database_url=migrated_url,
                              jwt_secret="test-only-" + "x" * 40,
                              detection_interval_seconds=0))
    for role in ("admin", "viewer"):
        create_user(migrated_url, role, PASSWORD, role)
    with TestClient(app) as client:
        token = create_enrollment_token(migrated_url, 5)
        key = client.post("/api/v1/agents/register", json={
            "enrollment_token": token, "hostname": "test-host",
            "operating_system": "linux", "agent_version": "1"}).json()["api_key"]
        client.post("/api/v1/events", headers={"Authorization": f"Bearer {key}"}, json={
            "events": [{"event_id": str(uuid.uuid4()), "timestamp": "2026-01-01T00:00:00Z",
                        "source": "s", "event_type": "system_log", "event_category": "system",
                        "raw_message": "disk 100% full"}]})
        yield client


def token_for(client, role):
    return client.post("/api/v1/auth/login",
                       json={"username": role, "password": PASSWORD}).json()["access_token"]


def as_role(client, role):
    return {"Authorization": f"Bearer {token_for(client, role)}"}


def test_event_search_treats_wildcards_literally(client):
    headers = as_role(client, "viewer")
    assert len(client.get("/api/v1/events?q=100%25", headers=headers).json()) == 1
    assert client.get("/api/v1/events?q=d_sk", headers=headers).json() == []
    detail = client.get("/api/v1/events/1", headers=headers).json()
    assert detail["message"] == "disk 100% full"


@pytest.mark.parametrize("path", ["/api/v1/events", "/api/v1/agents", "/api/v1/stats"])
def test_dashboard_data_needs_login(client, path):
    assert client.get(path).status_code == 401
    assert client.get(path, headers=as_role(client, "viewer")).status_code == 200


def test_only_admin_removes_agents(client):
    viewer, admin = as_role(client, "viewer"), as_role(client, "admin")
    agent = client.get("/api/v1/agents", headers=admin).json()[0]
    url, body = f"/api/v1/agents/{agent['id']}", {"is_active": False}
    assert client.patch(url, json=body, headers=viewer).status_code == 403
    assert client.patch(url, json=body, headers=admin).status_code == 200
    assert client.get("/api/v1/agents", headers=admin).json()[0]["status"] == "removed"


def test_rule_simulation_stores_nothing(client):
    admin = as_role(client, "admin")
    event = {"event_type": "user_created", "username": "x"}
    result = client.post("/api/v1/rules/NG-005/test", headers=admin, json={"events": [event]})
    assert result.json() == {"fired": True, "matched_events": 1}
    assert client.get("/api/v1/alerts", headers=admin).json() == []


def test_websocket_sends_state_to_a_logged_in_user(client):
    with client.websocket_connect("/api/v1/ws") as socket:
        socket.send_text(token_for(client, "viewer"))
        assert socket.receive_json()["events"] == 1


def test_websocket_refuses_a_bad_token(client):
    with client.websocket_connect("/api/v1/ws") as socket:
        socket.send_text("forged")
        with pytest.raises(WebSocketDisconnect):
            socket.receive_json()


def test_dashboard_is_served_with_security_headers(client):
    response = client.get("/")
    assert response.status_code == 200 and "NOXGUARD" in response.text
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert "javascript" in client.get("/js/app.js").headers["content-type"]
