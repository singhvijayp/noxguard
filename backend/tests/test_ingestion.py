import json
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cli import create_enrollment_token
from app.core.config import Settings
from app.main import create_app
from app.models import Agent, Event


@pytest.fixture
def client(migrated_url):
    app = create_app(Settings(_env_file=None, database_url=migrated_url))
    with TestClient(app) as client:
        yield client


def registration(token):
    return {"enrollment_token": token, "hostname": "test-host",
            "operating_system": "linux", "agent_version": "0.1.0"}


@pytest.fixture
def auth(client, migrated_url):
    token = create_enrollment_token(migrated_url, 5)
    response = client.post("/api/v1/agents/register", json=registration(token))
    assert response.status_code == 201
    return {"Authorization": f"Bearer {response.json()['api_key']}"}


def event(**changes):
    """Synthetic data for tests only."""
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": "2026-01-01T10:00:00+05:30",
        "source": "sshd",
        "event_type": "auth_failure",
        "event_category": "authentication",
        "source_ip": "::ffff:192.0.2.10",
        "raw_message": "synthetic test message",
        **changes,
    }


def send(client, auth, *events):
    return client.post("/api/v1/events", json={"events": list(events)}, headers=auth)


def test_token_works_only_once(client, migrated_url):
    token = create_enrollment_token(migrated_url, 5)
    body = registration(token)
    assert client.post("/api/v1/agents/register", json=body).status_code == 201
    assert client.post("/api/v1/agents/register", json=body).status_code == 401


def test_expired_token_is_refused(client, migrated_url):
    token = create_enrollment_token(migrated_url, -1)
    response = client.post("/api/v1/agents/register", json=registration(token))
    assert response.status_code == 401


def test_validation_errors_do_not_echo_input(client):
    body = registration("secret-value-that-must-not-echo")
    body["operating_system"] = "plan9"
    response = client.post("/api/v1/agents/register", json=body)
    assert response.status_code == 422
    assert "secret-value" not in response.text


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong"}])
def test_events_require_valid_key(client, headers):
    assert send(client, headers, event()).status_code == 401


def test_repeated_bad_keys_are_throttled(client):
    codes = [send(client, {}, event()).status_code for _ in range(21)]
    assert codes[-1] == 429


def test_disabled_agent_is_refused(client, auth, migrated_url):
    with Session(client.app.state.engine) as session:
        session.scalar(select(Agent)).is_active = False
        session.commit()
    assert send(client, auth, event()).status_code == 401


def test_heartbeat_is_recorded(client, auth):
    response = client.post("/api/v1/agents/heartbeat",
                           json={"agent_version": "0.1.1"}, headers=auth)
    assert response.status_code == 200
    with Session(client.app.state.engine) as session:
        agent = session.scalar(select(Agent))
        assert agent.last_heartbeat_at is not None
        assert agent.agent_version == "0.1.1"


def test_event_is_stored_and_normalized(client, auth):
    response = send(client, auth, event(username="  "))
    assert response.status_code == 200
    assert len(response.json()["accepted"]) == 1
    with Session(client.app.state.engine) as session:
        stored = session.scalar(select(Event))
        assert stored.hostname == "test-host"
        assert stored.source_ip == "192.0.2.10"
        assert stored.username is None
        assert stored.timestamp.hour == 4  # converted to UTC


def test_retries_are_not_stored_twice(client, auth):
    item = event()
    send(client, auth, item)
    result = send(client, auth, item, item).json()
    assert result["accepted"] == []
    assert len(result["duplicates"]) == 2


@pytest.mark.parametrize("bad", [
    "not an object",
    event(timestamp="2026-01-01T10:00:00"),
    event(source_ip="999.1.1.1"),
    event(hostname="spoofed"),
    event(**{"\ud800": 1}),
    event(raw_message="x" * 9000),
    event(raw_message="\ud800"),
    event(timestamp="0001-01-01T00:00:00+05:30"),
])
def test_bad_event_does_not_block_good_one(client, auth, bad):
    good = event()
    # Encoded by hand so that invalid unicode reaches the server.
    response = client.post(
        "/api/v1/events",
        content=json.dumps({"events": [bad, good]}),
        headers={**auth, "Content-Type": "application/json"},
    )
    assert response.status_code == 200
    assert response.json()["accepted"] == [good["event_id"]]
    assert response.json()["rejected"][0]["index"] == 0


def test_oversized_batch_and_body_are_refused(client, auth):
    assert send(client, auth, *[event() for _ in range(501)]).status_code == 422
    response = client.post("/api/v1/events", content=b"x" * (5 * 1024 * 1024 + 1),
                           headers=auth)
    assert response.status_code == 413
