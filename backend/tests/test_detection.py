"""End to end: ingestion to alert, with synthetic events."""
import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.cli import create_enrollment_token
from app.core.config import Settings
from app.db.base import utcnow
from app.main import create_app
from app.models import Agent, Alert, AlertEvent, DetectionRule


@pytest.fixture
def client(migrated_url):
    app = create_app(Settings(_env_file=None, database_url=migrated_url,
                              detection_interval_seconds=0))
    with TestClient(app) as client:
        token = create_enrollment_token(migrated_url, 5)
        key = client.post("/api/v1/agents/register", json={
            "enrollment_token": token, "hostname": "test-host",
            "operating_system": "linux", "agent_version": "1"}).json()["api_key"]
        client.headers["Authorization"] = f"Bearer {key}"
        yield client


def failures(client, count, start=0):
    events = [{
        "event_id": str(uuid.uuid4()),
        "timestamp": f"2026-01-01T10:00:{start + i:02}+00:00",
        "source": "sshd", "event_type": "auth_failure",
        "event_category": "authentication", "username": "u",
        "source_ip": "192.0.2.1", "raw_message": "synthetic",
        "normalized_data": {"service": "ssh"},
    } for i in range(count)]
    assert client.post("/api/v1/events", json={"events": events}).status_code == 200


def alerts(client):
    with Session(client.app.state.engine) as session:
        return [(a.status, session.scalar(select(func.count()).where(
            AlertEvent.alert_id == a.id))) for a in session.scalars(select(Alert))]


def test_brute_force_creates_one_growing_alert(client):
    failures(client, 4)
    assert alerts(client) == []
    failures(client, 1, start=4)
    failures(client, 3, start=5)
    assert alerts(client) == [("new", 8)]


def test_disabled_rule_is_silent(client):
    with Session(client.app.state.engine) as session:
        session.scalar(select(DetectionRule).where(
            DetectionRule.rule_id == "NG-001")).enabled = False
        session.commit()
    failures(client, 6)
    assert alerts(client) == []


def test_threshold_override_is_used(client):
    with Session(client.app.state.engine) as session:
        session.scalar(select(DetectionRule).where(
            DetectionRule.rule_id == "NG-001")).threshold = 2
        session.commit()
    failures(client, 2)
    assert len(alerts(client)) == 1


def test_disconnection_alerts_once_per_outage(client):
    with Session(client.app.state.engine) as session:
        session.scalar(select(Agent)).last_heartbeat_at = utcnow() - timedelta(minutes=10)
        session.commit()
    client.app.state.detector.heartbeats(120)
    client.app.state.detector.heartbeats(120)
    assert alerts(client) == [("new", 0)]


def test_false_positive_is_not_raised_again_at_once(client):
    failures(client, 5)
    with Session(client.app.state.engine) as session:
        session.scalar(select(Alert)).status = "false_positive"
        session.commit()
    failures(client, 2, start=5)
    assert alerts(client) == [("false_positive", 5)]
