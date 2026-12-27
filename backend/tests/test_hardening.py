"""Threat intelligence, user management and retention."""
import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.cli import create_enrollment_token, create_user, purge_events
from app.core.config import Settings
from app.core.rate_limit import RateLimiter
from app.main import create_app
from app.models import Event
from app.services import intel

PASSWORD = "correct-horse-battery"


def make_app(url, **extra):
    return create_app(Settings(_env_file=None, database_url=url,
                               jwt_secret="test-only-" + "x" * 40,
                               detection_interval_seconds=0, **extra))


@pytest.fixture
def client(migrated_url):
    create_user(migrated_url, "admin", PASSWORD, "admin")
    with TestClient(make_app(migrated_url, abuseipdb_api_key="test-key")) as client:
        token = client.post("/api/v1/auth/login",
                            json={"username": "admin", "password": PASSWORD}).json()["access_token"]
        client.admin = {"Authorization": f"Bearer {token}"}
        yield client


def send_failures(client, url, count, ip):
    token = create_enrollment_token(url, 5)
    key = client.post("/api/v1/agents/register", json={
        "enrollment_token": token, "hostname": "h", "operating_system": "linux",
        "agent_version": "1"}).json()["api_key"]
    events = [{"event_id": str(uuid.uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
               "source": "s", "event_type": "auth_failure", "event_category": "authentication",
               "username": "u", "source_ip": ip, "raw_message": "synthetic",
               "normalized_data": {"service": "ssh"}} for _ in range(count)]
    client.post("/api/v1/events", json={"events": events},
                headers={"Authorization": f"Bearer {key}"})


@pytest.mark.parametrize("ip,expected", [
    ("8.8.8.8", "public"), ("192.168.56.101", "private"), ("127.0.0.1", "loopback"),
    ("::ffff:10.0.0.1", "private"), ("nonsense", "invalid"),
])
def test_address_scope(ip, expected):
    assert intel.scope(ip) == expected


def test_lookup_is_cached_and_private_addresses_are_never_sent(client, monkeypatch):
    sent = []
    monkeypatch.setattr(intel, "fetch",
                        lambda key, ip: sent.append(ip) or {"abuseConfidenceScore": 7})

    def check(ip):
        return client.post("/api/v1/intel/lookup", json={"ip": ip}, headers=client.admin)

    assert check("192.168.1.1").status_code == 422
    assert check("8.8.8.8").json()["score"] == 7
    check("8.8.8.8")
    assert sent == ["8.8.8.8"]


def test_lookup_is_off_without_a_key(migrated_url):
    create_user(migrated_url, "admin", PASSWORD, "admin")
    with TestClient(make_app(migrated_url, abuseipdb_api_key="")) as client:
        token = client.post("/api/v1/auth/login",
                            json={"username": "admin", "password": PASSWORD}).json()["access_token"]
        response = client.post("/api/v1/intel/lookup", json={"ip": "8.8.8.8"},
                               headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 503


def test_suspicious_sources_are_summarised(client, migrated_url):
    send_failures(client, migrated_url, 5, "192.0.2.1")
    data = client.get("/api/v1/intel/sources", headers=client.admin).json()
    source = data["sources"][0]
    assert (source["ip"], source["failures"], source["alerts"]) == ("192.0.2.1", 5, 1)


def test_user_management(client):
    body = {"username": "analyst1", "password": PASSWORD, "role": "analyst"}
    created = client.post("/api/v1/users", json=body, headers=client.admin)
    assert created.status_code == 201 and "password" not in created.text
    assert client.post("/api/v1/users", json=body, headers=client.admin).status_code == 409
    login = client.post("/api/v1/auth/login",
                        json={"username": "analyst1", "password": PASSWORD}).json()
    analyst = {"Authorization": f"Bearer {login['access_token']}"}
    assert client.get("/api/v1/users", headers=analyst).status_code == 403
    assert client.patch("/api/v1/users/1", json={"is_active": False},
                        headers=client.admin).status_code == 409
    system = client.get("/api/v1/system", headers=client.admin).text
    assert "test-key" not in system and "test-only" not in system


def test_purge_keeps_alert_evidence(client, migrated_url):
    send_failures(client, migrated_url, 5, "192.0.2.1")  # raises a brute force alert
    send_failures(client, migrated_url, 1, "192.0.2.9")
    with Session(client.app.state.engine) as session:
        for event in session.scalars(select(Event)):
            event.received_at = event.received_at.replace(year=2020)
        session.commit()
    assert purge_events(migrated_url, 30) == 1
    with Session(client.app.state.engine) as session:
        assert session.scalar(select(func.count()).select_from(Event)) == 5


def test_rate_limiter_forgets_idle_keys():
    limiter = RateLimiter()
    for number in range(10_001):
        limiter.allow(str(number), 1, window=0)
    limiter.allow("last", 1, window=0)
    assert len(limiter._hits) == 1
