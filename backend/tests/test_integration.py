"""Real Linux agent code against the real API: journal entry to alert.

Only the journal reader and the network are replaced. Log lines are synthetic.
"""
import sys
import time

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cli import create_enrollment_token
from app.core.config import REPO_DIR, Settings
from app.main import create_app
from app.models import Alert

sys.path.insert(0, str(REPO_DIR))

from agents.common.queue import EventQueue  # noqa: E402
from agents.common.sender import Sender  # noqa: E402
from agents.linux.agent import collect  # noqa: E402


def journal(number):
    return {
        "__CURSOR": f"cursor-{number}",
        "__REALTIME_TIMESTAMP": str(int(time.time() * 1_000_000)),
        "MESSAGE": "Failed password for invalid user x from 192.0.2.5 port 4000 ssh2",
        "_COMM": "sshd-session", "PRIORITY": "6",
    }


def test_agent_to_alert(migrated_url, tmp_path):
    app = create_app(Settings(_env_file=None, database_url=migrated_url,
                              detection_interval_seconds=0))
    with TestClient(app) as client:
        key = client.post("/api/v1/agents/register", json={
            "enrollment_token": create_enrollment_token(migrated_url, 5),
            "hostname": "h", "operating_system": "linux", "agent_version": "1",
        }).json()["api_key"]

        def post(path, body):
            response = client.post(path, json=body,
                                   headers={"Authorization": f"Bearer {key}"})
            return response.status_code, response.json()

        queue = EventQueue(tmp_path / "queue.db")
        queue.add([], "start")
        collect(queue, 100, 1000, lambda cursor, limit: [journal(n) for n in range(6)])
        assert Sender(post, queue, 100).flush() is True
        assert len(queue) == 0
        queue.close()
        with Session(app.state.engine) as session:
            titles = [a.title for a in session.scalars(select(Alert))]
    assert titles == ["SSH brute force on h (192.0.2.5)"]
