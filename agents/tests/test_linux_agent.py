"""All log lines here are synthetic test data."""
import pytest

from agents.common.config import AgentConfig, load_api_key, save_credentials
from agents.common.queue import EventQueue
from agents.common.sender import AuthError, Sender
from agents.linux.agent import collect
from agents.linux.parser import to_event


def entry(message, comm="sshd-session", cursor="c1", **extra):
    return {"__CURSOR": cursor, "__REALTIME_TIMESTAMP": "1700000000000000",
            "MESSAGE": message, "_COMM": comm, "PRIORITY": "6", **extra}


def test_ssh_failure():
    event = to_event(entry("Failed password for invalid user bob from 192.0.2.5 port 4000 ssh2"))
    assert (event["event_type"], event["username"], event["source_ip"]) == (
        "auth_failure", "bob", "192.0.2.5")


def test_ssh_key_success():
    event = to_event(entry("Accepted publickey for joker from 192.0.2.5 port 4000 ssh2: ED25519 SHA256:abc"))
    assert event["event_type"] == "auth_success"


def test_username_cannot_spoof_source_address():
    event = to_event(entry(
        "Failed password for invalid user x from 10.9.9.9 port 1 ssh2 from 192.0.2.5 port 4000 ssh2"))
    assert event["source_ip"] == "192.0.2.5"


def test_logger_cannot_fake_ssh_events():
    event = to_event(entry("Failed password for root from 192.0.2.5 port 1 ssh2", comm="logger"))
    assert event["event_type"] == "system_log"


def test_sudo_command_and_failure():
    ok = to_event(entry("  joker : TTY=pts/0 ; PWD=/home/joker ; USER=root ; COMMAND=/usr/bin/id", "sudo"))
    bad = to_event(entry("  joker : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id", "sudo"))
    assert ok["event_type"] == "sudo_command"
    assert ok["normalized_data"]["command"] == "/usr/bin/id"
    assert bad["event_type"] == "sudo_failure"


def test_new_user():
    event = to_event(entry("new user: name=eve, UID=1002, GID=1002, home=/home/eve", "useradd"))
    assert (event["event_type"], event["username"]) == ("user_created", "eve")


def test_binary_message_and_stable_id():
    first = to_event(entry([104, 105, 255]))
    assert first["raw_message"].startswith("hi")
    assert first["event_id"] == to_event(entry("x"))["event_id"]


def test_collect_saves_events_and_cursor(tmp_path):
    queue = EventQueue(tmp_path / "q.db")
    queue.add([], "start")
    read = lambda cursor, limit: [entry("hello", cursor="c2")]
    collect(queue, 10, 100, read)
    collect(queue, 10, 100, read)  # same entry again
    queue.close()
    queue = EventQueue(tmp_path / "q.db")
    assert (len(queue), queue.cursor()) == (1, "c2")
    queue.close()


@pytest.fixture
def queue(tmp_path):
    queue = EventQueue(tmp_path / "q.db")
    queue.add([to_event(entry("hello"))], "c1")
    yield queue
    queue.close()


@pytest.mark.parametrize("status", [0, 429, 500, 503])
def test_failed_send_keeps_events(queue, status):
    assert Sender(lambda *_: (status, None), queue, 10).flush() is False
    assert len(queue) == 1


def test_acknowledged_send_empties_queue(queue):
    reply = (200, {"accepted": ["a"], "duplicates": [], "rejected": []})
    assert Sender(lambda *_: reply, queue, 10).flush() is True
    assert len(queue) == 0


def test_refused_key_stops_and_keeps_events(queue):
    with pytest.raises(AuthError):
        Sender(lambda *_: (401, None), queue, 10).flush()
    assert len(queue) == 1


def test_plain_http_is_refused_except_locally():
    with pytest.raises(ValueError):
        AgentConfig(server_url="http://192.0.2.1:8000")
    AgentConfig(server_url="http://127.0.0.1:8000")


def test_kernel_noise_is_dropped_but_firewall_and_critical_are_kept():
    def kernel(message, priority="3"):
        return to_event(entry(message, comm="", _TRANSPORT="kernel", PRIORITY=priority))

    assert kernel("rcu: rcu_preempt kthread timer wakeup didn't happen") is None
    assert kernel("IN=eth1 OUT= SRC=192.0.2.5 DST=192.0.2.6 PROTO=TCP", "4")
    assert kernel("Kernel panic - not syncing", "0")
    assert to_event(entry("canary thread starving", comm="rtkit-daemon")) is None


def test_firewall_log_only_trusted_from_kernel():
    line = "NOXGUARD IN=eth1 OUT= SRC=192.0.2.5 DST=192.0.2.6 PROTO=TCP SPT=5 DPT=22"
    real = to_event(entry(line, comm="", _TRANSPORT="kernel", PRIORITY="4"))
    fake = to_event(entry(line, comm="logger"))
    assert real["event_type"] == "firewall_log"
    assert real["normalized_data"]["dest_port"] == 22
    assert (real["source_ip"], real["destination_ip"]) == ("192.0.2.5", "192.0.2.6")
    assert fake["event_type"] == "system_log"


def test_damaged_credentials_give_a_clear_message(tmp_path):
    save_credentials(tmp_path, "id", "key")
    assert load_api_key(tmp_path) == "key"
    (tmp_path / "credentials.json").write_text("")
    with pytest.raises(SystemExit, match="damaged"):
        load_api_key(tmp_path)
