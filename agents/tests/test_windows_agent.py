"""All event XML here is synthetic test data."""
from agents.common.config import AgentConfig, save_credentials
from agents.common.queue import EventQueue
from agents.common.runner import run
from agents.windows.collector import Collector
from agents.windows.parser import to_event


def xml(code, record=10, channel="Security", level="0", **data):
    fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        f"<Provider Name='test'/><EventID>{code}</EventID><Level>{level}</Level>"
        "<TimeCreated SystemTime='2026-01-01T10:00:00.1234567Z'/>"
        f"<EventRecordID>{record}</EventRecordID><Channel>{channel}</Channel>"
        f"<Computer>PC</Computer></System><EventData>{fields}</EventData></Event>")


def test_failed_logon():
    event = to_event(xml(4625, TargetUserName="bob", IpAddress="192.0.2.7", LogonType="3"))
    assert (event["event_type"], event["username"], event["source_ip"],
            event["source_event_code"]) == ("auth_failure", "bob", "192.0.2.7", "4625")


def test_service_logons_are_skipped():
    assert to_event(xml(4624, TargetUserName="SYSTEM", LogonType="5")) is None
    assert to_event(xml(4624, TargetUserName="PC$", LogonType="3")) is None
    assert to_event(xml(4624, TargetUserName="alice", LogonType="2"))


def test_adding_to_administrators_is_high():
    event = to_event(xml(4732, SubjectUserName="alice", TargetUserName="Administrators",
                         TargetSid="S-1-5-32-544"))
    assert (event["severity"], event["username"]) == ("high", "alice")


def test_powershell_script_block():
    event = to_event(xml(4104, level="3", ScriptBlockText="Get-Date"))
    assert (event["raw_message"], event["severity"]) == ("Get-Date", "medium")


def test_broken_xml_is_ignored():
    assert to_event("<not xml") is None


class FakeReader:
    def __init__(self):
        self.newest, self.events = 5, []

    def latest(self, channel):
        if channel != "Security":
            raise OSError("no such channel")
        return self.newest

    def read_after(self, channel, after, codes, limit):
        return self.events


def test_collector_checkpoints_and_skips_missing_channels(tmp_path):
    reader, queue = FakeReader(), EventQueue(tmp_path / "q.db")
    collector = Collector(reader, OSError, 100, 1000)
    collector(queue)
    assert len(queue) == 0  # first run takes no history
    reader.newest = 12
    reader.events = [xml(4625, 11, TargetUserName="bob"),
                     xml(4624, 12, TargetUserName="SYSTEM", LogonType="5")]
    collector(queue)
    assert len(queue) == 1
    assert '"Security": 12' in queue.cursor()
    reader.newest, reader.events = 2, []
    collector(queue)
    assert '"Security": 0' in queue.cursor()
    queue.close()


def test_one_cycle_sends_heartbeat_and_events(tmp_path):
    calls = []

    class FakeTransport:
        def post(self, path, body):
            calls.append(path)
            return 200, {"accepted": [], "duplicates": [], "rejected": []}

        def close(self):
            pass

    def collect(queue):
        queue.add([{"event_id": "x"}], "c")
        return 1

    save_credentials(tmp_path, "id", "key")
    config = AgentConfig(server_url="https://192.0.2.1:8000", state_dir=tmp_path)
    run(config, collect, "0.1.0", True, lambda *_: FakeTransport())
    assert calls == ["/api/v1/agents/heartbeat", "/api/v1/events"]
