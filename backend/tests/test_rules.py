"""Rule logic with synthetic events; no database."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.core.config import REPO_DIR
from app.detection.rules import Rule, evidence, group_key, load_rules, matches

RULES = {r.id: r for r in load_rules(REPO_DIR / "rules")}
START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def event(second, event_type="auth_failure", **values):
    defaults = dict(agent_id="a", operating_system="linux", username="u",
                    source_ip="192.0.2.1", raw_message="", normalized_data={"service": "ssh"})
    return SimpleNamespace(timestamp=START + timedelta(seconds=second),
                           event_type=event_type, **{**defaults, **values})


def fires(rule_id, events):
    return evidence(RULES[rule_id], events[-1], events, [e.timestamp for e in events])


def test_all_ten_scenarios_are_defined():
    assert {f"NG-{n:03}" for n in range(1, 11)} <= set(RULES)


def test_brute_force_needs_threshold_inside_window():
    assert fires("NG-001", [event(i) for i in range(4)]) is None
    assert len(fires("NG-001", [event(i) for i in range(5)])) == 5
    assert fires("NG-001", [event(i * 60) for i in range(5)]) is None


def test_success_after_failures():
    failures = [event(i) for i in range(3)]
    assert fires("NG-003", failures + [event(10, "auth_success")])
    assert fires("NG-003", failures[:2] + [event(10, "auth_success")]) is None


def test_port_scan_counts_different_ports():
    def probe(i, port):
        return event(i, "firewall_log", normalized_data={"dest_port": port})

    assert fires("NG-007", [probe(i, 22) for i in range(30)]) is None
    assert fires("NG-007", [probe(i, i) for i in range(15)])


@pytest.mark.parametrize("script,expected", [
    ("[Convert]::FromBase64String('eA==')", True), ("Get-Date", False),
])
def test_powershell_pattern(script, expected):
    item = event(0, "powershell_script", raw_message=script)
    assert matches(item, RULES["NG-006"].match) is expected


def test_missing_group_value_is_not_correlated():
    assert group_key(event(0, source_ip=None), RULES["NG-001"]) is None


def test_unknown_field_is_rejected():
    with pytest.raises(ValueError):
        Rule(id="NG-099", name="x", description="x", severity="low", match={"nope": 1})
