"""Rule definitions, matching and window logic. No database code here."""
import re
from bisect import bisect_left, bisect_right
from datetime import timedelta
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

EVENT_FIELDS = {
    "agent_id", "operating_system", "event_type", "event_category", "username",
    "source_ip", "destination_ip", "raw_message", "source_event_code",
}


def _check_field(name: str) -> None:
    if name not in EVENT_FIELDS and not name.startswith("normalized_data."):
        raise ValueError(f"unknown event field: {name}")


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^NG-\d{3}$")
    name: str = Field(max_length=128)
    description: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    type: Literal["threshold", "sequence", "heartbeat"] = "threshold"
    enabled: bool = True
    match: dict[str, Any] = Field(default_factory=dict)
    preceded_by: dict[str, Any] | None = None  # sequence rules only
    group_by: list[str] = Field(default_factory=lambda: ["agent_id"])
    distinct: str | None = None  # count different values instead of events
    threshold: int = Field(default=1, ge=1, le=100_000)
    window_seconds: int = Field(default=60, ge=1, le=86_400)
    suppression_seconds: int = Field(default=300, ge=0, le=86_400)

    @model_validator(mode="after")
    def check(self):
        if self.type == "sequence" and not self.preceded_by:
            raise ValueError("sequence rules need preceded_by")
        names = [*self.match, *(self.preceded_by or {}), *self.group_by]
        for name in names + ([self.distinct] if self.distinct else []):
            _check_field(name)
        for condition in [*self.match.values(), *(self.preceded_by or {}).values()]:
            if isinstance(condition, dict):
                if set(condition) != {"regex"}:
                    raise ValueError("only {regex: ...} conditions are supported")
                re.compile(condition["regex"])
        return self


def load_rules(folder: Path) -> list[Rule]:
    rules = []
    for path in sorted(folder.glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        rules += [Rule.model_validate(item) for item in data]
    if len({r.id for r in rules}) != len(rules):
        raise ValueError("duplicate rule id")
    return rules


def field(event, name: str):
    if name.startswith("normalized_data."):
        return (event.normalized_data or {}).get(name.split(".", 1)[1])
    return getattr(event, name, None)


def matches(event, conditions: dict[str, Any]) -> bool:
    for name, wanted in conditions.items():
        actual = field(event, name)
        if isinstance(wanted, dict):
            if not isinstance(actual, str) or not re.search(wanted["regex"], actual):
                return False
        elif isinstance(wanted, list):
            if actual not in wanted:
                return False
        elif actual != wanted:
            return False
    return True


def group_key(event, rule: Rule) -> tuple | None:
    """None means the event lacks a grouping value and cannot be correlated."""
    key = tuple(field(event, name) for name in rule.group_by)
    return None if any(value in (None, "") for value in key) else key


def evidence(rule: Rule, trigger, window: list, times: list) -> list | None:
    """Events proving the rule fired at `trigger`, or None.

    `window` holds same-group events sorted by time; `times` are their timestamps.
    """
    start = bisect_left(times, trigger.timestamp - timedelta(seconds=rule.window_seconds))
    recent = window[start:bisect_right(times, trigger.timestamp)]
    if rule.type == "sequence":
        before = [e for e in recent if e is not trigger and matches(e, rule.preceded_by)]
        return before + [trigger] if len(before) >= rule.threshold else None
    found = [e for e in recent if matches(e, rule.match)]
    if rule.distinct:
        values = {field(e, rule.distinct) for e in found} - {None}
        return found if len(values) >= rule.threshold else None
    return found if len(found) >= rule.threshold else None
