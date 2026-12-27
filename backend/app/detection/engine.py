"""Run rules against stored events and create or extend alerts."""
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.detection.rules import Rule, evidence, group_key, matches
from app.models import Agent, Alert, AlertEvent, DetectionRule, Event

logger = logging.getLogger(__name__)
OPEN_STATUSES = ("new", "acknowledged", "investigating")
MAX_EVIDENCE = 500


@dataclass
class Active:
    rule: Rule  # with any database overrides applied
    row_id: int


def sync_rules(session: Session, rules: list[Rule]) -> None:
    """Add new rules; keep the operator's enable and threshold choices."""
    existing = {r.rule_id: r for r in session.scalars(select(DetectionRule))}
    for rule in rules:
        row = existing.get(rule.id)
        if row is None:
            row = DetectionRule(rule_id=rule.id, enabled=rule.enabled,
                                suppression_seconds=rule.suppression_seconds)
            session.add(row)
        row.name, row.description, row.severity = rule.name, rule.description, rule.severity
    session.commit()


def active_rules(session: Session, rules: list[Rule]) -> list[Active]:
    rows = {r.rule_id: r for r in session.scalars(select(DetectionRule))}
    if any(rule.id not in rows for rule in rules):
        sync_rules(session, rules)
        return active_rules(session, rules)
    result = []
    for rule in rules:
        row = rows[rule.id]
        if not row.enabled:
            continue
        changes = {"suppression_seconds": row.suppression_seconds}
        if row.threshold is not None:
            changes["threshold"] = row.threshold
        if row.window_seconds is not None:
            changes["window_seconds"] = row.window_seconds
        result.append(Active(rule.model_copy(update=changes), row.id))
    return result


def process_events(session: Session, rules: list[Rule], agent_id: str,
                   event_ids: list[str]) -> None:
    if not event_ids:
        return
    new = list(session.scalars(
        select(Event).where(Event.agent_id == agent_id, Event.event_id.in_(event_ids))
        .order_by(Event.timestamp, Event.id)))
    for active in active_rules(session, rules):
        rule = active.rule
        if rule.type == "heartbeat":
            continue
        groups: dict[tuple, list[Event]] = {}
        for event in new:
            key = group_key(event, rule)
            if key is not None and matches(event, rule.match):
                groups.setdefault(key, []).append(event)
        for key, triggers in groups.items():
            window = _window(session, rule, key, triggers)
            times = [e.timestamp for e in window]
            for trigger in triggers:
                found = evidence(rule, trigger, window, times)
                if found:
                    _raise_alert(session, active, key, trigger, found)


def _window(session, rule: Rule, key: tuple, triggers: list[Event]) -> list[Event]:
    """One query per rule and group, covering every trigger's window."""
    query = select(Event).where(
        Event.timestamp >= triggers[0].timestamp - timedelta(seconds=rule.window_seconds),
        Event.timestamp <= triggers[-1].timestamp,
    )
    for name, value in zip(rule.group_by, key):
        if not name.startswith("normalized_data."):
            query = query.where(getattr(Event, name) == value)
    types = [c.get("event_type") for c in (rule.match, rule.preceded_by or {}) if c]
    if types and all(isinstance(t, str) for t in types):
        query = query.where(Event.event_type.in_(types))
    rows = session.scalars(query.order_by(Event.timestamp, Event.id))
    return [e for e in rows if group_key(e, rule) == key]


def _raise_alert(session, active: Active, key: tuple, trigger: Event,
                 found: list[Event]) -> None:
    rule = active.rule
    dedup = "|".join([rule.id, *map(str, key)])[:255]
    alert = session.scalar(
        select(Alert).where(Alert.dedup_key == dedup).order_by(Alert.id.desc()).limit(1))
    if alert is not None:
        last: datetime | None = session.scalar(
            select(func.max(Event.timestamp))
            .join(AlertEvent, AlertEvent.event_id == Event.id)
            .where(AlertEvent.alert_id == alert.id))
        gap = timedelta(seconds=rule.suppression_seconds)
        recent = last is not None and abs(trigger.timestamp - last) <= gap
        if recent and alert.status == "false_positive":
            return
        if not recent or alert.status not in OPEN_STATUSES:
            alert = None
    if alert is None:
        subject = ", ".join(str(v) for n, v in zip(rule.group_by, key) if n != "agent_id")
        title = f"{rule.name} on {trigger.hostname}" + (f" ({subject})" if subject else "")
        alert = Alert(rule_id=active.row_id, agent_id=trigger.agent_id,
                      title=title[:200], description=rule.description,
                      severity=rule.severity, dedup_key=dedup)
        session.add(alert)
        session.flush()
        logger.warning("ALERT %s [%s] %s", rule.id, rule.severity, alert.title)
    linked = set(session.scalars(
        select(AlertEvent.event_id).where(AlertEvent.alert_id == alert.id)))
    for event in found:
        if event.id not in linked and len(linked) < MAX_EVIDENCE:
            session.add(AlertEvent(alert_id=alert.id, event_id=event.id))
            linked.add(event.id)
    session.flush()


def check_heartbeats(session: Session, rules: list[Rule], timeout_seconds: int) -> None:
    """One alert per outage for each agent that stopped reporting."""
    cutoff = utcnow() - timedelta(seconds=timeout_seconds)
    for active in active_rules(session, rules):
        rule = active.rule
        if rule.type != "heartbeat":
            continue
        silent = session.scalars(select(Agent).where(
            Agent.is_active.is_(True), Agent.last_heartbeat_at < cutoff))
        for agent in list(silent):
            dedup = f"{rule.id}|{agent.id}"
            reported = session.scalar(select(Alert.id).where(
                Alert.dedup_key == dedup,
                Alert.detected_at > agent.last_heartbeat_at).limit(1))
            if reported is None:
                session.add(Alert(
                    rule_id=active.row_id, agent_id=agent.id,
                    title=f"{rule.name}: {agent.hostname}"[:200],
                    description=rule.description, severity=rule.severity,
                    dedup_key=dedup))
                logger.warning("ALERT %s [%s] %s", rule.id, rule.severity, agent.hostname)
    session.commit()
