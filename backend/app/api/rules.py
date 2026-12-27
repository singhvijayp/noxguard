"""Detection rule settings and the audit trail."""
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import admin_only, can_read, can_write, get_session
from app.db.base import utcnow
from app.detection.rules import evidence, group_key, matches
from app.models import AuditLog, DetectionRule, User
from app.schemas.soc import RuleUpdate, Strict
from app.services.audit import audit

router = APIRouter(prefix="/api/v1", tags=["administration"])


def show(rule: DetectionRule) -> dict:
    return {"rule_id": rule.rule_id, "name": rule.name, "description": rule.description,
            "severity": rule.severity, "enabled": rule.enabled,
            "threshold_override": rule.threshold}


@router.get("/rules")
def list_rules(_user: User = Depends(can_read), session: Session = Depends(get_session)):
    return [show(r) for r in session.scalars(
        select(DetectionRule).order_by(DetectionRule.rule_id))]


@router.patch("/rules/{rule_id}")
def update_rule(
    rule_id: str,
    body: RuleUpdate,
    user: User = Depends(admin_only),
    session: Session = Depends(get_session),
):
    rule = session.scalar(select(DetectionRule).where(DetectionRule.rule_id == rule_id))
    if rule is None:
        raise HTTPException(404, "Rule not found")
    changes = body.model_dump(exclude_none=True)
    for name, value in changes.items():
        setattr(rule, name, value)
    if changes:
        audit(session, user.id, "rule.changed", "rule", rule.rule_id, **changes)
    session.commit()
    return show(rule)


@router.get("/audit")
def audit_trail(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=1_000_000),
    _user: User = Depends(admin_only),
    session: Session = Depends(get_session),
):
    rows = session.execute(
        select(AuditLog, User.username)
        .outerjoin(User, AuditLog.user_id == User.id)
        .order_by(AuditLog.id.desc()).limit(limit).offset(offset))
    return [{"time": a.created_at, "user": name, "action": a.action,
             "target": f"{a.target_type}:{a.target_id}", "details": a.details}
            for a, name in rows]


class SampleEvent(Strict):
    offset_seconds: int = Field(default=0, ge=0, le=86_400)
    agent_id: str = "sample-agent"
    operating_system: str = "linux"
    event_type: str = Field(max_length=64)
    username: str | None = None
    source_ip: str | None = None
    raw_message: str = Field(default="", max_length=4096)
    normalized_data: dict[str, Any] = Field(default_factory=dict)


class SampleSet(Strict):
    events: list[SampleEvent] = Field(min_length=1, max_length=200)


def definition(request: Request, session: Session, rule_id: str):
    """The file rule with the operator's overrides applied."""
    rule = next((r for r in request.app.state.detector.rules if r.id == rule_id), None)
    if rule is None:
        raise HTTPException(404, "Rule not found")
    row = session.scalar(select(DetectionRule).where(DetectionRule.rule_id == rule_id))
    changes = {}
    if row is not None and row.threshold is not None:
        changes["threshold"] = row.threshold
    return rule.model_copy(update=changes)


@router.get("/rules/{rule_id}/definition")
def rule_definition(
    rule_id: str,
    request: Request,
    _user: User = Depends(can_read),
    session: Session = Depends(get_session),
):
    return definition(request, session, rule_id).model_dump()


@router.post("/rules/{rule_id}/test")
def test_rule(
    rule_id: str,
    body: SampleSet,
    request: Request,
    _user: User = Depends(can_write),
    session: Session = Depends(get_session),
):
    """Simulation only: nothing is stored and no alert is raised."""
    rule = definition(request, session, rule_id)
    if rule.type == "heartbeat":
        raise HTTPException(409, "Heartbeat rules cannot be tested with events")
    start = utcnow()
    events = sorted(
        (SimpleNamespace(timestamp=start + timedelta(seconds=e.offset_seconds),
                         **e.model_dump(exclude={"offset_seconds"}),
                         event_category="sample", destination_ip=None,
                         source_event_code=None) for e in body.events),
        key=lambda e: e.timestamp)
    for trigger in events:
        key = group_key(trigger, rule)
        if key is None or not matches(trigger, rule.match):
            continue
        window = [e for e in events if group_key(e, rule) == key]
        found = evidence(rule, trigger, window, [e.timestamp for e in window])
        if found:
            return {"fired": True, "matched_events": len(found)}
    return {"fired": False, "matched_events": 0}
