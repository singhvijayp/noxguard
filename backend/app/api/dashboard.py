"""Read endpoints for the dashboard, plus agent management."""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import admin_only, can_read, get_session
from app.db.base import utcnow
from app.models import Agent, Alert, DetectionRule, Event, Incident, User
from app.schemas.soc import Severity, Strict
from app.services.audit import audit

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


def event_row(event: Event) -> dict:
    return {"id": event.id, "timestamp": event.timestamp, "hostname": event.hostname,
            "operating_system": event.operating_system, "source": event.source,
            "event_type": event.event_type, "severity": event.severity,
            "username": event.username, "source_ip": event.source_ip,
            "message": event.raw_message[:200]}


@router.get("/events")
def list_events(
    q: str | None = Query(None, max_length=100),
    severity: Severity | None = None,
    event_type: str | None = Query(None, max_length=64),
    hostname: str | None = Query(None, max_length=255),
    before_id: int | None = Query(None, ge=1, le=2_147_483_647),
    limit: int = Query(100, ge=1, le=200),
    _user: User = Depends(can_read),
    session: Session = Depends(get_session),
):
    query = select(Event)
    if q:
        # autoescape keeps % and _ in the search text literal.
        query = query.where(or_(*(column.icontains(q, autoescape=True) for column in (
            Event.raw_message, Event.username, Event.source_ip))))
    for column, value in ((Event.severity, severity), (Event.event_type, event_type),
                          (Event.hostname, hostname)):
        if value:
            query = query.where(column == value)
    if before_id:
        query = query.where(Event.id < before_id)
    return [event_row(e) for e in session.scalars(query.order_by(Event.id.desc()).limit(limit))]


@router.get("/events/{event_id}")
def get_event(
    event_id: int = Path(ge=1, le=2_147_483_647),
    _user: User = Depends(can_read),
    session: Session = Depends(get_session),
):
    event = session.get(Event, event_id)
    if event is None:
        raise HTTPException(404, "Event not found")
    return {**event_row(event), "message": event.raw_message,
            "event_uuid": event.event_id, "received_at": event.received_at,
            "category": event.event_category, "destination_ip": event.destination_ip,
            "source_event_code": event.source_event_code,
            "normalized_data": event.normalized_data}


def connected_since(request: Request):
    return utcnow() - timedelta(seconds=request.app.state.settings.agent_timeout_seconds)


@router.get("/agents")
def list_agents(
    request: Request,
    _user: User = Depends(can_read),
    session: Session = Depends(get_session),
):
    day_ago = utcnow() - timedelta(hours=24)
    counts = dict(session.execute(
        select(Event.agent_id, func.count()).where(Event.timestamp >= day_ago)
        .group_by(Event.agent_id)).all())
    cutoff = connected_since(request)
    result = []
    for agent in session.scalars(select(Agent).order_by(Agent.created_at.desc())):
        seen = agent.last_heartbeat_at
        status = ("removed" if not agent.is_active else
                  "connected" if seen and seen >= cutoff else "disconnected")
        result.append({
            "id": agent.id, "hostname": agent.hostname,
            "operating_system": agent.operating_system, "ip_address": agent.ip_address,
            "agent_version": agent.agent_version, "last_heartbeat_at": seen,
            "status": status, "events_24h": counts.get(agent.id, 0)})
    return result


class AgentUpdate(Strict):
    is_active: bool


@router.patch("/agents/{agent_id}")
def update_agent(
    agent_id: str,
    body: AgentUpdate,
    user: User = Depends(admin_only),
    session: Session = Depends(get_session),
):
    agent = session.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(404, "Agent not found")
    agent.is_active = body.is_active  # an inactive agent's key stops working
    audit(session, user.id, "agent.updated", "agent", agent.id, is_active=body.is_active)
    session.commit()
    return {"id": agent.id, "is_active": agent.is_active}


def counts_by(session, column, *conditions, limit=None) -> list[list]:
    query = (select(column, func.count()).where(*conditions)
             .group_by(column).order_by(func.count().desc()))
    return [[key, total] for key, total in session.execute(query.limit(limit))]


def per_hour(session, column, since) -> list[list]:
    # "YYYY-MM-DD HH" in UTC; this cast works on SQLite and PostgreSQL.
    bucket = func.substr(cast(column, String), 1, 13)
    query = select(bucket, func.count()).where(column >= since).group_by(bucket).order_by(bucket)
    return [[key, total] for key, total in session.execute(query)]


@router.get("/stats")
def stats(
    request: Request,
    hours: int = Query(24, ge=1, le=168),
    _user: User = Depends(can_read),
    session: Session = Depends(get_session),
):
    now = utcnow()
    since = now - timedelta(hours=hours)
    unresolved = Alert.status.in_(("new", "acknowledged", "investigating"))

    def count(model, *conditions) -> int:
        return session.scalar(select(func.count()).select_from(model).where(*conditions))

    active = count(Agent, Agent.is_active.is_(True))
    connected = count(Agent, Agent.is_active.is_(True),
                      Agent.last_heartbeat_at >= connected_since(request))
    performance = session.execute(
        select(DetectionRule.rule_id, DetectionRule.name, func.count(Alert.id),
               func.count(Alert.id).filter(Alert.status == "false_positive"))
        .join(Alert, Alert.rule_id == DetectionRule.id)
        .where(Alert.detected_at >= since)
        .group_by(DetectionRule.rule_id, DetectionRule.name)
        .order_by(func.count(Alert.id).desc()))
    recent = session.scalars(select(Incident).order_by(Incident.id.desc()).limit(5))
    return {
        "hours": hours,
        "events_total": count(Event),
        "events_last_minute": count(Event, Event.received_at >= now - timedelta(minutes=1)),
        "alerts_total": count(Alert),
        "open_critical": count(Alert, unresolved, Alert.severity == "critical"),
        "open_high": count(Alert, unresolved, Alert.severity == "high"),
        "agents_connected": connected,
        "agents_disconnected": active - connected,
        "event_timeline": per_hour(session, Event.timestamp, since),
        "alert_timeline": per_hour(session, Alert.detected_at, since),
        "event_severity": counts_by(session, Event.severity, Event.timestamp >= since),
        "alert_severity": counts_by(session, Alert.severity, Alert.detected_at >= since),
        "event_types": counts_by(session, Event.event_type, Event.timestamp >= since, limit=10),
        "hosts": counts_by(session, Event.hostname, Event.timestamp >= since, limit=10),
        "rules": [{"rule_id": r, "name": n, "alerts": a, "false_positives": f}
                  for r, n, a, f in performance],
        "recent_incidents": [{"id": i.id, "title": i.title, "severity": i.severity,
                              "status": i.status} for i in recent],
    }
