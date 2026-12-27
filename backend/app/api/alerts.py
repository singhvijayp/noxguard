from fastapi import APIRouter, Depends, HTTPException, Path, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import can_read, can_write, get_session
from app.db.base import utcnow
from app.models import Alert, AlertEvent, DetectionRule, Event, User
from app.schemas.soc import AlertStatus, AlertUpdate, Note, Severity
from app.services.audit import audit

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])

TRANSITIONS = {
    "new": {"acknowledged", "investigating", "resolved", "false_positive"},
    "acknowledged": {"investigating", "resolved", "false_positive"},
    "investigating": {"resolved", "false_positive"},
    "resolved": {"investigating"},
    "false_positive": {"investigating"},
}
MAX_NOTES = 20_000


def summary(alert: Alert, rule_code: str) -> dict:
    return {"id": alert.id, "rule": rule_code, "title": alert.title,
            "severity": alert.severity, "status": alert.status,
            "agent_id": alert.agent_id, "incident_id": alert.incident_id,
            "detected_at": alert.detected_at}


def find(session: Session, alert_id: int) -> Alert:
    alert = session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, "Alert not found")
    return alert


def detail(session: Session, alert: Alert) -> dict:
    rule = session.get(DetectionRule, alert.rule_id)
    events = session.scalars(
        select(Event).join(AlertEvent, AlertEvent.event_id == Event.id)
        .where(AlertEvent.alert_id == alert.id).order_by(Event.timestamp).limit(500))
    return {
        **summary(alert, rule.rule_id),
        "description": alert.description,
        "investigation_notes": alert.investigation_notes,
        "events": [{
            "id": e.id, "timestamp": e.timestamp, "hostname": e.hostname,
            "event_type": e.event_type, "username": e.username,
            "source_ip": e.source_ip, "raw_message": e.raw_message,
        } for e in events],
    }


@router.get("")
def list_alerts(
    status: AlertStatus | None = None,
    severity: Severity | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
    _user: User = Depends(can_read),
    session: Session = Depends(get_session),
):
    query = select(Alert, DetectionRule.rule_id).join(
        DetectionRule, Alert.rule_id == DetectionRule.id)
    if status:
        query = query.where(Alert.status == status)
    if severity:
        query = query.where(Alert.severity == severity)
    rows = session.execute(query.order_by(Alert.id.desc()).limit(limit).offset(offset))
    return [summary(alert, code) for alert, code in rows]


@router.get("/{alert_id}")
def get_alert(
    alert_id: int = Path(ge=1, le=2_147_483_647),
    _user: User = Depends(can_read),
    session: Session = Depends(get_session),
):
    return detail(session, find(session, alert_id))


@router.patch("/{alert_id}")
def update_alert(
    body: AlertUpdate,
    alert_id: int = Path(ge=1, le=2_147_483_647),
    user: User = Depends(can_write),
    session: Session = Depends(get_session),
):
    alert = find(session, alert_id)
    if body.status not in TRANSITIONS[alert.status]:
        raise HTTPException(409, f"Cannot change {alert.status} to {body.status}")
    audit(session, user.id, "alert.status", "alert", alert.id,
          old=alert.status, new=body.status)
    alert.status = body.status
    session.commit()
    return detail(session, alert)


@router.post("/{alert_id}/notes", status_code=201)
def add_note(
    body: Note,
    alert_id: int = Path(ge=1, le=2_147_483_647),
    user: User = Depends(can_write),
    session: Session = Depends(get_session),
):
    alert = find(session, alert_id)
    line = f"[{utcnow():%Y-%m-%d %H:%M} UTC] {user.username}: {body.body}"
    notes = f"{alert.investigation_notes}\n{line}" if alert.investigation_notes else line
    if len(notes) > MAX_NOTES:
        raise HTTPException(409, "Notes are full; open an incident instead")
    alert.investigation_notes = notes
    audit(session, user.id, "alert.note", "alert", alert.id)
    session.commit()
    return detail(session, alert)
