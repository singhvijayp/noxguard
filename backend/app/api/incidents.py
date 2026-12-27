from fastapi import APIRouter, Depends, HTTPException, Path, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import can_read, can_write, get_session
from app.db.base import utcnow
from app.models import Alert, Incident, IncidentNote, User
from app.schemas.soc import (
    AlertLinks, Evidence, IncidentCreate, IncidentStatus, IncidentUpdate, Note,
)
from app.services.audit import audit

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])

TRANSITIONS = {
    "open": {"investigating", "resolved"},
    "investigating": {"resolved"},
    "resolved": {"investigating", "closed"},
    "closed": set(),
}


def summary(incident: Incident) -> dict:
    return {"id": incident.id, "title": incident.title, "severity": incident.severity,
            "status": incident.status, "created_at": incident.created_at,
            "resolved_at": incident.resolved_at}


def detail(session: Session, incident: Incident) -> dict:
    alerts = session.scalars(
        select(Alert).where(Alert.incident_id == incident.id).order_by(Alert.id))
    notes = session.execute(
        select(IncidentNote, User.username)
        .join(User, IncidentNote.author_id == User.id)
        .where(IncidentNote.incident_id == incident.id).order_by(IncidentNote.id))
    return {
        **summary(incident),
        "description": incident.description,
        "resolution": incident.resolution,
        "evidence_references": incident.evidence_references,
        "alerts": [{"id": a.id, "title": a.title, "severity": a.severity,
                    "status": a.status} for a in alerts],
        "notes": [{"author": name, "body": n.body, "created_at": n.created_at}
                  for n, name in notes],
    }


def find(session: Session, incident_id: int) -> Incident:
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(404, "Incident not found")
    return incident


def find_editable(session: Session, incident_id: int) -> Incident:
    incident = find(session, incident_id)
    if incident.status == "closed":
        raise HTTPException(409, "Closed incidents cannot be changed")
    return incident


def link(session: Session, incident: Incident, alert_ids: list[int]) -> None:
    for alert_id in set(alert_ids):
        alert = session.get(Alert, alert_id)
        if alert is None:
            raise HTTPException(404, f"Alert {alert_id} not found")
        if alert.incident_id not in (None, incident.id):
            raise HTTPException(409, f"Alert {alert_id} belongs to another incident")
        alert.incident_id = incident.id


IncidentPath = Path(ge=1, le=2_147_483_647)


@router.get("")
def list_incidents(
    status: IncidentStatus | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
    _user: User = Depends(can_read),
    session: Session = Depends(get_session),
):
    query = select(Incident)
    if status:
        query = query.where(Incident.status == status)
    query = query.order_by(Incident.id.desc()).limit(limit).offset(offset)
    return [summary(i) for i in session.scalars(query)]


@router.post("", status_code=201)
def create_incident(
    body: IncidentCreate,
    user: User = Depends(can_write),
    session: Session = Depends(get_session),
):
    incident = Incident(title=body.title, description=body.description,
                        severity=body.severity, created_by=user.id)
    session.add(incident)
    session.flush()
    link(session, incident, body.alert_ids)  # an error here saves nothing
    audit(session, user.id, "incident.created", "incident", incident.id,
          alerts=sorted(set(body.alert_ids)))
    session.commit()
    return detail(session, incident)


@router.get("/{incident_id}")
def get_incident(
    incident_id: int = IncidentPath,
    _user: User = Depends(can_read),
    session: Session = Depends(get_session),
):
    return detail(session, find(session, incident_id))


@router.patch("/{incident_id}")
def update_incident(
    body: IncidentUpdate,
    incident_id: int = IncidentPath,
    user: User = Depends(can_write),
    session: Session = Depends(get_session),
):
    incident = find_editable(session, incident_id)
    changes = {}
    if body.resolution is not None:
        incident.resolution = body.resolution
        changes["resolution"] = "updated"
    if body.severity and body.severity != incident.severity:
        changes["severity"] = [incident.severity, body.severity]
        incident.severity = body.severity
    if body.status and body.status != incident.status:
        if body.status not in TRANSITIONS[incident.status]:
            raise HTTPException(409, f"Cannot change {incident.status} to {body.status}")
        if body.status == "resolved":
            if not incident.resolution:
                raise HTTPException(409, "Describe the resolution before resolving")
            incident.resolved_at = utcnow()
        elif body.status == "investigating":
            incident.resolved_at = None
        changes["status"] = [incident.status, body.status]
        incident.status = body.status
    if changes:
        audit(session, user.id, "incident.updated", "incident", incident.id, **changes)
    session.commit()
    return detail(session, incident)


@router.post("/{incident_id}/alerts")
def add_alerts(
    body: AlertLinks,
    incident_id: int = IncidentPath,
    user: User = Depends(can_write),
    session: Session = Depends(get_session),
):
    incident = find_editable(session, incident_id)
    link(session, incident, body.alert_ids)
    audit(session, user.id, "incident.alerts", "incident", incident.id,
          alerts=sorted(set(body.alert_ids)))
    session.commit()
    return detail(session, incident)


@router.post("/{incident_id}/notes", status_code=201)
def add_note(
    body: Note,
    incident_id: int = IncidentPath,
    user: User = Depends(can_write),
    session: Session = Depends(get_session),
):
    incident = find_editable(session, incident_id)
    session.add(IncidentNote(incident_id=incident.id, author_id=user.id, body=body.body))
    audit(session, user.id, "incident.note", "incident", incident.id)
    session.commit()
    return detail(session, incident)


@router.post("/{incident_id}/evidence", status_code=201)
def add_evidence(
    body: Evidence,
    incident_id: int = IncidentPath,
    user: User = Depends(can_write),
    session: Session = Depends(get_session),
):
    incident = find_editable(session, incident_id)
    if len(incident.evidence_references) >= 100:
        raise HTTPException(409, "Too many evidence references")
    # A new list, so the change to the JSON column is detected.
    incident.evidence_references = [*incident.evidence_references, body.reference]
    audit(session, user.id, "incident.evidence", "incident", incident.id)
    session.commit()
    return detail(session, incident)
