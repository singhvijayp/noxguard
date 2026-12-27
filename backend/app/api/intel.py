"""Suspicious source analysis from our own events, plus optional reputation."""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from app.api.deps import can_read, can_write, get_session, limit
from app.db.base import utcnow
from app.models import AlertEvent, Event, User
from app.schemas.soc import Strict
from app.services import intel
from app.services.audit import audit

router = APIRouter(prefix="/api/v1/intel", tags=["threat intelligence"])
FAILURES = ("auth_failure", "invalid_user")


@router.get("/sources")
def sources(
    request: Request,
    hours: int = Query(24, ge=1, le=720),
    _user: User = Depends(can_read),
    session: Session = Depends(get_session),
):
    since = utcnow() - timedelta(hours=hours)
    recent = (Event.timestamp >= since, Event.source_ip.is_not(None))
    failures = func.count().filter(Event.event_type.in_(FAILURES))
    rows = session.execute(
        select(Event.source_ip, func.count(), failures,
               func.count().filter(Event.event_type == "auth_success"),
               func.count().filter(Event.event_type == "firewall_log"),
               func.count(distinct(Event.hostname)),
               func.min(Event.timestamp), func.max(Event.timestamp))
        .where(*recent).group_by(Event.source_ip)
        .order_by(failures.desc(), func.count().desc()).limit(100)).all()
    alert_counts = dict(session.execute(
        select(Event.source_ip, func.count(distinct(AlertEvent.alert_id)))
        .join(AlertEvent, AlertEvent.event_id == Event.id)
        .where(*recent).group_by(Event.source_ip)).all())
    return {
        "reputation_enabled": request.app.state.settings.abuseipdb_api_key is not None,
        "sources": [{
            "ip": ip, "scope": intel.scope(ip), "events": total, "failures": failed,
            "successes": ok, "firewall": blocked, "hosts": hosts,
            "first_seen": first, "last_seen": last, "alerts": alert_counts.get(ip, 0),
        } for ip, total, failed, ok, blocked, hosts, first, last in rows],
    }


class Lookup(Strict):
    ip: str


@router.post("/lookup")
def lookup(
    body: Lookup,
    request: Request,
    user: User = Depends(can_write),
    session: Session = Depends(get_session),
):
    key = request.app.state.settings.abuseipdb_api_key
    if key is None:
        raise HTTPException(503, "Reputation lookups are not configured")
    if intel.scope(body.ip) != "public":
        raise HTTPException(422, "Only public addresses can be looked up")
    limit(request, f"intel:{user.id}", 20)  # protects the daily free quota
    try:
        report = intel.lookup(request.app.state.intel_cache, key.get_secret_value(), body.ip)
    except intel.LookupFailed as error:
        raise HTTPException(502, str(error)) from None
    audit(session, user.id, "intel.lookup", "ip", body.ip)
    session.commit()
    return report
