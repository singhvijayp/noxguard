"""Detection rule settings and the audit trail."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import admin_only, can_read, get_session
from app.models import AuditLog, DetectionRule, User
from app.schemas.soc import RuleUpdate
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
