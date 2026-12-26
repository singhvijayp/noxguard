"""Import every model so Base.metadata is complete."""
from app.models.agent import Agent
from app.models.alert import Alert, AlertEvent
from app.models.audit import AuditLog
from app.models.enrollment import EnrollmentToken
from app.models.event import Event
from app.models.incident import Incident, IncidentNote
from app.models.rule import DetectionRule
from app.models.user import User

__all__ = [
    "Agent", "Alert", "AlertEvent", "AuditLog", "DetectionRule",
    "EnrollmentToken",
    "Event", "Incident", "IncidentNote", "User",
]
