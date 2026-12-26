"""Allowed values, enforced by database CHECK constraints."""
from sqlalchemy import CheckConstraint

ROLES = ("admin", "analyst", "viewer")
OPERATING_SYSTEMS = ("windows", "linux")
SEVERITIES = ("info", "low", "medium", "high", "critical")
ALERT_STATUSES = ("new", "acknowledged", "investigating", "resolved", "false_positive")
INCIDENT_STATUSES = ("open", "investigating", "resolved", "closed")


def one_of(column: str, values: tuple[str, ...]) -> CheckConstraint:
    allowed = ", ".join(f"'{v}'" for v in values)
    return CheckConstraint(f"{column} IN ({allowed})", name=column)
