from sqlalchemy.orm import Session

from app.models import AuditLog


def audit(session: Session, user_id: int | None, action: str, target_type: str,
          target_id, **details) -> None:
    """Add an audit row; the caller commits it together with the change."""
    session.add(AuditLog(user_id=user_id, action=action, target_type=target_type,
                         target_id=str(target_id)[:64], details=details))
