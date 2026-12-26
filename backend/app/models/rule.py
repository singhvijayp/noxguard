from sqlalchemy import String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin
from app.models.enums import SEVERITIES, one_of


class DetectionRule(TimestampMixin, Base):
    """Runtime state of a rule; matching logic will live in rule files."""

    __tablename__ = "detection_rules"
    __table_args__ = (one_of("severity", SEVERITIES),)

    id: Mapped[int] = mapped_column(primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(default=True)
    threshold: Mapped[int | None]
    window_seconds: Mapped[int | None]
    suppression_seconds: Mapped[int] = mapped_column(default=300)
