from datetime import datetime
from typing import Any

from sqlalchemy import JSON, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime, utcnow
from app.models.enums import OPERATING_SYSTEMS, SEVERITIES, one_of


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        # Makes agent retries idempotent.
        UniqueConstraint("agent_id", "event_id", name="uq_events_agent_event"),
        one_of("operating_system", OPERATING_SYSTEMS),
        one_of("severity", SEVERITIES),
        Index("ix_events_timestamp", "timestamp"),
        Index("ix_events_type_time", "event_type", "timestamp"),
        Index("ix_events_source_ip_time", "source_ip", "timestamp"),
        Index("ix_events_agent_time", "agent_id", "timestamp"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[str] = mapped_column(String(36))  # NOXGUARD UUID
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id", ondelete="RESTRICT"))
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    hostname: Mapped[str] = mapped_column(String(255))
    operating_system: Mapped[str] = mapped_column(String(16))
    source: Mapped[str] = mapped_column(String(128))
    source_event_code: Mapped[str | None] = mapped_column(String(32))  # e.g. 4625
    event_type: Mapped[str] = mapped_column(String(64))
    event_category: Mapped[str] = mapped_column(String(64))
    username: Mapped[str | None] = mapped_column(String(255))
    source_ip: Mapped[str | None] = mapped_column(String(45))
    destination_ip: Mapped[str | None] = mapped_column(String(45))
    severity: Mapped[str] = mapped_column(String(16), default="info")
    raw_message: Mapped[str] = mapped_column(Text)
    normalized_data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
