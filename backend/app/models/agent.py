from datetime import datetime

from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UTCDateTime
from app.models.enums import OPERATING_SYSTEMS, one_of


class Agent(TimestampMixin, Base):
    """Connection status is derived from last_heartbeat_at, not stored."""

    __tablename__ = "agents"
    __table_args__ = (one_of("operating_system", OPERATING_SYSTEMS),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255))
    operating_system: Mapped[str] = mapped_column(String(16))
    ip_address: Mapped[str | None] = mapped_column(String(45))
    agent_version: Mapped[str] = mapped_column(String(32))
    api_key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    is_active: Mapped[bool] = mapped_column(default=True)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
