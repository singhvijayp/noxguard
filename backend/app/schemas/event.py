"""Common event schema, independent of operating system."""
import json
from typing import Any, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator,
)

MAX_BATCH = 500
MAX_DATA_BYTES = 16_384


class EventIn(BaseModel):
    """What an agent may send. Host, OS and agent ID come from authentication."""

    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    timestamp: AwareDatetime
    source: str = Field(min_length=1, max_length=128)
    source_event_code: str | None = Field(default=None, max_length=32)
    event_type: str = Field(max_length=64, pattern=r"^[a-z0-9_]+$")
    event_category: str = Field(max_length=64, pattern=r"^[a-z0-9_]+$")
    username: str | None = Field(default=None, max_length=255)
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
    severity: Literal["info", "low", "medium", "high", "critical"] = "info"
    raw_message: str = Field(min_length=1, max_length=8192)
    normalized_data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def sane_year(cls, value):
        if not 2000 <= value.year <= 2100:
            raise ValueError("timestamp year out of range")
        return value

    @field_validator("source", "source_event_code", "username", "raw_message")
    @classmethod
    def valid_unicode(cls, value):
        if value is not None:
            try:
                value.encode("utf-8")
            except UnicodeEncodeError:
                raise ValueError("invalid unicode") from None
        return value

    @field_validator("normalized_data")
    @classmethod
    def bounded_data(cls, value):
        try:
            encoded = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (ValueError, TypeError, RecursionError):
            raise ValueError("normalized_data is not valid JSON") from None
        if len(encoded) > MAX_DATA_BYTES:
            raise ValueError("normalized_data is too large")
        return value


class EventBatch(BaseModel):
    """Events are validated one by one so a bad one cannot block the rest."""

    model_config = ConfigDict(extra="forbid")

    events: list[Any] = Field(min_length=1, max_length=MAX_BATCH)


class Rejection(BaseModel):
    index: int
    event_id: str | None
    errors: list[str]


class IngestResult(BaseModel):
    accepted: list[str]
    duplicates: list[str]
    rejected: list[Rejection]
