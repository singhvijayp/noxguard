"""Validate, normalize and store an event batch."""
from typing import Any
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Agent, Event
from app.schemas.event import EventIn, IngestResult, Rejection
from app.services.normalize import canonical_ip, canonical_username


def _safe_event_id(item: Any) -> str | None:
    """Only echo back an ID that really is a UUID."""
    try:
        return str(UUID(item["event_id"]))
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def _field_name(loc: tuple) -> str:
    if not loc:
        return "event"
    return loc[0] if loc[0] in EventIn.model_fields else "unknown_field"


def ingest_batch(session: Session, agent: Agent, items: list[Any]) -> IngestResult:
    valid: dict[str, EventIn] = {}
    duplicates: list[str] = []
    rejected: list[Rejection] = []

    for index, item in enumerate(items):
        try:
            event = EventIn.model_validate(item)
        except ValidationError as error:
            details = error.errors(include_url=False, include_input=False)
            rejected.append(Rejection(
                index=index,
                event_id=_safe_event_id(item),
                # Field name and reason only; never echo submitted values.
                errors=[f"{_field_name(d['loc'])}: {d['type']}" for d in details[:20]],
            ))
            continue
        key = str(event.event_id)
        if key in valid:
            duplicates.append(key)
        else:
            valid[key] = event

    existing = set(session.scalars(
        select(Event.event_id).where(
            Event.agent_id == agent.id, Event.event_id.in_(list(valid))
        )
    ))

    accepted: list[str] = []
    for key, event in valid.items():
        if key in existing:
            duplicates.append(key)
            continue
        session.add(Event(
            event_id=key,
            agent_id=agent.id,
            hostname=agent.hostname,
            operating_system=agent.operating_system,
            timestamp=event.timestamp,
            source=event.source,
            source_event_code=event.source_event_code,
            event_type=event.event_type,
            event_category=event.event_category,
            username=canonical_username(event.username),
            source_ip=canonical_ip(event.source_ip),
            destination_ip=canonical_ip(event.destination_ip),
            severity=event.severity,
            raw_message=event.raw_message,
            normalized_data=event.normalized_data,
        ))
        accepted.append(key)

    return IngestResult(accepted=accepted, duplicates=duplicates, rejected=rejected)
