from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import current_agent, get_session
from app.db.base import utcnow
from app.models import Agent
from app.schemas.event import EventBatch, IngestResult
from app.services.ingest import ingest_batch

router = APIRouter(prefix="/api/v1/events", tags=["events"])


@router.post("", response_model=IngestResult)
def receive_events(
    batch: EventBatch,
    request: Request,
    agent: Agent = Depends(current_agent),
    session: Session = Depends(get_session),
):
    result = ingest_batch(session, agent, batch.events)
    agent.last_heartbeat_at = utcnow()
    try:
        session.commit()
    except IntegrityError:
        # The same batch arrived twice at once. A retry reports duplicates.
        session.rollback()
        raise HTTPException(503, "Conflict, retry", headers={"Retry-After": "1"}) from None
    request.app.state.detector.events(agent.id, result.accepted)
    return result
