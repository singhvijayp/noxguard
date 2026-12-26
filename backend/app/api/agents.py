import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.api.deps import client_ip, current_agent, get_session, limit
from app.core.security import hash_secret, new_secret
from app.db.base import utcnow
from app.models import Agent, AuditLog, EnrollmentToken
from app.schemas.agent import HeartbeatRequest, RegisterRequest, RegisterResponse

router = APIRouter(prefix="/api/v1/agents", tags=["agents"])
logger = logging.getLogger(__name__)


@router.post("/register", status_code=201, response_model=RegisterResponse)
def register(
    body: RegisterRequest, request: Request, session: Session = Depends(get_session)
):
    limit(request, f"register:{client_ip(request)}", 10)
    now = utcnow()
    # One conditional UPDATE, so two requests cannot both consume a token.
    consumed = session.execute(
        update(EnrollmentToken)
        .where(
            EnrollmentToken.token_hash == hash_secret(body.enrollment_token),
            EnrollmentToken.used_at.is_(None),
            EnrollmentToken.expires_at > now,
        )
        .values(used_at=now)
    )
    if consumed.rowcount != 1:
        raise HTTPException(401, "Invalid or expired enrollment token")

    api_key = new_secret()
    agent = Agent(
        id=str(uuid.uuid4()),
        hostname=body.hostname,
        operating_system=body.operating_system,
        agent_version=body.agent_version,
        ip_address=client_ip(request),
        api_key_hash=hash_secret(api_key),
    )
    session.add(agent)
    session.add(AuditLog(action="agent.registered", target_type="agent", target_id=agent.id))
    session.commit()
    logger.info("Registered agent %s (%s)", agent.id, agent.hostname)
    return RegisterResponse(agent_id=agent.id, api_key=api_key)


@router.post("/heartbeat")
def heartbeat(
    body: HeartbeatRequest,
    request: Request,
    agent: Agent = Depends(current_agent),
    session: Session = Depends(get_session),
) -> dict[str, str]:
    agent.agent_version = body.agent_version
    agent.ip_address = client_ip(request)
    agent.last_heartbeat_at = utcnow()
    session.commit()
    return {"status": "ok"}
