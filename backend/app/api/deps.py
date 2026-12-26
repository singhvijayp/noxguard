"""Shared request dependencies."""
from collections.abc import Iterator
from ipaddress import ip_address

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import hash_secret
from app.models import Agent

bearer = HTTPBearer(auto_error=False, description="Agent API key")


def get_session(request: Request) -> Iterator[Session]:
    with Session(request.app.state.engine, expire_on_commit=False) as session:
        yield session


def client_ip(request: Request) -> str | None:
    host = request.client.host if request.client else None
    try:
        return str(ip_address(host)) if host else None
    except ValueError:
        return None


def limit(request: Request, key: str, per_minute: int) -> None:
    if not request.app.state.limiter.allow(key, per_minute):
        raise HTTPException(429, "Too many requests", headers={"Retry-After": "60"})


def current_agent(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    session: Session = Depends(get_session),
) -> Agent:
    agent = None
    if credentials:
        agent = session.scalar(select(Agent).where(
            Agent.api_key_hash == hash_secret(credentials.credentials),
            Agent.is_active.is_(True),
        ))
    if agent is None:
        # Throttle guessing without affecting agents that hold a valid key.
        limit(request, f"authfail:{client_ip(request)}", 20)
        raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
    limit(request, f"agent:{agent.id}", 120)
    return agent
