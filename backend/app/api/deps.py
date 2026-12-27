"""Shared request dependencies."""
from collections.abc import Iterator
from ipaddress import ip_address

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import read_token
from app.core.security import hash_secret
from app.models import Agent, User

bearer = HTTPBearer(auto_error=False, scheme_name="AgentKey", description="Agent API key")
user_bearer = HTTPBearer(auto_error=False, scheme_name="UserToken",
                         description="Token from /api/v1/auth/login")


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


def jwt_secret(request: Request) -> str:
    secret = request.app.state.settings.jwt_secret
    if secret is None:
        raise HTTPException(503, "Login is not configured: set NOXGUARD_JWT_SECRET")
    return secret.get_secret_value()


def current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(user_bearer),
    session: Session = Depends(get_session),
) -> User:
    user_id = None
    if credentials:
        user_id = read_token(credentials.credentials, jwt_secret(request))
    # Role and active flag come from the database, so changes apply at once.
    user = session.get(User, user_id) if user_id else None
    if user is None or not user.is_active:
        raise HTTPException(401, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})
    return user


def require(*roles: str):
    def check(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(403, "Your role does not allow this")
        return user

    return check


can_read = require("admin", "analyst", "viewer")
can_write = require("admin", "analyst")
admin_only = require("admin")
