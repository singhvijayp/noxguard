"""User management and read-only system information (admin only)."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import admin_only, get_session
from app.core.auth import PASSWORD_MAX, PASSWORD_MIN, USERNAME_PATTERN, hash_password
from app.models import Event, User
from app.models.enums import ROLES
from app.schemas.soc import Strict
from app.services.audit import audit

router = APIRouter(prefix="/api/v1", tags=["settings"])


class UserCreate(Strict):
    model_config = {**Strict.model_config, "str_strip_whitespace": False}

    username: str = Field(pattern=USERNAME_PATTERN)
    password: str = Field(min_length=PASSWORD_MIN, max_length=PASSWORD_MAX)
    role: Literal[ROLES]


class UserUpdate(Strict):
    model_config = {**Strict.model_config, "str_strip_whitespace": False}

    role: Literal[ROLES] | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=PASSWORD_MIN, max_length=PASSWORD_MAX)


def show(user: User) -> dict:  # never includes the password hash
    return {"id": user.id, "username": user.username, "role": user.role,
            "is_active": user.is_active, "created_at": user.created_at}


@router.get("/users")
def list_users(_admin: User = Depends(admin_only), session: Session = Depends(get_session)):
    return [show(u) for u in session.scalars(select(User).order_by(User.id))]


@router.post("/users", status_code=201)
def create_user(
    body: UserCreate,
    admin: User = Depends(admin_only),
    session: Session = Depends(get_session),
):
    if session.scalar(select(User.id).where(User.username == body.username)):
        raise HTTPException(409, "That user already exists")
    user = User(username=body.username, password_hash=hash_password(body.password),
                role=body.role)
    session.add(user)
    session.flush()
    audit(session, admin.id, "user.created", "user", user.id, role=body.role)
    session.commit()
    return show(user)


@router.patch("/users/{user_id}")
def update_user(
    body: UserUpdate,
    user_id: int = Path(ge=1, le=2_147_483_647),
    admin: User = Depends(admin_only),
    session: Session = Depends(get_session),
):
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(404, "User not found")
    # Stops an administrator from locking everyone out.
    if user.id == admin.id and (body.role is not None or body.is_active is not None):
        raise HTTPException(409, "You cannot change your own role or disable yourself")
    changes = body.model_dump(exclude_none=True, exclude={"password"})
    for name, value in changes.items():
        setattr(user, name, value)
    if body.password:
        user.password_hash = hash_password(body.password)
        changes["password"] = "changed"
    if changes:
        audit(session, admin.id, "user.updated", "user", user.id, **changes)
    session.commit()
    return show(user)


@router.get("/system")
def system(
    request: Request,
    _admin: User = Depends(admin_only),
    session: Session = Depends(get_session),
):
    settings = request.app.state.settings
    return {  # an explicit list, so secrets can never slip in
        "version": request.app.version,
        "environment": settings.environment,
        "database": request.app.state.engine.dialect.name,
        "events_stored": session.scalar(select(func.count()).select_from(Event)),
        "agent_timeout_seconds": settings.agent_timeout_seconds,
        "login_minutes": settings.token_minutes,
        "reputation_lookups": settings.abuseipdb_api_key is not None,
    }
