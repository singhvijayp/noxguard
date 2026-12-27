from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import client_ip, current_user, get_session, jwt_secret, limit
from app.core.auth import DUMMY_HASH, create_token, verify_password
from app.models import User
from app.schemas.soc import Login
from app.services.audit import audit

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post("/login")
def login(body: Login, request: Request, session: Session = Depends(get_session)):
    address = client_ip(request)
    limit(request, f"login:{address}", 10)
    secret = jwt_secret(request)
    user = session.scalar(select(User).where(User.username == body.username))
    valid = verify_password(user.password_hash if user else DUMMY_HASH, body.password)
    if not (user and valid and user.is_active):
        # The submitted name is not logged: people sometimes type passwords there.
        audit(session, user.id if user else None, "auth.failed", "user",
              user.id if user else "unknown", ip=address)
        session.commit()
        raise HTTPException(401, "Wrong username or password")
    audit(session, user.id, "auth.login", "user", user.id, ip=address)
    session.commit()
    minutes = request.app.state.settings.token_minutes
    return {"access_token": create_token(user.id, secret, minutes),
            "token_type": "bearer", "role": user.role}


@router.get("/me")
def me(user: User = Depends(current_user)):
    return {"username": user.username, "role": user.role}
