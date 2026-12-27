"""Dashboard passwords (Argon2) and access tokens (JWT)."""
from datetime import timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.db.base import utcnow

USERNAME_PATTERN = r"^[A-Za-z0-9._-]{3,64}$"
PASSWORD_MIN, PASSWORD_MAX = 12, 128
_hasher = PasswordHasher()
# Verified when a user does not exist, so both failures take similar time.
DUMMY_HASH = _hasher.hash("noxguard-placeholder-password")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def create_token(user_id: int, secret: str, minutes: int) -> str:
    now = utcnow()
    return jwt.encode(
        {"sub": str(user_id), "iat": now, "exp": now + timedelta(minutes=minutes)},
        secret, algorithm="HS256")


def read_token(token: str, secret: str) -> int | None:
    try:
        claims = jwt.decode(token, secret, algorithms=["HS256"],
                            options={"require": ["exp", "sub"]})
        return int(claims["sub"])
    except (jwt.PyJWTError, ValueError):
        return None
