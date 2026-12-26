"""Random secrets and their hashes.

SHA-256 is enough here because these secrets are long and random.
User passwords will use Argon2 instead.
"""
import hashlib
import secrets


def new_secret() -> str:
    return secrets.token_urlsafe(32)


def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
