"""Administrative commands, run on the server itself."""
import argparse
from datetime import timedelta

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import hash_secret, new_secret
from app.db.base import utcnow
from app.db.session import build_engine
from app.models import EnrollmentToken


def create_enrollment_token(database_url: str, minutes: int) -> str:
    token = new_secret()
    engine = build_engine(database_url)
    with Session(engine) as session:
        session.add(EnrollmentToken(
            token_hash=hash_secret(token),
            expires_at=utcnow() + timedelta(minutes=minutes),
        ))
        session.commit()
    engine.dispose()
    return token


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    token = commands.add_parser("create-enrollment-token")
    token.add_argument("--minutes", type=int, default=60, choices=range(1, 1441),
                       metavar="1-1440")
    args = parser.parse_args()
    print(create_enrollment_token(Settings().database_url, args.minutes))


if __name__ == "__main__":
    main()
