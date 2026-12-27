"""Administrative commands, run on the server itself."""
import argparse
import getpass
import re
from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.auth import PASSWORD_MAX, PASSWORD_MIN, USERNAME_PATTERN, hash_password
from app.core.config import REPO_DIR, Settings
from app.core.security import hash_secret, new_secret
from app.db.base import utcnow
from app.db.session import build_engine
from app.detection.engine import sync_rules
from app.detection.rules import load_rules
from app.models import (
    Alert, AlertEvent, AuditLog, DetectionRule, EnrollmentToken, Event, User,
)
from app.models.enums import ROLES
from app.services.audit import audit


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


def create_user(database_url: str, username: str, password: str, role: str) -> None:
    if not re.fullmatch(USERNAME_PATTERN, username):
        raise SystemExit("Username: 3-64 letters, digits, dot, dash or underscore")
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        raise SystemExit("Password must be 12 to 128 characters")
    engine = build_engine(database_url)
    with Session(engine) as session:
        if session.scalar(select(User).where(User.username == username)):
            raise SystemExit("That user already exists")
        user = User(username=username, password_hash=hash_password(password), role=role)
        session.add(user)
        session.flush()
        audit(session, None, "user.created", "user", user.id, role=role)
        session.commit()
    engine.dispose()


def init_secret(env_file=REPO_DIR / ".env") -> None:
    text = env_file.read_text(encoding="utf-8") if env_file.exists() else ""
    if re.search(r"^NOXGUARD_JWT_SECRET=", text, re.MULTILINE):
        print("A secret is already set.")
        return
    separator = "" if not text or text.endswith("\n") else "\n"
    env_file.write_text(f"{text}{separator}NOXGUARD_JWT_SECRET={new_secret()}\n",
                        encoding="utf-8")
    print("Login secret added to", env_file)


def purge_events(database_url: str, days: int) -> int:
    """Delete old events, keeping every event that is evidence for an alert."""
    if days < 1:
        raise SystemExit("--days must be at least 1")
    engine = build_engine(database_url)
    with Session(engine) as session:
        removed = session.execute(
            delete(Event).where(
                Event.received_at < utcnow() - timedelta(days=days),
                Event.id.not_in(select(AlertEvent.event_id)))
            .execution_options(synchronize_session=False)).rowcount
        audit(session, None, "events.purged", "events", "all", days=days, removed=removed)
        session.commit()
    engine.dispose()
    return removed


def show_alerts(session: Session) -> None:
    rows = session.execute(
        select(Alert, DetectionRule.rule_id, func.count(AlertEvent.event_id))
        .join(DetectionRule, Alert.rule_id == DetectionRule.id)
        .outerjoin(AlertEvent, AlertEvent.alert_id == Alert.id)
        .group_by(Alert.id, DetectionRule.rule_id)
        .order_by(Alert.id.desc()).limit(20)).all()
    for alert, rule_id, count in rows:
        print(f"#{alert.id} {alert.detected_at.astimezone():%d-%m %H:%M:%S} "
              f"{alert.severity.upper():8} {rule_id} {alert.title} "
              f"[{alert.status}, {count} event(s)]")
    if not rows:
        print("No alerts yet.")


def manage_rules(session: Session, args) -> None:
    settings = Settings()
    sync_rules(session, load_rules(settings.rules_dir))
    if args.rule_id:
        row = session.scalar(select(DetectionRule).where(
            DetectionRule.rule_id == args.rule_id.upper()))
        if row is None:
            raise SystemExit("Unknown rule")
        changes = {}
        if args.enable or args.disable:
            row.enabled = changes["enabled"] = bool(args.enable)
        if args.threshold is not None:
            if args.threshold < 1:
                raise SystemExit("Threshold must be at least 1")
            row.threshold = changes["threshold"] = args.threshold
        if changes:
            session.add(AuditLog(action="rule.changed", target_type="rule",
                                 target_id=row.rule_id, details=changes))
            session.commit()
    for row in session.scalars(select(DetectionRule).order_by(DetectionRule.rule_id)):
        state = "on " if row.enabled else "off"
        override = f" threshold={row.threshold}" if row.threshold else ""
        print(f"{row.rule_id} {state} {row.severity:8} {row.name}{override}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    token = commands.add_parser("create-enrollment-token")
    token.add_argument("--minutes", type=int, default=60, choices=range(1, 1441),
                       metavar="1-1440")
    commands.add_parser("alerts")
    purge = commands.add_parser("purge")
    purge.add_argument("--days", type=int, required=True)
    commands.add_parser("init-secret")
    user = commands.add_parser("create-user")
    user.add_argument("username")
    user.add_argument("--role", choices=ROLES, default="viewer")
    rules = commands.add_parser("rules")
    rules.add_argument("rule_id", nargs="?")
    switch = rules.add_mutually_exclusive_group()
    switch.add_argument("--enable", action="store_true")
    switch.add_argument("--disable", action="store_true")
    rules.add_argument("--threshold", type=int)
    args = parser.parse_args()
    if args.command == "init-secret":
        init_secret()
        return
    url = Settings().database_url
    if args.command == "purge":
        print("Removed", purge_events(url, args.days), "event(s)")
        return
    if args.command == "create-user":
        password = getpass.getpass("Password (12+ characters): ")
        if password != getpass.getpass("Repeat password: "):
            raise SystemExit("Passwords do not match")
        create_user(url, args.username, password, args.role)
        print("Created", args.role, args.username)
        return
    if args.command == "create-enrollment-token":
        print(create_enrollment_token(url, args.minutes))
        return
    engine = build_engine(url)
    with Session(engine) as session:
        if args.command == "alerts":
            show_alerts(session)
        else:
            manage_rules(session, args)
    engine.dispose()


if __name__ == "__main__":
    main()
