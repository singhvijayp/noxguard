"""Thread-safe entry point used by the API and the background check."""
import logging
import threading
from pathlib import Path

from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.detection import engine
from app.detection.rules import load_rules

logger = logging.getLogger(__name__)


class Detector:
    def __init__(self, db: Engine, rules_dir: Path) -> None:
        self.db = db
        self.rules = load_rules(rules_dir)  # an invalid rule file stops startup
        self._lock = threading.Lock()  # prevents duplicate alerts from parallel batches

    def _run(self, action, label: str) -> None:
        # Events are already saved; a detection bug must not fail ingestion.
        with self._lock, Session(self.db, expire_on_commit=False) as session:
            try:
                action(session)
                session.commit()
            except Exception:
                session.rollback()
                logger.exception("Detection step failed: %s", label)

    def sync(self) -> None:
        try:
            with Session(self.db) as session:
                engine.sync_rules(session, self.rules)
        except SQLAlchemyError:
            logger.error("Could not load rules into the database; run migrations")

    def events(self, agent_id: str, event_ids: list[str]) -> None:
        self._run(lambda s: engine.process_events(s, self.rules, agent_id, event_ids),
                  "events")

    def heartbeats(self, timeout_seconds: int) -> None:
        self._run(lambda s: engine.check_heartbeats(s, self.rules, timeout_seconds),
                  "heartbeats")
