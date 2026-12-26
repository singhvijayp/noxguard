"""Disk queue. Events and the journal position are saved in one transaction."""
import json
import sqlite3
from pathlib import Path


class EventQueue:
    def __init__(self, path: Path) -> None:
        self.db = sqlite3.connect(path)
        with self.db:
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS queue "
                "(id INTEGER PRIMARY KEY, event_id TEXT UNIQUE, body TEXT NOT NULL)")
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT)")

    def cursor(self) -> str | None:
        row = self.db.execute("SELECT value FROM state WHERE key='cursor'").fetchone()
        return row[0] if row else None

    def add(self, events: list[dict], cursor: str) -> None:
        with self.db:
            self.db.executemany(
                "INSERT OR IGNORE INTO queue (event_id, body) VALUES (?, ?)",
                [(e["event_id"], json.dumps(e)) for e in events])
            self.db.execute(
                "INSERT OR REPLACE INTO state VALUES ('cursor', ?)", (cursor,))

    def peek(self, limit: int) -> list[tuple[int, dict]]:
        rows = self.db.execute(
            "SELECT id, body FROM queue ORDER BY id LIMIT ?", (limit,)).fetchall()
        return [(row_id, json.loads(body)) for row_id, body in rows]

    def remove(self, ids: list[int]) -> None:
        with self.db:
            self.db.executemany("DELETE FROM queue WHERE id=?", [(i,) for i in ids])

    def __len__(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM queue").fetchone()[0]

    def close(self) -> None:
        self.db.close()
