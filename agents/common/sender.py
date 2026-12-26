"""Send queued events and decide what to do with each server answer."""
import logging

from agents.common.queue import EventQueue

logger = logging.getLogger(__name__)


class AuthError(Exception):
    """The server no longer accepts this agent's key."""


class Sender:
    def __init__(self, post, queue: EventQueue, batch_size: int) -> None:
        """post(path, json_body) returns (status_code, parsed_json_or_None)."""
        self.post = post
        self.queue = queue
        self.batch_size = batch_size

    def flush(self) -> bool:
        """Send one batch. False means wait before trying again."""
        batch = self.queue.peek(self.batch_size)
        if not batch:
            return True
        status, body = self.post("/api/v1/events", {"events": [e for _, e in batch]})
        if status == 200 and isinstance(body, dict) and "accepted" in body:
            # Accepted, duplicate and rejected events are all final.
            for item in body.get("rejected", []):
                logger.warning("Server rejected event %s: %s",
                               item.get("event_id"), item.get("errors"))
            self.queue.remove([row_id for row_id, _ in batch])
            logger.info("Sent %d event(s): %d new", len(batch), len(body["accepted"]))
            return True
        if status == 401:
            raise AuthError("API key refused")
        if status == 413 and self.batch_size > 1:
            self.batch_size //= 2
        logger.warning("Send failed (HTTP %s); events stay queued", status)
        return False
