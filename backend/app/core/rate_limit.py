"""In-memory sliding-window limiter (single server process only)."""
import threading
import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window: float = 60.0) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 10_000:  # drop idle keys so memory stays bounded
                for name in [n for n, h in self._hits.items() if not h or now - h[-1] >= window]:
                    del self._hits[name]
            hits = self._hits[key]
            while hits and now - hits[0] >= window:
                hits.popleft()
            if len(hits) >= limit:
                return False
            hits.append(now)
            return True
