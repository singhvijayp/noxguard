"""Move new Windows events into the queue, one checkpoint per channel."""
import json
import logging

from agents.common.queue import EventQueue
from agents.windows.parser import record_id, to_event

logger = logging.getLogger("noxguard-agent")

CHANNELS = {
    "Security": (1102, 4624, 4625, 4672, 4720, 4732, 4740),
    "Microsoft-Windows-PowerShell/Operational": (4104,),
    "PowerShellCore/Operational": (4104,),
}


class Collector:
    def __init__(self, reader, read_errors, batch_size: int, max_queued: int):
        self.reader = reader
        self.read_errors = read_errors
        self.batch_size = batch_size
        self.max_queued = max_queued
        self._reported: set[str] = set()

    def __call__(self, queue: EventQueue) -> int:
        cursors = json.loads(queue.cursor() or "{}")
        most = 0
        for channel, codes in CHANNELS.items():
            if len(queue) >= self.max_queued:
                break  # Windows keeps the events until there is room
            try:
                most = max(most, self._channel(queue, cursors, channel, codes))
            except self.read_errors as error:
                if channel not in self._reported:
                    logger.warning("Cannot read %s: %s", channel, error)
                    self._reported.add(channel)
        return most

    def _channel(self, queue, cursors, channel, codes) -> int:
        def save(position, events=()):
            cursors[channel] = position
            queue.add(list(events), json.dumps(cursors))

        if channel not in cursors:
            save(self.reader.latest(channel))  # do not upload old history
            logger.info("Watching %s from now on", channel)
            return 0
        found = self.reader.read_after(channel, cursors[channel], codes, self.batch_size)
        if not found:
            if self.reader.latest(channel) < cursors[channel]:
                logger.warning("%s was cleared or reset; reading from the start", channel)
                save(0)
            return 0
        ids = [i for i in map(record_id, found) if i is not None]
        if ids:
            save(max(ids), [e for e in map(to_event, found) if e])
        return len(found)
