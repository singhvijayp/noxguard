"""NOXGUARD Linux agent. It only sends; it never runs anything from the server."""
import logging

from agents.common import runner
from agents.common.queue import EventQueue
from agents.linux import journal
from agents.linux.parser import to_event

VERSION = "0.1.0"
logger = logging.getLogger("noxguard-agent")


def collect(queue: EventQueue, batch_size: int, max_queued: int, read=None) -> int:
    """Move new journal entries into the queue. Returns how many were read."""
    if len(queue) >= max_queued:
        return 0  # the journal keeps them until there is room
    entries = (read or journal.read_after)(queue.cursor(), batch_size)
    if entries:
        events = [event for event in map(to_event, entries) if event]
        queue.add(events, entries[-1]["__CURSOR"])
    return len(entries)


def make_collector(config):
    def step(queue: EventQueue) -> int:
        try:
            if queue.cursor() is None:
                start = journal.latest_cursor()
                if start is None:
                    raise SystemExit("The journal is empty or not readable by this user.")
                queue.add([], start)
                logger.info("First run: collecting events from now on")
            return collect(queue, config.batch_size, config.max_queued)
        except (journal.JournalError, OSError) as error:
            logger.error("Cannot read journal: %s", error)
            return 0

    return step


def main() -> None:
    runner.cli("agents.linux.agent", "agents/linux/agent.toml", "linux",
               VERSION, make_collector)


if __name__ == "__main__":
    main()
