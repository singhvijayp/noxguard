"""NOXGUARD Windows agent. It only sends; it never runs anything from the server."""
from agents.common import runner
from agents.windows.collector import Collector

VERSION = "0.1.0"


def make_collector(config):
    from agents.windows.eventlog import EventLogReader, ReadError  # needs pywin32

    return Collector(EventLogReader(), ReadError, config.batch_size, config.max_queued)


def main() -> None:
    runner.cli("agents.windows.agent", "agents/windows/agent.toml", "windows",
               VERSION, make_collector)


if __name__ == "__main__":
    main()
