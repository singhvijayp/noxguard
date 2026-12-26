"""NOXGUARD Linux agent. It only sends; it never runs anything from the server."""
import argparse
import getpass
import logging
import socket
import time
from pathlib import Path

from agents.common.config import load_api_key, load_config, save_credentials
from agents.common.queue import EventQueue
from agents.common.sender import AuthError, Sender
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


def register(config) -> None:
    from agents.common.transport import Transport

    if (config.state_dir / "credentials.json").exists():
        raise SystemExit(f"Already registered. Delete {config.state_dir} to redo it.")
    token = getpass.getpass("Enrollment token: ").strip()
    transport = Transport(config.server_url, config.ca_file)
    status, body = transport.post("/api/v1/agents/register", {
        "enrollment_token": token, "hostname": socket.gethostname(),
        "operating_system": "linux", "agent_version": VERSION})
    transport.close()
    if status != 201:
        raise SystemExit(f"Registration failed (HTTP {status}): {body}")
    save_credentials(config.state_dir, body["agent_id"], body["api_key"])
    print("Registered as", body["agent_id"])


def run(config, once: bool) -> None:
    from agents.common.transport import Transport

    transport = Transport(config.server_url, config.ca_file,
                          load_api_key(config.state_dir))
    queue = EventQueue(config.state_dir / "queue.db")
    sender = Sender(transport.post, queue, config.batch_size)
    if queue.cursor() is None:
        start = journal.latest_cursor()
        if start is None:
            raise SystemExit("The journal is empty or not readable by this user.")
        queue.add([], start)
        logger.info("First run: collecting events from now on")

    next_heartbeat, delay = 0.0, config.poll_seconds
    try:
        while True:
            if time.monotonic() >= next_heartbeat:
                status, _ = transport.post("/api/v1/agents/heartbeat",
                                           {"agent_version": VERSION})
                if status == 401:
                    raise AuthError("API key refused")
                if status == 200:
                    logger.info("Heartbeat ok, %d event(s) queued", len(queue))
                next_heartbeat = time.monotonic() + config.heartbeat_seconds
            try:
                read = collect(queue, config.batch_size, config.max_queued)
            except (journal.JournalError, OSError) as error:
                logger.error("Cannot read journal: %s", error)
                read = 0
            ok = sender.flush()
            if once:
                return
            # Back off while the server is unavailable, up to one minute.
            delay = config.poll_seconds if ok else min(delay * 2, 60)
            if not (ok and read >= config.batch_size):
                time.sleep(delay)
    finally:
        queue.close()
        transport.close()


def main() -> None:
    parser = argparse.ArgumentParser(prog="python3 -m agents.linux.agent")
    parser.add_argument("command", choices=["register", "run"])
    parser.add_argument("--config", type=Path, default=Path("agents/linux/agent.toml"))
    parser.add_argument("--once", action="store_true", help="one cycle, then exit")
    args = parser.parse_args()
    logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel("WARNING")
    config = load_config(args.config)
    try:
        register(config) if args.command == "register" else run(config, args.once)
    except AuthError as error:
        raise SystemExit(f"Stopped: {error}")
    except KeyboardInterrupt:
        print("Stopped")


if __name__ == "__main__":
    main()
