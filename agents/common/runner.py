"""Registration and main loop shared by the Linux and Windows agents."""
import argparse
import getpass
import logging
import socket
import time
from pathlib import Path

from agents.common.config import load_api_key, load_config, save_credentials
from agents.common.queue import EventQueue
from agents.common.sender import AuthError, Sender

logger = logging.getLogger("noxguard-agent")


def _transport(config, api_key=None):
    from agents.common.transport import Transport

    return Transport(config.server_url, config.ca_file, api_key)


def register(config, operating_system: str, version: str, transport_factory=_transport):
    if (config.state_dir / "credentials.json").exists():
        raise SystemExit(f"Already registered. Delete {config.state_dir} to redo it.")
    token = getpass.getpass("Enrollment token: ").strip()
    transport = transport_factory(config)
    status, body = transport.post("/api/v1/agents/register", {
        "enrollment_token": token, "hostname": socket.gethostname(),
        "operating_system": operating_system, "agent_version": version})
    transport.close()
    if status != 201:
        raise SystemExit(f"Registration failed (HTTP {status}): {body}")
    save_credentials(config.state_dir, body["agent_id"], body["api_key"])
    print("Registered as", body["agent_id"])


def run(config, collect, version: str, once: bool, transport_factory=_transport):
    """collect(queue) moves new events into the queue and returns how many were read."""
    transport = transport_factory(config, load_api_key(config.state_dir))
    queue = EventQueue(config.state_dir / "queue.db")
    sender = Sender(transport.post, queue, config.batch_size)
    next_heartbeat, delay = 0.0, config.poll_seconds
    try:
        while True:
            if time.monotonic() >= next_heartbeat:
                status, _ = transport.post("/api/v1/agents/heartbeat",
                                           {"agent_version": version})
                if status == 401:
                    raise AuthError("API key refused")
                if status == 200:
                    logger.info("Heartbeat ok, %d event(s) queued", len(queue))
                next_heartbeat = time.monotonic() + config.heartbeat_seconds
            read = collect(queue)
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


def cli(module: str, default_config: str, operating_system: str, version: str,
        make_collector) -> None:
    parser = argparse.ArgumentParser(prog=f"python -m {module}")
    parser.add_argument("command", choices=["register", "run"])
    parser.add_argument("--config", type=Path, default=Path(default_config))
    parser.add_argument("--once", action="store_true", help="one cycle, then exit")
    args = parser.parse_args()
    logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel("WARNING")
    config = load_config(args.config)
    try:
        if args.command == "register":
            register(config, operating_system, version)
        else:
            run(config, make_collector(config), version, args.once)
    except AuthError as error:
        raise SystemExit(f"Stopped: {error}")
    except KeyboardInterrupt:
        print("Stopped")
