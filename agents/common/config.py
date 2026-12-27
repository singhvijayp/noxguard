"""Agent configuration (TOML) and stored credentials."""
import json
import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True)
class AgentConfig:
    server_url: str
    ca_file: str | None = None
    state_dir: Path = Path("~/.noxguard-agent")
    batch_size: int = 100
    poll_seconds: float = 5.0
    heartbeat_seconds: float = 30.0
    max_queued: int = 10_000

    def __post_init__(self):
        url = urlsplit(self.server_url)
        local = url.hostname in ("127.0.0.1", "localhost", "::1")
        if url.scheme != "https" and not (url.scheme == "http" and local):
            raise ValueError("server_url must use https")
        if not 1 <= self.batch_size <= 500:
            raise ValueError("batch_size must be between 1 and 500")


def load_config(path: Path) -> AgentConfig:
    with open(path, "rb") as handle:
        data = tomllib.load(handle)
    data["state_dir"] = Path(data.get("state_dir", "~/.noxguard-agent")).expanduser()
    ca_file = data.get("ca_file")
    if ca_file:
        # Relative paths are relative to the config file, not the shell.
        data["ca_file"] = str((Path(path).parent / Path(ca_file).expanduser()).resolve())
    return AgentConfig(**data)


def save_credentials(state_dir: Path, agent_id: str, api_key: str) -> None:
    """Write to a temporary file and flush to disk, so a crash cannot leave it empty."""
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = state_dir / "credentials.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        json.dump({"agent_id": agent_id, "api_key": api_key}, handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, state_dir / "credentials.json")


def load_api_key(state_dir: Path) -> str:
    path = state_dir / "credentials.json"
    try:
        return json.loads(path.read_text())["api_key"]
    except FileNotFoundError:
        raise SystemExit("Not registered. Run the register command first.") from None
    except (ValueError, KeyError, TypeError):
        raise SystemExit(f"{path} is damaged. Delete it and register again.") from None
