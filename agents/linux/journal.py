"""Read journald through journalctl with a fixed argument list (no shell)."""
import json
import subprocess

# Authentication messages (facility 4 and 10) OR anything warning and worse.
MATCHES = ["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10", "+",
           "PRIORITY=0", "PRIORITY=1", "PRIORITY=2", "PRIORITY=3", "PRIORITY=4"]
BASE = ["journalctl", "--output=json", "--no-pager", "--quiet", "--all"]


class JournalError(Exception):
    pass


def latest_cursor() -> str | None:
    """Where 'now' is, so a first run does not upload old history."""
    result = subprocess.run(BASE + ["--lines=1"], capture_output=True, timeout=30)
    if result.returncode != 0:
        raise JournalError(result.stderr.decode(errors="replace").strip())
    lines = result.stdout.splitlines()
    return json.loads(lines[-1]).get("__CURSOR") if lines else None


def read_after(cursor: str, limit: int) -> list[dict]:
    command = BASE + [f"--after-cursor={cursor}"] + MATCHES
    entries: list[dict] = []
    with subprocess.Popen(command, stdout=subprocess.PIPE) as process:
        for line in process.stdout:
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue
            if len(entries) >= limit:
                process.kill()
                break
    if len(entries) < limit and process.returncode != 0:
        raise JournalError(f"journalctl exited with {process.returncode}")
    return entries
