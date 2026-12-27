"""Turn journald entries into NOXGUARD events.

Log text is attacker-influenced. Special event types are assigned only when
journald's own _COMM field names the expected program, so `logger -t sshd`
cannot fake a login failure.
"""
import re
import uuid
from datetime import datetime, timezone
from ipaddress import ip_address

SSH_PROGRAMS = {"sshd", "sshd-session", "sshd-auth"}
# Desktop services whose warnings carry no security value.
NOISY_PROGRAMS = {"rtkit-daemon"}

# The user name is greedy and the pattern anchored at the end, so a user name
# containing " from 1.2.3.4" cannot replace the real source address.
SSH_PASSWORD = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?:invalid user )?"
    r"(?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+) ssh2(?:: .*)?$")
SSH_INVALID = re.compile(
    r"^Invalid user (?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+)$")
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?P<rest>.*)$")
SUDO_TARGET = re.compile(r"(?:^| ; )USER=(?P<target>\S+) ; COMMAND=(?P<command>.*)$")
NEW_USER = re.compile(r"^new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")
PAM_FAILURE = re.compile(r"^pam_unix\((?P<service>[^:]+):auth\): authentication failure;")


def _text(value) -> str:
    if isinstance(value, list):  # journalctl encodes non-UTF-8 data as bytes
        try:
            value = bytes(value).decode("utf-8", "replace")
        except (ValueError, TypeError):
            return ""
    if not isinstance(value, str):
        return ""
    return value.encode("utf-8", "replace").decode("utf-8")


def _ip(value: str) -> str | None:
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def classify(program: str, message: str, priority: int):
    """Return (event_type, category, severity, username, source_ip, extra)."""
    if program in SSH_PROGRAMS:
        if match := SSH_PASSWORD.match(message):
            failed = match["result"] == "Failed"
            return ("auth_failure" if failed else "auth_success", "authentication",
                    "low" if failed else "info", match["user"], _ip(match["ip"]),
                    {"method": match["method"], "port": int(match["port"]),
                     "service": "ssh"})
        if match := SSH_INVALID.match(message):
            return ("invalid_user", "authentication", "low", match["user"],
                    _ip(match["ip"]), {"service": "ssh"})
    if program == "sudo" and (match := SUDO.match(message)):
        rest = match["rest"]
        target = SUDO_TARGET.search(rest)
        extra = ({"target_user": target["target"], "command": target["command"][:2000]}
                 if target else {})
        if "incorrect password attempt" in rest or "NOT in sudoers" in rest:
            return ("sudo_failure", "privilege_escalation", "medium",
                    match["user"], None, extra)
        if target:
            return ("sudo_command", "privilege_escalation", "info",
                    match["user"], None, extra)
    if program == "useradd" and (match := NEW_USER.match(message)):
        return ("user_created", "account_management", "medium", match["user"], None,
                {"uid": int(match["uid"])})
    if match := PAM_FAILURE.match(message):
        if program in SSH_PROGRAMS | {"sudo", "su", "login", "lightdm"}:
            return ("pam_auth_failure", "authentication", "low", None, None,
                    {"service": match["service"]})
    severity = "medium" if priority <= 3 else "low" if priority == 4 else "info"
    return ("system_log", "system", severity, None, None, {})


def is_noise(entry: dict, message: str, priority: int) -> bool:
    """Kernel chatter is kept only if critical or a firewall packet log."""
    if entry.get("_TRANSPORT") == "kernel":
        return priority > 2 and " SRC=" not in message
    return _text(entry.get("_COMM")) in NOISY_PROGRAMS


def firewall(message: str):
    """Return (source_ip, destination_ip, extra) from a netfilter log line."""
    fields = dict(re.findall(r"\b(SRC|DST|DPT|PROTO)=(\S+)", message))
    if "SRC" not in fields or not fields.get("DPT", "").isdigit():
        return None
    return (_ip(fields["SRC"]), _ip(fields.get("DST", "")),
            {"dest_port": int(fields["DPT"]), "protocol": fields.get("PROTO", "")[:8]})


def to_event(entry: dict) -> dict | None:
    cursor = entry.get("__CURSOR")
    message = _text(entry.get("MESSAGE"))[:4096]
    if not cursor or not message:
        return None
    try:
        micros = int(entry["__REALTIME_TIMESTAMP"])
        timestamp = datetime.fromtimestamp(micros / 1_000_000, timezone.utc)
        priority = int(entry.get("PRIORITY", 6))
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        return None
    if is_noise(entry, message, priority):
        return None
    program = _text(entry.get("_COMM"))
    event_type, category, severity, user, source_ip, extra = classify(
        program, message, priority)
    destination_ip = None
    packet = firewall(message) if entry.get("_TRANSPORT") == "kernel" else None
    if packet:
        source_ip, destination_ip, extra = packet
        event_type, category, severity, user = "firewall_log", "network", "info", None
    extra.update({"program": program[:64], "pid": _text(entry.get("_PID"))[:16],
                  "unit": _text(entry.get("_SYSTEMD_UNIT"))[:128]})
    return {
        # Derived from the cursor: reading an entry twice gives the same ID.
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, cursor)),
        "timestamp": timestamp.isoformat(),
        "source": (_text(entry.get("SYSLOG_IDENTIFIER")) or program or "journal")[:128],
        "event_type": event_type,
        "event_category": category,
        "severity": severity,
        "username": user[:255] if user else None,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "raw_message": message,
        "normalized_data": extra,
    }
