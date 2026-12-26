"""Turn Windows Event XML into NOXGUARD events."""
import re
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime
from ipaddress import ip_address

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
ADMINISTRATORS_SID = "S-1-5-32-544"
# Interactive, network, unlock, remote desktop and cached logons.
HUMAN_LOGON_TYPES = {"2", "3", "7", "10", "11"}
SERVICE_ACCOUNTS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"}


def record_id(xml: str) -> int | None:
    try:
        return int(ET.fromstring(xml).findtext("e:System/e:EventRecordID", "", NS))
    except (ET.ParseError, ValueError):
        return None


def _is_service(user: str) -> bool:
    return (user.upper() in SERVICE_ACCOUNTS or user.endswith("$")
            or user.startswith(("DWM-", "UMFD-")))


def _ip(value: str) -> str | None:
    try:
        return str(ip_address(value.split("%")[0]))
    except ValueError:
        return None


def _classify(code: int, data: dict, level: str):
    """Return (type, category, severity, username, extra), or None to skip."""
    target = data.get("TargetUserName", "")
    subject = data.get("SubjectUserName", "")
    logon = {"logon_type": data.get("LogonType", ""),
             "workstation": data.get("WorkstationName", "")}
    if code == 4624:
        if data.get("LogonType") not in HUMAN_LOGON_TYPES or _is_service(target):
            return None
        return "auth_success", "authentication", "info", target, logon
    if code == 4625:
        logon.update(status=data.get("Status", ""), sub_status=data.get("SubStatus", ""))
        return "auth_failure", "authentication", "low", target, logon
    if code == 4672:
        if _is_service(subject):
            return None
        return ("special_privileges", "privilege_escalation", "info", subject,
                {"privileges": data.get("PrivilegeList", "")[:1000]})
    if code == 4720:
        return ("user_created", "account_management", "medium", target,
                {"created_by": subject})
    if code == 4732:
        admins = data.get("TargetSid") == ADMINISTRATORS_SID
        return ("group_member_added", "privilege_escalation",
                "high" if admins else "medium", subject,
                {"group": target, "member_sid": data.get("MemberSid", ""),
                 "is_admin_group": admins})
    if code == 4740:
        return "account_locked", "authentication", "medium", target, {}
    if code == 1102:
        return "audit_log_cleared", "defense_evasion", "high", subject, {}
    if code == 4104:
        # Windows logs blocks it finds suspicious at warning level (3).
        return ("powershell_script", "execution", "medium" if level == "3" else "info",
                None, {"script_block_id": data.get("ScriptBlockId", ""),
                       "path": data.get("Path", "")[:500]})
    return None


def to_event(xml: str) -> dict | None:
    try:
        root = ET.fromstring(xml)
        system = root.find("e:System", NS)
        code = int(system.findtext("e:EventID", "", NS))
        record = system.findtext("e:EventRecordID", "", NS)
        channel = system.findtext("e:Channel", "", NS)
        computer = system.findtext("e:Computer", "", NS)
        created = system.find("e:TimeCreated", NS).get("SystemTime")
        # Windows gives 7 fractional digits; Python keeps 6.
        stamp = re.sub(r"(\.\d{6})\d+", r"\1", created).replace("Z", "+00:00")
        timestamp = datetime.fromisoformat(stamp)
    except (ET.ParseError, AttributeError, TypeError, ValueError):
        return None

    data = {node.get("Name"): (node.text or "")
            for node in root.findall("e:EventData/e:Data", NS) if node.get("Name")}
    # Event 1102 keeps its fields under UserData instead.
    for node in root.findall("{*}UserData//*"):
        data.setdefault(node.tag.rsplit("}", 1)[-1], node.text or "")

    result = _classify(code, data, system.findtext("e:Level", "", NS))
    if result is None:
        return None
    event_type, category, severity, user, extra = result

    if code == 4104:
        message = data.get("ScriptBlockText") or "PowerShell script block"
    else:
        message = f"EventID {code}: " + "; ".join(f"{k}={v}" for k, v in data.items())
    security = system.find("e:Security", NS)
    extra.update(record_id=record, computer=computer,
                 user_sid=security.get("UserID", "") if security is not None else "")
    provider = system.find("e:Provider", NS)
    source = provider.get("Name", channel) if provider is not None else channel
    return {
        "event_id": str(uuid.uuid5(
            uuid.NAMESPACE_URL, f"{computer}/{channel}/{record}/{created}")),
        "timestamp": timestamp.isoformat(),
        "source": source[:128],
        "source_event_code": str(code),
        "event_type": event_type,
        "event_category": category,
        "severity": severity,
        "username": user[:255] if user else None,
        "source_ip": _ip(data.get("IpAddress", "")),
        "raw_message": message[:4096],
        "normalized_data": extra,
    }
