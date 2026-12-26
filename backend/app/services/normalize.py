"""Server-side clean-up so equal values compare equal in detection rules."""
from ipaddress import IPv4Address, IPv6Address


def canonical_ip(value: IPv4Address | IPv6Address | None) -> str | None:
    if value is None:
        return None
    mapped = getattr(value, "ipv4_mapped", None)
    return str(mapped or value)


def canonical_username(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value if value not in ("", "-") else None
