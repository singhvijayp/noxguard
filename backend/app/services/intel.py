"""Optional IP reputation through AbuseIPDB (free tier: 1,000 checks a day).

Only public addresses are ever sent. Without an API key nothing leaves the lab.
"""
import time
from ipaddress import ip_address

URL = "https://api.abuseipdb.com/api/v2/check"
CACHE_SECONDS = 3600
CACHE_LIMIT = 1000


class LookupFailed(Exception):
    pass


def scope(value: str) -> str:
    """'public' is the only scope that may be sent to a third party."""
    try:
        address = ip_address(value)
    except ValueError:
        return "invalid"
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_loopback:
        return "loopback"
    return "public" if address.is_global and not address.is_multicast else "private"


def fetch(api_key: str, ip: str) -> dict:
    import httpx

    try:
        response = httpx.get(URL, params={"ipAddress": ip, "maxAgeInDays": 90},
                             headers={"Key": api_key, "Accept": "application/json"},
                             timeout=10)
    except httpx.HTTPError:
        raise LookupFailed("AbuseIPDB could not be reached") from None
    if response.status_code == 429:
        raise LookupFailed("AbuseIPDB daily limit reached")
    if response.status_code != 200:
        raise LookupFailed(f"AbuseIPDB refused the request ({response.status_code})")
    try:
        return response.json()["data"]
    except (ValueError, KeyError, TypeError):
        raise LookupFailed("AbuseIPDB sent an unexpected answer") from None


def lookup(cache: dict, api_key: str, ip: str) -> dict:
    hit = cache.get(ip)
    if hit and time.monotonic() - hit[0] < CACHE_SECONDS:
        return hit[1]
    data = fetch(api_key, ip)
    report = {"ip": ip, "score": data.get("abuseConfidenceScore"),
              "reports": data.get("totalReports"), "country": data.get("countryCode"),
              "isp": data.get("isp"), "last_reported": data.get("lastReportedAt")}
    if len(cache) >= CACHE_LIMIT:
        cache.clear()
    cache[ip] = (time.monotonic(), report)
    return report
