from __future__ import annotations

import ipaddress
import logging
import os
import time
from typing import Dict, Literal, Optional, Tuple

import httpx
from models import Geolocation

logger = logging.getLogger("mailsentry.ip_intel")

IPClassification = Literal[
    "public", "private", "loopback", "link_local", "reserved", "unavailable"
]

# Special-use ranges not always flagged as is_private/is_reserved consistently across
# all Python versions or that should always be excluded from public geolocation.
_NON_ROUTABLE_NETWORKS = [
    ipaddress.ip_network("100.64.0.0/10"),      # Carrier-Grade NAT (RFC 6598)
    ipaddress.ip_network("192.0.0.0/24"),       # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1 (RFC 5737)
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmarking (RFC 2544)
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2 (RFC 5737)
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3 (RFC 5737)
    ipaddress.ip_network("240.0.0.0/4"),        # Future use / Reserved
    ipaddress.ip_network("2001:db8::/32"),      # IPv6 Documentation (RFC 3849)
]

_HOSTING_KEYWORDS = (
    "digitalocean",
    "linode",
    "akamai",
    "vultr",
    "hetzner",
    "ovh",
    "amazon",
    "aws",
    "google cloud",
    "microsoft",
    "azure",
    "oracle cloud",
    "contabo",
    "choopa",
    "leaseweb",
    "hostinger",
    "datacamp",
    "m247",
    "psychz",
    "colocrossing",
    "rackspace",
    "alibaba",
    "tencent",
    "vps",
    "hosting",
    "datacenter",
    "data center",
    "dedicated",
    "server",
    "cloud",
)

# Simple in-memory TTL cache: ip -> (expires_at_monotonic, Geolocation)
_INTEL_CACHE: Dict[str, Tuple[float, Geolocation]] = {}


def clear_ip_intel_cache() -> None:
    """Clear the in-memory IP intelligence cache (primarily for tests)."""
    _INTEL_CACHE.clear()


def classify_ip(ip_address: str) -> Tuple[IPClassification, str]:
    """Classify an IP address and determine whether it is publicly routable."""
    if not ip_address or ip_address.strip().lower() in {
        "",
        "unknown",
        "unavailable",
    }:
        return "unavailable", "No IP address was present in the message headers."

    candidate = ip_address.strip().strip("[]")
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return "unavailable", f"Value '{ip_address}' is not a valid IPv4 or IPv6 address."

    if ip_obj.is_loopback:
        return (
            "loopback",
            f"{ip_obj} is a loopback address and cannot identify an external sender.",
        )

    if ip_obj.is_link_local:
        return (
            "link_local",
            f"{ip_obj} is a link-local address and is not publicly routable.",
        )

    for net in _NON_ROUTABLE_NETWORKS:
        if ip_obj in net:
            return (
                "reserved",
                f"{ip_obj} falls inside special-use/reserved range {net}; excluded from public geolocation.",
            )

    if ip_obj.is_private:
        return (
            "private",
            f"{ip_obj} is a private/internal network address; excluded from public geolocation.",
        )

    if ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_reserved:
        return (
            "reserved",
            f"{ip_obj} is a reserved or non-unicast address; excluded from public geolocation.",
        )

    if ip_obj.is_global:
        return "public", f"{ip_obj} is a publicly routable IP address."

    return "reserved", f"{ip_obj} is not globally routable."


def _parse_asn_and_org(as_field: str, org_field: str, isp_field: str) -> Tuple[str, str]:
    """Extract clean ASN (e.g. 'AS15169') and organization name from provider fields."""
    asn = "Unavailable"
    as_org = ""
    raw_as = (as_field or "").strip()
    if raw_as:
        parts = raw_as.split(None, 1)
        if parts and parts[0].upper().startswith("AS"):
            asn = parts[0].upper()
            as_org = parts[1].strip() if len(parts) > 1 else ""
    network_org = (org_field or as_org or isp_field or "Unavailable").strip()
    return asn, network_org


def _detect_hosting_provider(
    hosting_flag: Optional[bool], isp: str, network_org: str, asname: str
) -> Tuple[Optional[bool], str]:
    """Determine hosting status and hosting provider label using provider flags and ASN org hints."""
    combined = f"{isp} {network_org} {asname}".lower()
    keyword_hit = any(kw in combined for kw in _HOSTING_KEYWORDS)
    if hosting_flag is True:
        label = network_org if network_org != "Unavailable" else (isp or "Detected Hosting/Cloud")
        return True, label
    if keyword_hit:
        label = network_org if network_org != "Unavailable" else isp
        return True, f"{label} (ASN heuristic)"
    if hosting_flag is False:
        return False, "Not flagged as hosting"
    return None, "Unavailable"


def _unavailable_public_geo(ip_address: str, source: str, reason: str) -> Geolocation:
    """Return an honest unavailable Geolocation object when external lookup fails or is disabled."""
    return Geolocation(
        country="Unavailable",
        region="Unavailable",
        city="Unavailable",
        organization="Unavailable",
        latitude=0.0,
        longitude=0.0,
        isp="Unavailable",
        asn="Unavailable",
        hosting_provider="Unavailable",
        network_org="Unavailable",
        ip_classification="public",
        is_vpn_or_proxy=None,
        is_hosting=None,
        is_tor=None,
        intel_status="unavailable",
        intel_source=source,
        origin_notes=reason,
    )


def _fetch_from_ip_api(ip_address: str, timeout_sec: float) -> Geolocation:
    """Query ip-api.com free JSON endpoint (no API key, 45 req/min non-commercial)."""
    url = f"http://ip-api.com/json/{ip_address}"
    params = {
        "fields": "status,message,country,regionName,city,lat,lon,isp,org,as,asname,reverse,proxy,hosting,query"
    }
    with httpx.Client(timeout=timeout_sec) as client:
        resp = client.get(url, params=params)
        resp.raise_for_status()
        data = resp.json()

    if data.get("status") != "success":
        msg = data.get("message") or "Lookup returned non-success status"
        return _unavailable_public_geo(
            ip_address,
            "ip-api.com (unavailable)",
            f"External IP intelligence lookup could not resolve {ip_address}: {msg}.",
        )

    country = (data.get("country") or "").strip() or "Unavailable"
    region = (data.get("regionName") or "").strip() or "Unavailable"
    city = (data.get("city") or "").strip() or "Unavailable"
    isp = (data.get("isp") or "").strip() or "Unavailable"
    org_raw = (data.get("org") or "").strip()
    as_raw = (data.get("as") or "").strip()
    asname = (data.get("asname") or "").strip()
    reverse_dns = (data.get("reverse") or "").lower()

    asn, network_org = _parse_asn_and_org(as_raw, org_raw, isp)
    display_org = f"{asn} {network_org}".strip() if asn != "Unavailable" and not network_org.startswith(asn) else network_org

    proxy_flag = data.get("proxy")
    is_vpn_or_proxy = bool(proxy_flag) if isinstance(proxy_flag, bool) else None

    hosting_raw = data.get("hosting")
    hosting_flag = bool(hosting_raw) if isinstance(hosting_raw, bool) else None
    is_hosting, hosting_provider = _detect_hosting_provider(
        hosting_flag, isp, network_org, asname
    )

    # Only flag Tor if reverse DNS / org explicitly indicates a Tor exit node; otherwise None (unverified).
    is_tor: Optional[bool] = None
    if "tor-exit" in reverse_dns or "tor exit" in network_org.lower() or "torexit" in reverse_dns:
        is_tor = True

    lat = float(data.get("lat") or 0.0)
    lon = float(data.get("lon") or 0.0)

    return Geolocation(
        country=country,
        region=region,
        city=city,
        organization=display_org or "Unavailable",
        latitude=lat,
        longitude=lon,
        isp=isp,
        asn=asn,
        hosting_provider=hosting_provider,
        network_org=network_org,
        ip_classification="public",
        is_vpn_or_proxy=is_vpn_or_proxy,
        is_hosting=is_hosting,
        is_tor=is_tor,
        intel_status="verified",
        intel_source="ip-api.com",
        origin_notes=(
            f"External geolocation and ASN metadata retrieved for public IP {ip_address} via ip-api.com. "
            "Tor exit-node membership is not independently queried against a live consensus feed unless explicitly indicated."
        ),
    )


def _fetch_from_ipinfo(ip_address: str, token: str, timeout_sec: float) -> Geolocation:
    """Query ipinfo.io HTTPS endpoint when IPINFO_TOKEN is configured."""
    url = f"https://ipinfo.io/{ip_address}/json"
    headers = {"Authorization": f"Bearer {token}"}
    with httpx.Client(timeout=timeout_sec) as client:
        resp = client.get(url, headers=headers)
        resp.raise_for_status()
        data = resp.json()

    if data.get("bogon"):
        return Geolocation(
            country="Reserved / Bogon",
            region="Non-Routable",
            city="Unavailable",
            organization="Reserved IP Range",
            latitude=0.0,
            longitude=0.0,
            isp="Unavailable",
            asn="N/A",
            hosting_provider="N/A",
            network_org="Reserved / Bogon",
            ip_classification="reserved",
            intel_status="unavailable",
            intel_source="ipinfo.io",
            origin_notes=f"{ip_address} was flagged as a bogon/non-routable IP by ipinfo.io.",
        )

    country = (data.get("country") or "").strip() or "Unavailable"
    region = (data.get("region") or "").strip() or "Unavailable"
    city = (data.get("city") or "").strip() or "Unavailable"
    org_raw = (data.get("org") or "").strip()
    asn, network_org = _parse_asn_and_org(org_raw, "", "")

    lat, lon = 0.0, 0.0
    loc = (data.get("loc") or "").strip()
    if "," in loc:
        try:
            lat_s, lon_s = loc.split(",", 1)
            lat, lon = float(lat_s), float(lon_s)
        except ValueError:
            lat, lon = 0.0, 0.0

    privacy = data.get("privacy") if isinstance(data.get("privacy"), dict) else {}
    is_vpn_or_proxy: Optional[bool] = None
    if privacy:
        is_vpn_or_proxy = bool(privacy.get("vpn") or privacy.get("proxy"))
    is_tor: Optional[bool] = bool(privacy.get("tor")) if "tor" in privacy else None
    hosting_raw = privacy.get("hosting") if "hosting" in privacy else None
    is_hosting, hosting_provider = _detect_hosting_provider(
        bool(hosting_raw) if isinstance(hosting_raw, bool) else None,
        network_org,
        network_org,
        "",
    )

    return Geolocation(
        country=country,
        region=region,
        city=city,
        organization=org_raw or "Unavailable",
        latitude=lat,
        longitude=lon,
        isp=network_org,
        asn=asn,
        hosting_provider=hosting_provider,
        network_org=network_org,
        ip_classification="public",
        is_vpn_or_proxy=is_vpn_or_proxy,
        is_hosting=is_hosting,
        is_tor=is_tor,
        intel_status="verified",
        intel_source="ipinfo.io",
        origin_notes=f"External geolocation and ASN metadata retrieved for public IP {ip_address} via ipinfo.io.",
    )


def lookup_ip_intelligence(ip_address: str) -> Geolocation:
    """Resolve IP classification, geolocation, and infrastructure intelligence safely."""
    classification, reason = classify_ip(ip_address)

    if classification in {"private", "loopback", "link_local"}:
        return Geolocation(
            country="Internal Network",
            region="Local",
            city="Private Network",
            organization="Private Infrastructure",
            latitude=0.0,
            longitude=0.0,
            isp="Private / Internal",
            asn="N/A",
            hosting_provider="N/A",
            network_org="Private Infrastructure",
            ip_classification=classification,
            is_vpn_or_proxy=False,
            is_hosting=False,
            is_tor=False,
            intel_status="internal",
            intel_source="ipaddress-local",
            origin_notes=reason,
        )

    if classification == "reserved":
        return Geolocation(
            country="Reserved / Special-Use",
            region="Non-Routable",
            city="Unavailable",
            organization="Reserved IP Range",
            latitude=0.0,
            longitude=0.0,
            isp="Unavailable",
            asn="N/A",
            hosting_provider="N/A",
            network_org="Reserved / Special-Use",
            ip_classification="reserved",
            is_vpn_or_proxy=None,
            is_hosting=None,
            is_tor=None,
            intel_status="unavailable",
            intel_source="ipaddress-local",
            origin_notes=reason,
        )

    if classification == "unavailable":
        return Geolocation(
            country="Unknown Country",
            region="Unknown Region",
            city="Unknown City",
            organization="Unknown ISP",
            latitude=0.0,
            longitude=0.0,
            isp="Unavailable",
            asn="Unavailable",
            hosting_provider="Unavailable",
            network_org="Unavailable",
            ip_classification="unavailable",
            is_vpn_or_proxy=None,
            is_hosting=None,
            is_tor=None,
            intel_status="unavailable",
            intel_source="none",
            origin_notes=reason,
        )

    normalized_ip = str(ipaddress.ip_address(ip_address.strip().strip("[]")))

    # Check TTL cache first
    ttl_sec = float(os.getenv("IP_INTEL_CACHE_TTL_SECONDS", "3600"))
    now = time.monotonic()
    cached = _INTEL_CACHE.get(normalized_ip)
    if cached and cached[0] > now:
        return cached[1]

    enabled = os.getenv("IP_INTEL_ENABLED", "true").strip().lower() not in {
        "0",
        "false",
        "no",
        "off",
    }
    if not enabled:
        return _unavailable_public_geo(
            normalized_ip,
            "disabled",
            f"External IP intelligence lookup is disabled (IP_INTEL_ENABLED=false); public IP {normalized_ip} was not queried.",
        )

    timeout_sec = float(os.getenv("IP_INTEL_TIMEOUT_SECONDS", "2.5"))
    provider = os.getenv("IP_INTEL_PROVIDER", "ip-api").strip().lower()
    ipinfo_token = os.getenv("IPINFO_TOKEN", "").strip()

    try:
        if provider == "ipinfo" and ipinfo_token:
            geo = _fetch_from_ipinfo(normalized_ip, ipinfo_token, timeout_sec)
        else:
            geo = _fetch_from_ip_api(normalized_ip, timeout_sec)
    except Exception as exc:
        logger.warning(
            "External IP intelligence lookup failed for %s (%s)",
            normalized_ip,
            type(exc).__name__,
        )
        geo = _unavailable_public_geo(
            normalized_ip,
            f"{provider} (unavailable)",
            f"External IP intelligence service could not be reached for {normalized_ip} ({type(exc).__name__}).",
        )

    # Cache verified responses for full TTL; cache temporary failures briefly (60s)
    cache_ttl = ttl_sec if geo.intel_status == "verified" else min(ttl_sec, 60.0)
    if cache_ttl > 0:
        _INTEL_CACHE[normalized_ip] = (now + cache_ttl, geo)

    return geo
