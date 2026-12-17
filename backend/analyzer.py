from models import (
    ThreatIndicator,
    AuthenticationCheck,
    SuspiciousLink,
    RelayHop,
    Geolocation,
    ThreatLevel,
)
from parser import ParsedEmail, extract_ips
from ip_intel import classify_ip, lookup_ip_intelligence
from domain_intel import (
    CORE_TRUSTED_DOMAINS,
    KNOWN_BRAND_DOMAINS,
    analyze_lookalike_domain,
)
from bec_detector import detect_bec_and_social_engineering, SEVERITY_POINTS
from typing import List, Optional, Tuple
from urllib.parse import urlparse
import re

# Common sensitive roles that attackers impersonate
SENSITIVE_ROLES = [
    "ceo",
    "cfo",
    "cto",
    "coo",
    "president",
    "director",
    "vp",
    "manager",
    "finance",
    "support",
    "security",
    "admin",
    "it helpdesk",
]

# For the MVP, we assume these are the domains the system is protecting or trusts
TRUSTED_DOMAINS = CORE_TRUSTED_DOMAINS


def is_lookalike(domain1: str, domain2: str) -> bool:
    if not domain1 or not domain2 or domain1 == domain2:
        return False
    return analyze_lookalike_domain(domain1, reference_domains=[domain2]) is not None


def analyze_identity(email: ParsedEmail) -> List[ThreatIndicator]:
    indicators: List[ThreatIndicator] = []

    from_domain = email.from_domain
    reply_to_domain = email.reply_to_domain
    return_path_domain = email.return_path_domain
    display_name = email.from_name.lower()

    # 1. Reply-To Mismatch
    if reply_to_domain and from_domain and reply_to_domain != from_domain:
        indicators.append(
            ThreatIndicator(
                id="replyto",
                title="Reply-To Mismatch",
                severity="HIGH",
                explanation=f"Replies would be routed to an unrelated domain ({reply_to_domain}) rather than the apparent sender ({from_domain}).",
                category="identity",
                signal_type="impersonation",
                score_impact=SEVERITY_POINTS["HIGH"],
                evidence=[f"From: {from_domain}", f"Reply-To: {reply_to_domain}"],
            )
        )

    # 2. Sender Identity Mismatch / External Return-Path
    if return_path_domain and from_domain and return_path_domain != from_domain:
        indicators.append(
            ThreatIndicator(
                id="sender-mismatch",
                title="Sender Identity Mismatch",
                severity="MEDIUM",
                explanation=f"The underlying envelope sender ({return_path_domain}) does not match the visible From domain ({from_domain}).",
                category="identity",
                signal_type="impersonation",
                score_impact=SEVERITY_POINTS["MEDIUM"],
                evidence=[f"From: {from_domain}", f"Return-Path: {return_path_domain}"],
            )
        )

    # 3. Executive / Role Impersonation
    is_sensitive_role = any(role in display_name for role in SENSITIVE_ROLES)

    if is_sensitive_role:
        # Claims to be a sensitive role. Are they sending from a trusted domain?
        if from_domain not in TRUSTED_DOMAINS:
            indicators.append(
                ThreatIndicator(
                    id="exec-imp",
                    title="Executive / Role Impersonation",
                    severity="CRITICAL",
                    explanation=f"Message claims to originate from a sensitive role ('{email.from_name}') but originates from an external or untrusted domain ({from_domain}).",
                    category="identity",
                    signal_type="impersonation",
                    score_impact=SEVERITY_POINTS["CRITICAL"],
                    evidence=[f"Display Name: {email.from_name}", f"From Domain: {from_domain}"],
                )
            )

    # 4. Suspicious Domain (Lookalike)
    lookalike_match = analyze_lookalike_domain(from_domain)
    if lookalike_match is not None and not any(i.id == "sus-domain" for i in indicators):
        indicators.append(
            ThreatIndicator(
                id="sus-domain",
                title="Suspicious Domain",
                severity="HIGH",
                explanation=lookalike_match.explanation,
                category="domain",
                signal_type="domain",
                score_impact=SEVERITY_POINTS["HIGH"],
                evidence=[
                    f"{from_domain} ~ {lookalike_match.target_domain}",
                    f"Heuristic: {lookalike_match.technique}",
                ],
            )
        )

    # 5. Aligned Identity (INFO)
    if not indicators:
        if from_domain and from_domain == reply_to_domain == return_path_domain:
            indicators.append(
                ThreatIndicator(
                    id="aligned-identity",
                    title="Aligned Sender Identity",
                    severity="INFO",
                    explanation="From, Reply-To and Return-Path all reference the same organisational domain.",
                    category="identity",
                    signal_type=None,
                    score_impact=0,
                )
            )
        elif from_domain and not reply_to_domain and from_domain == return_path_domain:
            indicators.append(
                ThreatIndicator(
                    id="aligned-identity",
                    title="Aligned Sender Identity",
                    severity="INFO",
                    explanation="From and Return-Path reference the same domain, with no conflicting Reply-To.",
                    category="identity",
                    signal_type=None,
                    score_impact=0,
                )
            )

    return indicators


def analyze_authentication(email: ParsedEmail) -> List[AuthenticationCheck]:
    checks: List[AuthenticationCheck] = []

    # Gather all raw strings to search for authentication results
    auth_strings = " ".join(email.auth_results + email.received_spf).lower()

    # SPF Analysis
    spf_result = "UNKNOWN"
    spf_explanation = "No usable SPF authentication evidence was found."
    if (
        "spf=pass" in auth_strings
        or "spf: pass" in auth_strings
        or "spf pass" in auth_strings
    ):
        spf_result = "PASS"
        spf_explanation = "Sending infrastructure matches the published authorization evidence for the domain."
    elif (
        "spf=fail" in auth_strings
        or "spf: fail" in auth_strings
        or "spf=hardfail" in auth_strings
    ):
        spf_result = "FAIL"
        spf_explanation = "The observed sending infrastructure does not match the expected authorization evidence."
    elif "spf=softfail" in auth_strings or "spf: softfail" in auth_strings:
        spf_result = "SOFTFAIL"
        spf_explanation = (
            "The sending infrastructure is in transition or not strictly authorized."
        )

    checks.append(
        AuthenticationCheck(
            mechanism="SPF", result=spf_result, explanation=spf_explanation
        )
    )

    # DKIM Analysis
    dkim_result = "UNKNOWN"
    dkim_explanation = (
        "No usable signature was present, so message integrity could not be evaluated."
    )
    has_dkim_sig = len(email.dkim_signatures) > 0

    if (
        "dkim=pass" in auth_strings
        or "dkim: pass" in auth_strings
        or "dkim pass" in auth_strings
    ):
        dkim_result = "PASS"
        dkim_explanation = (
            "Message signature is intact and aligned with the sending domain."
        )
    elif (
        "dkim=fail" in auth_strings
        or "dkim: fail" in auth_strings
        or "dkim fail" in auth_strings
    ):
        dkim_result = "FAIL"
        dkim_explanation = (
            "Signature validation failed or message was altered in transit."
        )
    elif has_dkim_sig:
        dkim_explanation = "A DKIM signature is present but its validation status is unknown from the headers."

    checks.append(
        AuthenticationCheck(
            mechanism="DKIM", result=dkim_result, explanation=dkim_explanation
        )
    )

    # DMARC Analysis
    dmarc_result = "UNKNOWN"
    dmarc_explanation = (
        "DMARC policy could not be established from the available evidence."
    )
    if (
        "dmarc=pass" in auth_strings
        or "dmarc: pass" in auth_strings
        or "dmarc pass" in auth_strings
    ):
        dmarc_result = "PASS"
        dmarc_explanation = (
            "Domain alignment policy is satisfied by the observed SPF or DKIM evidence."
        )
    elif (
        "dmarc=fail" in auth_strings
        or "dmarc: fail" in auth_strings
        or "dmarc fail" in auth_strings
    ):
        dmarc_result = "FAIL"
        dmarc_explanation = "Domain alignment failed for the claimed sending domain."

    checks.append(
        AuthenticationCheck(
            mechanism="DMARC", result=dmarc_result, explanation=dmarc_explanation
        )
    )

    return checks


def analyze_content(
    email: ParsedEmail,
    has_header_impersonation: bool = False,
) -> Tuple[List[ThreatIndicator], List[SuspiciousLink]]:
    suspicious_links: List[SuspiciousLink] = []

    # 1. Contextual BEC, credential harvesting, and social engineering heuristics
    indicators = detect_bec_and_social_engineering(
        email.subject,
        email.body,
        has_header_impersonation=has_header_impersonation,
    )

    # 2. URL Analysis
    for url in email.urls:
        url_lower = url.lower()
        risk = "INFO"
        reason = ""

        # Plaintext HTTP
        if url_lower.startswith("http://"):
            risk = "MEDIUM"
            reason = "Link is served over plaintext HTTP."

        # Login/credential paths
        if "login" in url_lower or "session=" in url_lower or "verify" in url_lower:
            if risk == "MEDIUM":
                risk = "HIGH"
                reason = "Credential-collection page served over plaintext HTTP."
            else:
                risk = "MEDIUM"
                reason = "URL points to an external login or verification endpoint."

        # URL parsing for IP and domain lookalikes
        try:
            parsed_url = urlparse(url)
            host = parsed_url.hostname or ""

            # Check for IP-based URL
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
                risk = "HIGH"
                reason = "URL uses a raw IP address instead of a domain name."

    # Suspicious lookalikes in URLs
            url_match = analyze_lookalike_domain(host)
            if url_match is not None:
                risk = "CRITICAL"
                reason = (
                    f"Lookalike domain '{host}' mimics '{url_match.target_domain}' "
                    f"({url_match.technique.replace('_', ' ')})."
                )
        except Exception:
            pass

        if risk in ["MEDIUM", "HIGH", "CRITICAL"]:
            # Ensure we aren't adding duplicates
            if not any(l.url == url for l in suspicious_links):
                suspicious_links.append(
                    SuspiciousLink(url=url, risk=risk, reason=reason)
                )

    # Add a general indicator if there are critical/high suspicious links
    high_risk_links = [l for l in suspicious_links if l.risk in ("HIGH", "CRITICAL")]
    if high_risk_links:
        if not any(i.id == "sus-url" for i in indicators):
            indicators.append(
                ThreatIndicator(
                    id="sus-url",
                    title="Suspicious URL",
                    severity="HIGH",
                    explanation="Message contains one or more high-risk links designed for credential harvesting or deception.",
                    category="url",
                    signal_type="phishing",
                    score_impact=SEVERITY_POINTS["HIGH"],
                    evidence=[l.url for l in high_risk_links[:2]],
                )
            )

    return indicators, suspicious_links


def analyze_domain_risk(email: ParsedEmail) -> Tuple[str, str]:
    from_domain = email.from_domain

    if not from_domain:
        return "INFO", "Domain not evaluated (missing)."

    if from_domain in TRUSTED_DOMAINS or from_domain in KNOWN_BRAND_DOMAINS:
        return (
            "LOW",
            "Domain matches a recognized trusted or reference organization domain.",
        )

    # Check for lookalike / typosquatting across protected & known brand domains
    lookalike_match = analyze_lookalike_domain(from_domain)
    if lookalike_match is not None:
        return (
            "CRITICAL",
            f"Domain closely resembles a trusted brand ({lookalike_match.target_domain}). {lookalike_match.explanation}",
        )

    # Check for excessive hyphens or unusual structure
    if from_domain.count("-") >= 3:
        return (
            "HIGH",
            "Domain structure is highly unusual, containing excessive hyphens typical of disposable infrastructure.",
        )

    # Check for unrelated sender/reply domains
    if email.reply_to_domain and email.reply_to_domain != from_domain:
        return (
            "MEDIUM",
            "Domain risk elevated due to mismatch between sending domain and Reply-To domain.",
        )

    # Default unknown domain
    return (
        "INFO",
        "No heuristic lookalike patterns detected; verify DNS/RDAP records for live registration and infrastructure details.",
    )


def _extract_root_domain(host: str) -> str:
    """Extract a coarse organizational domain (last two labels) for boundary matching."""
    cleaned = (host or "").strip().lower().rstrip(".")
    if not cleaned or "." not in cleaned:
        return cleaned
    parts = [p for p in cleaned.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return cleaned


def _extract_hop_hosts_and_ip(rec: str) -> Tuple[str, str, str]:
    """Extract (from_host, by_host, sending_ip) from a single Received header."""
    from_match = re.search(
        r"\bfrom\s+([^\s();]+)", rec, re.IGNORECASE
    )
    by_match = re.search(
        r"\bby\s+([^\s();]+)", rec, re.IGNORECASE
    )
    from_host = from_match.group(1).strip("[]") if from_match else "Unknown"
    by_host = by_match.group(1).strip("[]") if by_match else ""

    # Prefer IP appearing in the `from` clause (before `by`) so we don't pick a receiver IP.
    by_split = re.split(r"\bby\b", rec, maxsplit=1, flags=re.IGNORECASE)
    from_clause = by_split[0] if by_split else rec
    from_ips = extract_ips(from_clause)
    if from_ips:
        sending_ip = from_ips[0]
    else:
        all_ips = extract_ips(rec)
        sending_ip = all_ips[0] if all_ips else "Unknown"

    return from_host, by_host, sending_ip


def analyze_relay_path(email: ParsedEmail) -> Tuple[str, List[RelayHop]]:
    """
    Reconstruct chronological SMTP Received hops and select the most reliable
    external originating IP while respecting trusted receiving boundaries and
    excluding private/reserved/invalid IPs.
    """
    relay_path: List[RelayHop] = []
    if not email.received_headers:
        return "Unknown", relay_path

    # Received headers are prepended by each MTA:
    # index 0 (top-most) = final receiving perimeter MTA
    # index -1 (bottom-most) = earliest claimed hop
    chronological_received = list(reversed(email.received_headers))

    parsed_hops = []
    for rec in chronological_received:
        from_host, by_host, ip_address = _extract_hop_hosts_and_ip(rec)
        ip_class, class_reason = classify_ip(ip_address)
        parsed_hops.append(
            {
                "raw": rec,
                "from_host": from_host,
                "by_host": by_host,
                "ip": ip_address,
                "ip_class": ip_class,
                "class_reason": class_reason,
            }
        )

    # Determine receiving perimeter boundary domain from the top-most Received header
    # (or fallback to Authentication-Results authserv-id).
    top_hop = parsed_hops[-1]
    boundary_domains = set()
    if top_hop["by_host"]:
        boundary_domains.add(_extract_root_domain(top_hop["by_host"]))
    for auth_hdr in email.auth_results:
        authserv = auth_hdr.split(";", 1)[0].strip().split()[0] if ";" in auth_hdr else ""
        if authserv and "." in authserv:
            boundary_domains.add(_extract_root_domain(authserv))

    # Walk top-down (newest -> oldest) across trusted receiving hops to locate
    # the earliest reliable external public IP entering the trusted boundary.
    boundary_ingress_idx: Optional[int] = None
    trusted_indices = set()
    expected_internal_by: Optional[str] = None

    for idx in range(len(parsed_hops) - 1, -1, -1):
        hop = parsed_hops[idx]
        by_root = _extract_root_domain(hop["by_host"])
        in_boundary = (
            idx == len(parsed_hops) - 1
            or (by_root and by_root in boundary_domains)
            or (
                expected_internal_by is not None
                and hop["by_host"]
                and hop["by_host"].lower() == expected_internal_by.lower()
            )
        )
        if not in_boundary:
            break

        trusted_indices.add(idx)

        if hop["ip_class"] == "public":
            # First public IP handing off into the trusted receiving boundary.
            boundary_ingress_idx = idx
            break

        # Internal/private handoff inside receiving org; track `from_host` as next expected `by`.
        if hop["ip_class"] in {"private", "loopback", "link_local"}:
            expected_internal_by = hop["from_host"] if hop["from_host"] != "Unknown" else None
            if hop["by_host"] and "." in hop["by_host"]:
                boundary_domains.add(_extract_root_domain(hop["by_host"]))

    # Determine originating IP string without ever treating private/reserved IPs as public origin.
    if boundary_ingress_idx is not None:
        originating_ip = parsed_hops[boundary_ingress_idx]["ip"]
    else:
        # Check if any hop had private/internal or reserved IPs only
        has_private = any(
            h["ip_class"] in {"private", "loopback", "link_local"} for h in parsed_hops
        )
        has_reserved = any(h["ip_class"] == "reserved" for h in parsed_hops)
        if has_private or has_reserved:
            originating_ip = "No Public Origin IP"
        else:
            originating_ip = "Unknown"

    total = len(parsed_hops)
    for idx, hop in enumerate(parsed_hops):
        hop_number = idx + 1
        ip_address = hop["ip"]
        ip_class = hop["ip_class"]
        domain = hop["from_host"]
        is_trusted = idx in trusted_indices

        if idx == boundary_ingress_idx:
            label = "Boundary Ingress IP"
            hop_type = "SENDER"
            status = "OK"
            detail = (
                f"IP: {ip_address} | Classification: {ip_class.upper()} | "
                f"Verified external handoff into trusted receiving boundary ({hop['by_host'] or 'receiving MTA'})."
            )
        elif idx == total - 1:
            label = "Final Delivery"
            hop_type = "MX"
            status = "OK"
            detail = f"IP: {ip_address} | Classification: {ip_class.upper()} | Final perimeter delivery hop."
        elif is_trusted and ip_class in {"private", "loopback", "link_local"}:
            label = "Trusted Internal Relay"
            hop_type = "MTA"
            status = "OK"
            detail = f"IP: {ip_address} | Classification: {ip_class.upper()} | Internal relay inside receiving perimeter."
        elif not is_trusted:
            label = "Pre-Boundary Relay"
            hop_type = "MTA" if idx > 0 else "SENDER"
            status = "UNVERIFIED"
            detail = (
                f"IP: {ip_address} | Classification: {ip_class.upper()} | "
                "Precedes the trusted receiving boundary; header could be forged by upstream senders."
            )
        else:
            label = "Intermediate Relay"
            hop_type = "MTA"
            status = "UNVERIFIED" if ip_class in {"reserved", "unavailable"} else "OK"
            detail = f"IP: {ip_address} | Classification: {ip_class.upper()} | {hop['class_reason']}"

        relay_path.append(
            RelayHop(
                id=f"hop-{hop_number}",
                label=label,
                hostname=domain if domain != "Unknown" else ip_address,
                type=hop_type,
                status=status,
                detail=detail,
                ip_classification=ip_class,
            )
        )

    return originating_ip, relay_path


def get_geolocation(ip_address: str) -> Geolocation:
    """Resolve real IP geolocation and infrastructure intelligence (no hardcoded fake data)."""
    return lookup_ip_intelligence(ip_address)


def calculate_threat_score(
    indicators: List[ThreatIndicator],
    auth_checks: List[AuthenticationCheck],
    domain_risk: str,
) -> int:
    score = 0

    # 1. Evaluate explicit ThreatIndicators
    for indicator in indicators:
        if indicator.severity == "CRITICAL":
            score += 50
        elif indicator.severity == "HIGH":
            score += 30
        elif indicator.severity == "MEDIUM":
            score += 15
        elif indicator.severity == "LOW":
            score += 5

    # 2. Evaluate Authentication Checks
    for check in auth_checks:
        if check.result == "FAIL":
            score += 20

    # 3. Evaluate overall Domain Risk
    if domain_risk == "CRITICAL":
        score += 50
    elif domain_risk == "HIGH":
        score += 30
    elif domain_risk == "MEDIUM":
        score += 15

    # Cap the final score between 0 and 100
    return min(max(score, 0), 100)


def get_threat_level(score: int) -> ThreatLevel:
    if score >= 80:
        return "CRITICAL"
    elif score >= 60:
        return "HIGH"
    elif score >= 30:
        return "MEDIUM"
    else:
        return "LOW"


def generate_forensic_summary(
    threat_level: ThreatLevel, indicators: List[ThreatIndicator]
) -> str:
    if threat_level == "LOW":
        return "No significant threats detected. Domain and content appear aligned with standard patterns."

    # Sort indicators by severity so we mention the worst ones first
    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    sorted_inds = sorted(
        indicators, key=lambda x: severity_rank.get(x.severity, 0), reverse=True
    )

    # Get top 2 unique indicator titles that are at least MEDIUM severity
    top_titles = []
    for ind in sorted_inds:
        if ind.severity in ["CRITICAL", "HIGH", "MEDIUM"]:
            if ind.title not in top_titles:
                top_titles.append(ind.title)
        if len(top_titles) >= 2:
            break

    includes_text = f" Includes: {', '.join(top_titles)}." if top_titles else ""

    if threat_level in ["MEDIUM", "HIGH"]:
        return f"Message exhibits anomalous characteristics requiring caution.{includes_text}"

    if threat_level == "CRITICAL":
        return f"High confidence of malicious intent.{includes_text}"

    return "Status unknown."
