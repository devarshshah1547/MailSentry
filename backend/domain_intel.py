from __future__ import annotations

import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx
from models import DomainIntelligenceResponse, LookalikeMatch

logger = logging.getLogger("mailsentry.domain_intel")

# Protected / reference domains for impersonation & typosquatting detection
CORE_TRUSTED_DOMAINS = [
    "company.example",
    "internal-corp.example",
    "paypal.com",
]

KNOWN_BRAND_DOMAINS = [
    "paypal.com",
    "microsoft.com",
    "google.com",
    "apple.com",
    "amazon.com",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "citibank.com",
    "hdfcbank.com",
    "icicibank.com",
    "sbi.co.in",
    "stripe.com",
    "dropbox.com",
    "docusign.com",
    "github.com",
    "linkedin.com",
]

_DECEPTIVE_KEYWORDS = (
    "security",
    "secure",
    "support",
    "finance",
    "verify",
    "login",
    "account",
    "billing",
    "update",
    "alert",
    "auth",
    "helpdesk",
    "wire",
    "portal",
)

_RESERVED_TLDS = (".example", ".local", ".internal", ".localhost", ".test", ".invalid")

# In-memory TTL cache: domain -> (expires_at, DomainIntelligenceResponse)
_DOMAIN_CACHE: Dict[str, Tuple[float, DomainIntelligenceResponse]] = {}


def clear_domain_intel_cache() -> None:
    """Clear the in-memory domain intelligence cache (primarily for tests)."""
    _DOMAIN_CACHE.clear()


def _extract_label_and_tld(domain: str) -> Tuple[str, str]:
    parts = [p for p in domain.lower().strip().split(".") if p]
    if len(parts) < 2:
        return domain.lower(), ""
    # Handle common 2-level ccSLDs such as .co.in, .co.uk
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net"} and len(parts[-1]) == 2:
        return parts[-3], ".".join(parts[-2:])
    return parts[-2], parts[-1]


def _damerau_levenshtein(a: str, b: str) -> int:
    """Compute Damerau-Levenshtein edit distance between two short strings."""
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,
                d[i][j - 1] + 1,
                d[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + cost)
    return d[la][lb]


def _homoglyph_variants(text: str) -> List[str]:
    """Generate normalized variants reversing common homoglyph/leetspeak substitutions."""
    base = (
        text.lower()
        .replace("0", "o")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("rn", "m")
        .replace("vv", "w")
        .replace("-", "")
    )
    # Handle '1' -> 'l' and '1' -> 'i' as distinct variants
    return list({base.replace("1", "l"), base.replace("1", "i")})


def analyze_lookalike_domain(
    candidate_domain: str, reference_domains: Optional[List[str]] = None
) -> Optional[LookalikeMatch]:
    """
    Heuristic similarity check comparing candidate_domain against legitimate domains.
    Returns a LookalikeMatch with explanation if deceptive similarity is found.
    """
    cand = (candidate_domain or "").strip().lower().rstrip(".")
    if not cand or "." not in cand:
        return None

    refs = reference_domains or (CORE_TRUSTED_DOMAINS + [d for d in KNOWN_BRAND_DOMAINS if d not in CORE_TRUSTED_DOMAINS])
    if cand in refs:
        return None

    cand_label, cand_tld = _extract_label_and_tld(cand)
    cand_variants = _homoglyph_variants(cand_label)

    # Punycode / IDN detection
    if "xn--" in cand:
        return LookalikeMatch(
            target_domain="IDN / Punycode",
            technique="punycode_idn",
            confidence="heuristic",
            explanation=f"Domain '{cand}' uses Punycode (xn--) encoding, which can mask Unicode homoglyph characters.",
        )

    for ref in refs:
        ref_lower = ref.lower()
        if cand == ref_lower:
            return None
        # Allow genuine subdomains of the reference domain
        if cand.endswith(f".{ref_lower}"):
            return None

        ref_label, ref_tld = _extract_label_and_tld(ref_lower)
        ref_variants = _homoglyph_variants(ref_label)

        # 1. Homoglyph / character substitution on apex label
        if any(cv == rv for cv in cand_variants for rv in ref_variants) and cand_label != ref_label:
            return LookalikeMatch(
                target_domain=ref_lower,
                technique="homoglyph_substitution",
                confidence="heuristic",
                explanation=(
                    f"Domain '{cand}' uses character substitution (e.g., digit/glyph swap such as '1'->'l'/'i' or '0'->'o') "
                    f"to mimic legitimate domain '{ref_lower}'."
                ),
            )

        # 2. Brand + deceptive keyword combo (including homoglyph-normalized brand)
        if len(ref_label) >= 4:
            for cv in cand_variants:
                if ref_label in cv:
                    has_kw = any(kw in cand for kw in _DECEPTIVE_KEYWORDS)
                    if has_kw or "-" in cand_label:
                        return LookalikeMatch(
                            target_domain=ref_lower,
                            technique="brand_combo_squatting",
                            confidence="heuristic",
                            explanation=(
                                f"Domain '{cand}' embeds brand or homoglyph of '{ref_lower}' alongside deceptive/hyphenated "
                                f"terms (e.g. security/support/verify/finance)."
                            ),
                        )

        # 3. Edit-distance typosquatting (only for labels >= 5 chars to limit short-word false positives)
        if len(ref_label) >= 5 and abs(len(cand_label) - len(ref_label)) <= 2:
            dist = _damerau_levenshtein(cand_label, ref_label)
            if 1 <= dist <= (1 if len(ref_label) <= 6 else 2):
                return LookalikeMatch(
                    target_domain=ref_lower,
                    technique="typosquatting_edit_distance",
                    confidence="heuristic",
                    explanation=(
                        f"Domain '{cand}' is within {dist} character edit(s) of legitimate domain '{ref_lower}' "
                        "(possible typosquatting)."
                    ),
                )

        # 4. Same label, different TLD impersonation (e.g., paypal.co vs paypal.com)
        if cand_label == ref_label and cand_tld and ref_tld and cand_tld != ref_tld and len(ref_label) >= 5:
            return LookalikeMatch(
                target_domain=ref_lower,
                technique="tld_swap",
                confidence="heuristic",
                explanation=(
                    f"Domain '{cand}' uses the same brand label '{cand_label}' under a different TLD (.{cand_tld}) "
                    f"than '{ref_lower}'."
                ),
            )

    return None


def _is_reserved_domain(domain: str) -> bool:
    d = domain.lower().strip(".")
    return any(d.endswith(tld) or d == tld.lstrip(".") for tld in _RESERVED_TLDS)


def _query_doh_records(domain: str, rtype: str, timeout_sec: float) -> List[str]:
    """Query DNS-over-HTTPS (dns.google) for A, MX, or TXT records."""
    url = "https://dns.google/resolve"
    with httpx.Client(timeout=timeout_sec) as client:
        resp = client.get(url, params={"name": domain, "type": rtype})
        resp.raise_for_status()
        data = resp.json()
    answers = data.get("Answer") or []
    results: List[str] = []
    for ans in answers:
        val = str(ans.get("data", "")).strip().strip('"')
        if val and val not in results:
            results.append(val)
    return results


def _parse_rdap_date(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        cleaned = value.replace("Z", "+00:00")
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def _query_rdap(domain: str, timeout_sec: float) -> Dict[str, Any]:
    """Query RDAP registration metadata (no API key required)."""
    url = f"https://rdap.org/domain/{domain}"
    with httpx.Client(timeout=timeout_sec, follow_redirects=True) as client:
        resp = client.get(url)
        if resp.status_code == 404:
            return {"status": "not_found"}
        resp.raise_for_status()
        data = resp.json()

    reg_date: Optional[str] = None
    exp_date: Optional[str] = None
    age_days: Optional[int] = None
    for ev in data.get("events") or []:
        action = str(ev.get("eventAction", "")).lower()
        if action == "registration" and not reg_date:
            reg_date = ev.get("eventDate")
        elif action == "expiration" and not exp_date:
            exp_date = ev.get("eventDate")

    reg_dt = _parse_rdap_date(reg_date)
    if reg_dt is not None:
        if reg_dt.tzinfo is None:
            reg_dt = reg_dt.replace(tzinfo=timezone.utc)
        age_days = max(0, (datetime.now(timezone.utc) - reg_dt).days)

    registrar = "Unavailable"
    for ent in data.get("entities") or []:
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrar = str(item[3]).strip() or registrar
                        break
            if registrar == "Unavailable" and ent.get("handle"):
                registrar = str(ent.get("handle"))
            break

    return {
        "status": "verified",
        "registration_date": reg_date,
        "expiration_date": exp_date,
        "domain_age_days": age_days,
        "registrar": registrar,
        "rdap_statuses": [str(s) for s in (data.get("status") or [])][:5],
    }


def _query_virustotal_reputation(
    domain: str, api_key: str, timeout_sec: float
) -> Dict[str, Any]:
    """Optional domain reputation check via VirusTotal v3 API when VIRUSTOTAL_API_KEY is set."""
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": api_key}
    with httpx.Client(timeout=timeout_sec) as client:
        resp = client.get(url, headers=headers)
        resp.raise_for_status()
        data = resp.json()
    attrs = (data.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    harmless = int(stats.get("harmless") or 0)
    return {
        "status": "verified",
        "source": "VirusTotal v3",
        "malicious_votes": malicious,
        "suspicious_votes": suspicious,
        "harmless_votes": harmless,
        "summary": (
            f"VirusTotal: {malicious} malicious, {suspicious} suspicious, "
            f"{harmless} harmless vendor verdicts."
        ),
    }


def lookup_domain_intelligence(domain: str) -> DomainIntelligenceResponse:
    """
    Perform domain intelligence analysis combining:
    - Heuristic lookalike & structural analysis
    - Verified DNS / MX / SPF / DMARC record checks (via DoH)
    - Verified RDAP registration & age metadata
    - Optional external reputation check (VirusTotal if configured)
    Never fabricates DNS/WHOIS data on failures or reserved domains.
    """
    clean_domain = (domain or "").strip().lower().rstrip(".")
    if not clean_domain or clean_domain == "unknown" or "." not in clean_domain:
        return DomainIntelligenceResponse(
            domain=domain or "unknown",
            dns_status="unavailable",
            rdap_status="unavailable",
            reputation_status="unavailable",
            reputation_summary="No valid domain was extracted from the sender address.",
            lookalike_match=None,
            notes=["Domain extraction returned empty or invalid domain."],
        )

    ttl_sec = float(os.getenv("DOMAIN_INTEL_CACHE_TTL_SECONDS", "3600"))
    now = time.monotonic()
    cached = _DOMAIN_CACHE.get(clean_domain)
    if cached and cached[0] > now:
        return cached[1]

    lookalike = analyze_lookalike_domain(clean_domain)
    notes: List[str] = []

    if _is_reserved_domain(clean_domain):
        notes.append(
            f"'{clean_domain}' uses a reserved documentation/local TLD; live DNS and RDAP lookups were skipped."
        )
        res = DomainIntelligenceResponse(
            domain=clean_domain,
            dns_status="skipped_reserved",
            rdap_status="skipped_reserved",
            reputation_status="unavailable",
            reputation_summary="External reputation unavailable for reserved/documentation TLD.",
            lookalike_match=lookalike,
            notes=notes,
        )
        return res

    enabled = os.getenv("DOMAIN_INTEL_ENABLED", "true").strip().lower() not in {
        "0",
        "false",
        "no",
        "off",
    }
    timeout_sec = float(os.getenv("DOMAIN_INTEL_TIMEOUT_SECONDS", "2.5"))

    a_records: List[str] = []
    mx_records: List[str] = []
    spf_record: Optional[str] = None
    dmarc_record: Optional[str] = None
    dns_status = "unavailable"

    rdap_status = "unavailable"
    registrar: Optional[str] = None
    registration_date: Optional[str] = None
    expiration_date: Optional[str] = None
    domain_age_days: Optional[int] = None

    reputation_status = "unavailable"
    reputation_source: Optional[str] = None
    reputation_summary = "No external domain reputation API key configured (heuristic & DNS/RDAP checks only)."

    if not enabled:
        notes.append("External domain lookups are disabled (DOMAIN_INTEL_ENABLED=false).")
    else:
        # 1. DNS (A, MX, TXT SPF, _dmarc TXT)
        try:
            a_records = _query_doh_records(clean_domain, "A", timeout_sec)
            mx_records = _query_doh_records(clean_domain, "MX", timeout_sec)
            txt_records = _query_doh_records(clean_domain, "TXT", timeout_sec)
            spf_candidates = [t for t in txt_records if t.lower().startswith("v=spf1")]
            spf_record = spf_candidates[0] if spf_candidates else None
            dmarc_txts = _query_doh_records(f"_dmarc.{clean_domain}", "TXT", timeout_sec)
            dmarc_candidates = [t for t in dmarc_txts if t.lower().startswith("v=dmarc1")]
            dmarc_record = dmarc_candidates[0] if dmarc_candidates else None
            dns_status = "verified"
            if not mx_records:
                notes.append("Verified DNS query returned no MX mail-exchanger records for this domain.")
        except Exception as exc:
            logger.warning("DNS lookup failed for %s (%s)", clean_domain, type(exc).__name__)
            dns_status = "unavailable"
            notes.append(f"Live DNS lookup unavailable ({type(exc).__name__}).")

        # 2. RDAP (WHOIS replacement)
        try:
            rdap = _query_rdap(clean_domain, timeout_sec)
            rdap_status = rdap.get("status", "unavailable")
            registrar = rdap.get("registrar")
            registration_date = rdap.get("registration_date")
            expiration_date = rdap.get("expiration_date")
            domain_age_days = rdap.get("domain_age_days")
            if domain_age_days is not None and domain_age_days < 30:
                notes.append(
                    f"Domain was registered recently ({domain_age_days} day(s) ago); "
                    "new registration alone is not proof of malicious intent, but warrants heightened scrutiny when combined with other anomalies."
                )
        except Exception as exc:
            logger.warning("RDAP lookup failed for %s (%s)", clean_domain, type(exc).__name__)
            rdap_status = "unavailable"
            notes.append(f"RDAP registration/age lookup unavailable ({type(exc).__name__}).")

        # 3. Optional VirusTotal reputation check (key never exposed)
        vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
        if vt_key:
            try:
                vt = _query_virustotal_reputation(clean_domain, vt_key, timeout_sec)
                reputation_status = vt["status"]
                reputation_source = vt["source"]
                reputation_summary = vt["summary"]
            except Exception as exc:
                logger.warning("VirusTotal lookup failed for %s (%s)", clean_domain, type(exc).__name__)
                reputation_status = "unavailable"
                reputation_summary = f"External reputation service unavailable ({type(exc).__name__})."

    result = DomainIntelligenceResponse(
        domain=clean_domain,
        dns_status=dns_status,
        a_records=a_records,
        mx_records=mx_records,
        spf_record=spf_record,
        dmarc_record=dmarc_record,
        rdap_status=rdap_status,
        registrar=registrar,
        registration_date=registration_date,
        expiration_date=expiration_date,
        domain_age_days=domain_age_days,
        reputation_status=reputation_status,
        reputation_source=reputation_source,
        reputation_summary=reputation_summary,
        lookalike_match=lookalike,
        notes=notes,
    )

    if enabled and (dns_status == "verified" or rdap_status == "verified"):
        if ttl_sec > 0:
            _DOMAIN_CACHE[clean_domain] = (now + ttl_sec, result)

    return result
