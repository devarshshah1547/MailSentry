import logging
import os
from datetime import datetime, timezone
from typing import Tuple
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from dotenv import load_dotenv

logger = logging.getLogger("mailsentry.api")

from models import (
    EmailAnalysisRequest,
    AnalysisResponse,
    IPInformation,
    ThreatIndicator,
    EvidenceVerifyRequest,
    EvidenceVerifyResponse,
    ForensicReportRequest,
    DomainIntelligenceRequest,
    DomainIntelligenceResponse,
    CampaignCorrelateRequest,
    CampaignCorrelationResponse,
)
from parser import ParsedEmail, parse_raw_email
from ip_intel import classify_ip
from domain_intel import lookup_domain_intelligence
from bec_detector import SEVERITY_POINTS
from report_pdf import compute_sha256, generate_forensic_pdf
from campaign_store import (
    clear_campaign_history,
    correlate_campaign,
    list_stored_emails,
    record_analysis,
)
from analyzer import (
    analyze_identity,
    analyze_authentication,
    analyze_content,
    analyze_domain_risk,
    analyze_relay_path,
    get_geolocation,
    calculate_threat_score,
    get_threat_level,
    generate_forensic_summary,
)

# Load environment variables
load_dotenv()

app = FastAPI(title="MailSentry Backend", version="1.0.0")

# Configure CORS
origins_str = os.getenv(
    "CORS_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080,http://127.0.0.1:8080",
)
origins = [origin.strip() for origin in origins_str.split(",") if origin.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition", "X-Report-ID", "X-Evidence-SHA256"],
)


@app.get("/health")
async def health_check():
    return {"status": "ok", "service": "MailSentry backend"}


def _run_analysis_pipeline(email_content: str) -> Tuple[ParsedEmail, AnalysisResponse]:
    # Phase 3: Parse email
    parsed = parse_raw_email(email_content)

    # Phases 4-9: Analysis modules
    identity_inds = analyze_identity(parsed)
    has_header_impersonation = any(i.id == "exec-imp" for i in identity_inds)
    auth_checks = analyze_authentication(parsed)
    content_inds, suspicious_links = analyze_content(
        parsed, has_header_impersonation=has_header_impersonation
    )
    domain_risk_level, domain_risk_exp = analyze_domain_risk(parsed)
    origin_ip, relay_path = analyze_relay_path(parsed)
    if origin_ip == "No Public Origin IP" and parsed.received_ips:
        # Determine whether observed non-public IPs are private/internal or reserved/doc
        non_public_classes = {classify_ip(ip)[0] for ip in parsed.received_ips}
        if non_public_classes & {"private", "loopback", "link_local"}:
            geo = get_geolocation(parsed.received_ips[0])
            geo.origin_notes = (
                f"Only private/internal IP address(es) were observed ({', '.join(parsed.received_ips)}); "
                "excluded from public origin attribution and geolocation."
            )
        else:
            geo = get_geolocation(parsed.received_ips[0])
            geo.origin_notes = (
                f"Only reserved/special-use IP address(es) were observed ({', '.join(parsed.received_ips)}); "
                "excluded from public geolocation lookups."
            )
    else:
        geo = get_geolocation(origin_ip)

    if parsed.x_originating_ip:
        supp = f" Supplemental X-Originating-IP header observed: {parsed.x_originating_ip}."
        geo.origin_notes = f"{geo.origin_notes or ''}{supp}".strip()

    # Aggregate indicators
    all_indicators = identity_inds + content_inds

    # Surface verified external IP infrastructure indicators without duplicating
    if geo.is_tor is True:
        all_indicators.append(
            ThreatIndicator(
                id="infra-tor",
                title="Tor Exit Node Infrastructure",
                severity="HIGH",
                explanation=f"Originating public IP ({origin_ip}) shows Tor exit-node indicators ({geo.organization}).",
                category="infrastructure",
                signal_type="infrastructure",
                score_impact=SEVERITY_POINTS["HIGH"],
                evidence=[f"IP: {origin_ip}"],
            )
        )
        for hop in relay_path:
            if origin_ip in hop.detail:
                hop.status = "SUSPECT"
    elif geo.is_vpn_or_proxy is True:
        all_indicators.append(
            ThreatIndicator(
                id="infra-proxy",
                title="VPN / Proxy Relay Infrastructure",
                severity="MEDIUM",
                explanation=f"Originating public IP ({origin_ip}) is flagged as a VPN or proxy endpoint ({geo.organization}).",
                category="infrastructure",
                signal_type="infrastructure",
                score_impact=SEVERITY_POINTS["MEDIUM"],
                evidence=[f"IP: {origin_ip}"],
            )
        )
        for hop in relay_path:
            if origin_ip in hop.detail:
                hop.status = "SUSPECT"
    elif geo.is_hosting is True:
        all_indicators.append(
            ThreatIndicator(
                id="infra-hosting",
                title="Cloud / VPS Hosting Infrastructure",
                severity="LOW",
                explanation=(
                    f"Originating public IP ({origin_ip}) resolves to hosting/cloud infrastructure "
                    f"({geo.hosting_provider or geo.organization})."
                ),
                category="infrastructure",
                signal_type="infrastructure",
                score_impact=SEVERITY_POINTS["LOW"],
                evidence=[f"IP: {origin_ip}"],
            )
        )

    # Add a domain risk indicator if it's HIGH or CRITICAL to surface it
    if domain_risk_level in ["HIGH", "CRITICAL"]:
        if not any(i.id == "sus-domain" for i in all_indicators):
            all_indicators.append(
                ThreatIndicator(
                    id="sus-domain",
                    title="Suspicious Domain Infrastructure",
                    severity=domain_risk_level,
                    explanation=domain_risk_exp,
                    category="domain",
                    signal_type="domain",
                    score_impact=SEVERITY_POINTS.get(domain_risk_level, 0),
                    evidence=[parsed.from_domain] if parsed.from_domain else None,
                )
            )

    # Phase 10: Calculate score
    score = calculate_threat_score(all_indicators, auth_checks, domain_risk_level)

    # Phase 11: Determine threat level
    threat_level = get_threat_level(score)

    # Phase 12: Forensic summary
    summary = generate_forensic_summary(threat_level, all_indicators)

    # Distinguish phishing, BEC, impersonation, and social engineering in classification
    signal_types = {i.signal_type for i in all_indicators if i.signal_type}
    has_phishing_sig = "phishing" in signal_types
    has_bec_sig = bool(signal_types & {"bec", "social_engineering"})
    has_imp_sig = "impersonation" in signal_types

    if threat_level == "LOW":
        classification = "Clean"
    elif threat_level == "MEDIUM":
        if has_bec_sig and not has_phishing_sig:
            classification = "BEC / Social Engineering"
        else:
            classification = "Suspicious Activity"
    else:
        if has_phishing_sig and has_bec_sig:
            classification = "Phishing / BEC"
        elif has_bec_sig and not has_phishing_sig:
            classification = "BEC / Social Engineering"
        elif has_phishing_sig:
            classification = "Phishing / Impersonation" if has_imp_sig else "Phishing"
        elif has_imp_sig:
            classification = "Impersonation / Spoofing"
        else:
            classification = "Phishing / BEC"

    # IP Info
    ip_info = IPInformation(origin_ip=origin_ip, relay_ips=parsed.received_ips)

    response = AnalysisResponse(
        risk_score=score,
        threat_level=threat_level,
        classification=classification,
        sender=parsed.from_email or "unknown",
        reply_to=parsed.reply_to_email or "unknown",
        return_path=parsed.return_path_email or "unknown",
        domain=parsed.from_domain or "unknown",
        message_id=parsed.raw_message_id or "unknown",
        domain_risk=domain_risk_level,
        authentication=auth_checks,
        indicators=all_indicators,
        suspicious_links=suspicious_links,
        ips=ip_info,
        geolocation=geo,
        relay_path=relay_path,
        confidence=95,
        forensic_summary=summary,
        analyzed_at=datetime.now(timezone.utc).isoformat(),
        source="api",
    )
    return parsed, response


@app.post("/analyze-email", response_model=AnalysisResponse)
async def analyze_email(request: EmailAnalysisRequest):
    if len(request.email_content) > 5_000_000:
        raise HTTPException(status_code=413, detail="Payload too large")

    try:
        parsed, analysis = _run_analysis_pipeline(request.email_content)
        try:
            record_analysis(
                raw_email=request.email_content,
                parsed=parsed,
                analysis=analysis,
                original_filename=request.original_filename,
            )
        except Exception:
            logger.warning("Failed to persist analysis summary to campaign store")
        return analysis
    except HTTPException:
        raise
    except Exception:
        logger.exception(
            "Unexpected error processing email analysis request (payload length: %d)",
            len(request.email_content),
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred during email analysis.",
        )


@app.post("/verify-evidence", response_model=EvidenceVerifyResponse)
async def verify_evidence(request: EvidenceVerifyRequest):
    if len(request.email_content) > 5_000_000:
        raise HTTPException(status_code=413, detail="Payload too large")

    sha256_hex, byte_len = compute_sha256(request.email_content)
    expected = (request.expected_sha256 or "").strip().lower() or None
    matches = (sha256_hex == expected) if expected is not None else None

    return EvidenceVerifyResponse(
        sha256=sha256_hex,
        byte_length=byte_len,
        original_filename=request.original_filename or "pasted-email.txt",
        acquired_at=request.acquired_at,
        verified_at=datetime.now(timezone.utc).isoformat(),
        expected_sha256=expected,
        matches=matches,
    )


@app.post("/report/pdf")
async def generate_report_pdf(request: ForensicReportRequest):
    if len(request.email_content) > 5_000_000:
        raise HTTPException(status_code=413, detail="Payload too large")

    try:
        if request.analysis is not None:
            parsed = parse_raw_email(request.email_content)
            analysis = request.analysis
        else:
            parsed, analysis = _run_analysis_pipeline(request.email_content)

        domain_intel = (
            lookup_domain_intelligence(analysis.domain)
            if analysis.domain and analysis.domain != "unknown"
            else None
        )
        pdf_bytes, report_id, sha256_hex = generate_forensic_pdf(
            raw_email=request.email_content,
            parsed=parsed,
            analysis=analysis,
            original_filename=request.original_filename,
            acquired_at=request.acquired_at,
            domain_intel=domain_intel,
        )
        filename = f"MailSentry-Forensic-Report-{sha256_hex[:8]}.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Report-ID": report_id,
                "X-Evidence-SHA256": sha256_hex,
            },
        )
    except HTTPException:
        raise
    except Exception:
        logger.exception(
            "Unexpected error generating forensic PDF report (payload length: %d)",
            len(request.email_content),
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred while generating the forensic report.",
        )


@app.post("/domain-intel", response_model=DomainIntelligenceResponse)
async def get_domain_intelligence(request: DomainIntelligenceRequest):
    try:
        return lookup_domain_intelligence(request.domain)
    except Exception:
        logger.exception("Unexpected error in domain intelligence lookup")
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred during domain intelligence lookup.",
        )


@app.post("/campaigns/correlate", response_model=CampaignCorrelationResponse)
async def correlate_campaign_endpoint(request: CampaignCorrelateRequest):
    sha256_hex = (request.sha256 or "").strip().lower()
    if not sha256_hex and request.email_content:
        sha256_hex, _ = compute_sha256(request.email_content.strip())
    if not sha256_hex:
        raise HTTPException(
            status_code=422, detail="Provide sha256 or email_content for correlation."
        )
    return correlate_campaign(sha256_hex)


@app.get("/campaigns/history")
async def get_campaign_history():
    items = list_stored_emails(limit=50)
    return {"count": len(items), "items": [i.model_dump() for i in items]}


@app.delete("/campaigns/history")
async def delete_campaign_history():
    removed = clear_campaign_history()
    return {"removed": removed}


from demo_emails import DEMO_EMAILS


@app.get("/demo-emails")
async def get_demo_emails():
    return DEMO_EMAILS
