from __future__ import annotations

import hashlib
import textwrap
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from models import AnalysisResponse, DomainIntelligenceResponse
from parser import ParsedEmail


def compute_sha256(raw_content: str) -> Tuple[str, int]:
    """Compute SHA-256 hex digest and UTF-8 byte length of the raw email payload."""
    raw_bytes = raw_content.encode("utf-8")
    return hashlib.sha256(raw_bytes).hexdigest(), len(raw_bytes)


def build_report_id(sha256_hex: str, analyzed_at: str) -> str:
    """Create a deterministic, traceable forensic report identifier."""
    date_part = analyzed_at[:10].replace("-", "") if len(analyzed_at) >= 10 else datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"MS-{date_part}-{sha256_hex[:8].upper()}"


def _pdf_safe(text: str) -> str:
    """Normalize text to clean ASCII and escape PDF string delimiters."""
    if not text:
        return ""
    replacements = {
        "\u20b9": "INR ",
        "\u20ac": "EUR ",
        "\u00a3": "GBP ",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2013": "-",
        "\u2014": "-",
        "\u2022": "*",
        "\u00b0": " deg",
        "\u00a0": " ",
        "\r": "",
        "\t": "  ",
    }
    out = text
    for src, dst in replacements.items():
        out = out.replace(src, dst)
    # Replace remaining non-printable / non-ASCII chars safely
    ascii_chars = []
    for ch in out:
        code = ord(ch)
        if ch == "\n" or 32 <= code <= 126:
            ascii_chars.append(ch)
        else:
            ascii_chars.append("?")
    cleaned = "".join(ascii_chars)
    return cleaned.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class _PDFCanvas:
    """Minimal multi-page PDF 1.4 writer using standard Type 1 fonts."""

    PAGE_W = 612.0
    PAGE_H = 792.0
    MARGIN_X = 44.0
    TOP_Y = 746.0
    BOTTOM_Y = 52.0
    CONTENT_W = PAGE_W - 2 * MARGIN_X

    def __init__(self, report_id: str) -> None:
        self.report_id = report_id
        self.pages: List[List[str]] = [[]]
        self.y = self.TOP_Y

    @property
    def _cur(self) -> List[str]:
        return self.pages[-1]

    def _new_page(self) -> None:
        self.pages.append([])
        self.y = self.TOP_Y
        # Subtle running header on continuation pages
        self.draw_text(
            f"MailSentry Forensic Report  |  Report ID: {self.report_id}",
            x=self.MARGIN_X,
            y=768.0,
            font="F1",
            size=8.0,
            rgb=(0.40, 0.45, 0.52),
        )
        self.draw_line(self.MARGIN_X, 762.0, self.PAGE_W - self.MARGIN_X, 762.0, rgb=(0.82, 0.86, 0.90), width=0.6)

    def ensure_space(self, height: float) -> None:
        if self.y - height < self.BOTTOM_Y:
            self._new_page()

    def draw_rect(
        self,
        x: float,
        y_bottom: float,
        w: float,
        h: float,
        fill_rgb: Optional[Tuple[float, float, float]] = None,
        stroke_rgb: Optional[Tuple[float, float, float]] = None,
        width: float = 0.8,
    ) -> None:
        cmds: List[str] = ["q"]
        if fill_rgb:
            cmds.append(f"{fill_rgb[0]:.3f} {fill_rgb[1]:.3f} {fill_rgb[2]:.3f} rg")
        if stroke_rgb:
            cmds.append(f"{stroke_rgb[0]:.3f} {stroke_rgb[1]:.3f} {stroke_rgb[2]:.3f} RG {width:.2f} w")
        op = "B" if (fill_rgb and stroke_rgb) else ("f" if fill_rgb else "S")
        cmds.append(f"{x:.2f} {y_bottom:.2f} {w:.2f} {h:.2f} re {op}")
        cmds.append("Q")
        self._cur.append(" ".join(cmds))

    def draw_line(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        rgb: Tuple[float, float, float] = (0.75, 0.80, 0.86),
        width: float = 0.8,
    ) -> None:
        self._cur.append(
            f"q {rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} RG {width:.2f} w "
            f"{x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S Q"
        )

    def draw_text(
        self,
        text: str,
        x: float,
        y: float,
        font: str = "F1",
        size: float = 9.5,
        rgb: Tuple[float, float, float] = (0.12, 0.15, 0.20),
    ) -> None:
        safe = _pdf_safe(text)
        self._cur.append(
            f"BT /{font} {size:.1f} Tf {rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} rg "
            f"1 0 0 1 {x:.2f} {y:.2f} Tm ({safe}) Tj ET"
        )

    def section_header(self, title: str) -> None:
        self.ensure_space(30.0)
        self.y -= 8.0
        self.draw_rect(self.MARGIN_X, self.y - 4.0, self.CONTENT_W, 18.0, fill_rgb=(0.93, 0.96, 0.99))
        self.draw_rect(self.MARGIN_X, self.y - 4.0, 3.5, 18.0, fill_rgb=(0.04, 0.55, 0.72))
        self.draw_text(title, x=self.MARGIN_X + 10.0, y=self.y + 1.5, font="F2", size=10.5, rgb=(0.06, 0.14, 0.24))
        self.y -= 16.0

    def kv_row(self, key: str, value: str, mono: bool = False) -> None:
        val_str = (value or "").strip() or "Unavailable"
        wrap_width = 68 if mono else 74
        lines = textwrap.wrap(val_str, width=wrap_width, break_long_words=True, break_on_hyphens=False) or ["Unavailable"]
        row_h = max(13.5, len(lines) * 12.0 + 2.0)
        self.ensure_space(row_h)
        self.draw_text(f"{key}:", x=self.MARGIN_X + 4.0, y=self.y, font="F2", size=9.0, rgb=(0.25, 0.30, 0.38))
        font = "F3" if mono else "F1"
        size = 8.5 if mono else 9.0
        for i, line in enumerate(lines):
            self.draw_text(line, x=self.MARGIN_X + 148.0, y=self.y - (i * 12.0), font=font, size=size, rgb=(0.10, 0.13, 0.18))
        self.y -= row_h

    def paragraph(self, text: str, font: str = "F1", size: float = 9.0, indent: float = 4.0, rgb: Tuple[float, float, float] = (0.14, 0.18, 0.24)) -> None:
        width = 76 if font == "F3" else 92
        for raw_para in (text or "").splitlines() or [""]:
            wrapped = textwrap.wrap(raw_para, width=width, break_long_words=True, break_on_hyphens=False) or [""]
            for line in wrapped:
                self.ensure_space(13.0)
                self.draw_text(line, x=self.MARGIN_X + indent, y=self.y, font=font, size=size, rgb=rgb)
                self.y -= 12.5

    def bullet(self, heading: str, body: str) -> None:
        self.ensure_space(24.0)
        self.draw_text(f"* {heading}", x=self.MARGIN_X + 6.0, y=self.y, font="F2", size=9.0, rgb=(0.08, 0.16, 0.26))
        self.y -= 12.0
        if body:
            self.paragraph(body, indent=14.0, size=8.8, rgb=(0.22, 0.26, 0.32))
            self.y -= 2.0

    def render_bytes(self) -> bytes:
        total = len(self.pages)
        for idx, page_cmds in enumerate(self.pages, start=1):
            # Footer on every page
            footer_cmds = [
                f"q 0.82 0.86 0.90 RG 0.6 w {self.MARGIN_X:.2f} 38.00 m {self.PAGE_W - self.MARGIN_X:.2f} 38.00 l S Q",
                f"BT /F1 8.0 Tf 0.42 0.47 0.54 rg 1 0 0 1 {self.MARGIN_X:.2f} 26.00 Tm ({_pdf_safe('MailSentry Forensic Intelligence Platform - Investigative Output')}) Tj ET",
                f"BT /F1 8.0 Tf 0.42 0.47 0.54 rg 1 0 0 1 {self.PAGE_W - self.MARGIN_X - 56:.2f} 26.00 Tm ({_pdf_safe(f'Page {idx} of {total}')}) Tj ET",
            ]
            page_cmds.extend(footer_cmds)

        # Build PDF objects
        # 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold, 5: F3 Courier
        # Then per page: Page object + Content stream object
        objects: List[bytes] = []
        page_obj_nums: List[int] = []
        next_obj_num = 6

        page_entries: List[Tuple[int, int, bytes]] = []
        for page_cmds in self.pages:
            page_num = next_obj_num
            stream_num = next_obj_num + 1
            next_obj_num += 2
            page_obj_nums.append(page_num)
            stream_data = "\n".join(page_cmds).encode("latin-1")
            page_entries.append((page_num, stream_num, stream_data))

        kids_str = " ".join(f"{n} 0 R" for n in page_obj_nums)
        objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
        objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids_str}] /Count {len(page_obj_nums)} >>\nendobj\n".encode("latin-1"))
        objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
        objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")
        objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n")

        for page_num, stream_num, stream_data in page_entries:
            page_obj = (
                f"{page_num} 0 obj\n"
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {stream_num} 0 R >>\nendobj\n"
            ).encode("latin-1")
            stream_obj = (
                f"{stream_num} 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode("latin-1")
                + stream_data
                + b"\nendstream\nendobj\n"
            )
            objects.append(page_obj)
            objects.append(stream_obj)

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: List[int] = [0]
        for obj in objects:
            offsets.append(len(out))
            out.extend(obj)

        xref_offset = len(out)
        out.extend(f"xref\n0 {len(offsets)}\n".encode("latin-1"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
        out.extend(
            (
                f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
                f"startxref\n{xref_offset}\n%%EOF\n"
            ).encode("latin-1")
        )
        return bytes(out)


def generate_forensic_pdf(
    *,
    raw_email: str,
    parsed: ParsedEmail,
    analysis: AnalysisResponse,
    original_filename: Optional[str] = None,
    acquired_at: Optional[str] = None,
    domain_intel: Optional[DomainIntelligenceResponse] = None,
) -> Tuple[bytes, str, str]:
    """
    Generate a structured, multi-page PDF forensic investigation report.
    Returns (pdf_bytes, report_id, sha256_hex).
    """
    sha256_hex, byte_len = compute_sha256(raw_email)
    report_id = build_report_id(sha256_hex, analysis.analyzed_at)
    canvas = _PDFCanvas(report_id)

    # Top title banner
    canvas.draw_rect(canvas.MARGIN_X, 704.0, canvas.CONTENT_W, 52.0, fill_rgb=(0.06, 0.11, 0.19))
    canvas.draw_rect(canvas.MARGIN_X, 704.0, canvas.CONTENT_W, 3.0, fill_rgb=(0.04, 0.72, 0.85))
    canvas.draw_text("MAILSENTRY // FORENSIC INVESTIGATION REPORT", x=canvas.MARGIN_X + 12.0, y=735.0, font="F2", size=13.0, rgb=(0.95, 0.98, 1.0))
    canvas.draw_text(
        f"Report ID: {report_id}   |   Threat Level: {analysis.threat_level}   |   Risk Score: {analysis.risk_score}/100   |   Class: {analysis.classification}",
        x=canvas.MARGIN_X + 12.0,
        y=717.0,
        font="F1",
        size=8.6,
        rgb=(0.68, 0.88, 0.96),
    )
    canvas.y = 690.0

    # 1. Evidence & Case Metadata
    canvas.section_header("1. EVIDENCE PRESERVATION & REPORT IDENTIFICATION")
    canvas.kv_row("Report ID", report_id, mono=True)
    canvas.kv_row("Original Filename", original_filename or "Not provided (pasted raw email input)")
    canvas.kv_row("SHA-256 Digest", sha256_hex, mono=True)
    canvas.kv_row("Payload Size", f"{byte_len} bytes ({len(raw_email)} chars)", mono=True)
    canvas.kv_row("Acquisition Time", acquired_at or "Not recorded prior to submission", mono=True)
    canvas.kv_row("Analysis Time", analysis.analyzed_at, mono=True)

    # 2. Email Identity & Header Analysis
    canvas.section_header("2. SENDER, RECIPIENT & HEADER ANALYSIS")
    canvas.kv_row("Subject", parsed.subject or "Unavailable (missing Subject header)")
    canvas.kv_row("From (Sender)", parsed.raw_from or analysis.sender or "Unavailable")
    canvas.kv_row("To (Recipient)", parsed.raw_to or "Unavailable (missing To header)")
    canvas.kv_row("Reply-To", analysis.reply_to or "Unavailable", mono=True)
    canvas.kv_row("Return-Path", analysis.return_path or "Unavailable", mono=True)
    canvas.kv_row("Message-ID", analysis.message_id or "Unavailable", mono=True)
    canvas.kv_row("Received Hops", f"{len(analysis.relay_path)} hop(s) extracted from Received headers")
    for idx, hop in enumerate(analysis.relay_path, start=1):
        canvas.bullet(
            f"Hop {idx:02d}: {hop.label} [{hop.status}] - {hop.hostname}",
            hop.detail,
        )

    # 3. SPF, DKIM, DMARC Findings
    canvas.section_header("3. CRYPTOGRAPHIC AUTHENTICATION (SPF / DKIM / DMARC)")
    for check in analysis.authentication:
        canvas.bullet(f"{check.mechanism}: {check.result}", check.explanation)

    # 4. IP Extraction & Geolocation
    canvas.section_header("4. IP EXTRACTION, GEOLOCATION & INFRASTRUCTURE INTELLIGENCE")
    g = analysis.geolocation
    canvas.kv_row("Origin IP", analysis.ips.origin_ip, mono=True)
    canvas.kv_row("IP Classification", (g.ip_classification or "unknown").upper(), mono=True)
    canvas.kv_row("All Relay IPs", ", ".join(analysis.ips.relay_ips) if analysis.ips.relay_ips else "None extracted", mono=True)
    canvas.kv_row("Country / Region", f"{g.country}, {g.region}" if g.region else g.country)
    canvas.kv_row("City", g.city)
    canvas.kv_row("ISP / ASN", f"{g.isp or g.organization} (ASN: {g.asn or 'Unavailable'})")
    canvas.kv_row("Network Org", g.network_org or g.organization)
    canvas.kv_row("Hosting Provider", g.hosting_provider or "Unavailable")
    vpn_txt = "Detected" if g.is_vpn_or_proxy is True else ("Not Detected" if g.is_vpn_or_proxy is False else "Unavailable / Unverified")
    host_txt = "Detected" if g.is_hosting is True else ("Not Detected" if g.is_hosting is False else "Unavailable / Unverified")
    tor_txt = "Detected" if g.is_tor is True else ("Not Detected" if g.is_tor is False else "Unavailable / Unverified")
    canvas.kv_row("Infra Signals", f"VPN/Proxy: {vpn_txt} | Hosting: {host_txt} | Tor Exit: {tor_txt}")
    coords_txt = f"{g.latitude:.4f}, {g.longitude:.4f}" if (g.latitude != 0.0 or g.longitude != 0.0) else "Unavailable"
    canvas.kv_row("Coordinates", coords_txt, mono=True)
    canvas.kv_row("Intel Source", f"{g.intel_source or 'Unavailable'} (status: {g.intel_status or 'unknown'})")
    if g.origin_notes:
        canvas.paragraph(f"Trace Notes: {g.origin_notes}", size=8.6, rgb=(0.25, 0.30, 0.38))

    # 5. Domain Intelligence
    canvas.section_header("5. DOMAIN INTELLIGENCE")
    canvas.kv_row("Sender Domain", analysis.domain or "Unavailable", mono=True)
    canvas.kv_row("Domain Risk", analysis.domain_risk, mono=True)
    if domain_intel is not None:
        canvas.kv_row("DNS Status", domain_intel.dns_status.upper(), mono=True)
        canvas.kv_row("A Records", ", ".join(domain_intel.a_records) if domain_intel.a_records else "Unavailable", mono=True)
        canvas.kv_row("MX Records", ", ".join(domain_intel.mx_records) if domain_intel.mx_records else "Unavailable", mono=True)
        canvas.kv_row("Published SPF", domain_intel.spf_record or "Unavailable", mono=True)
        canvas.kv_row("Published DMARC", domain_intel.dmarc_record or "Unavailable", mono=True)
        canvas.kv_row("RDAP / WHOIS", domain_intel.rdap_status.upper(), mono=True)
        canvas.kv_row("Registrar", domain_intel.registrar or "Unavailable")
        age_str = f"{domain_intel.domain_age_days} days (registered {domain_intel.registration_date})" if domain_intel.domain_age_days is not None else "Unavailable"
        canvas.kv_row("Domain Age", age_str)
        canvas.kv_row("Reputation", f"{domain_intel.reputation_summary} (status: {domain_intel.reputation_status})")
        if domain_intel.lookalike_match is not None:
            m = domain_intel.lookalike_match
            canvas.bullet(
                f"Heuristic Lookalike Match -> {m.target_domain} [{m.technique}]",
                m.explanation,
            )
    domain_inds = [i for i in analysis.indicators if i.category == "domain"]
    if domain_inds:
        for di in domain_inds:
            canvas.bullet(f"{di.title} ({di.severity})", di.explanation)
    elif domain_intel is None or domain_intel.lookalike_match is None:
        canvas.paragraph("No domain lookalike or structural anomalies were flagged by heuristic checks.")

    # 6. Suspicious URL Findings
    canvas.section_header("6. SUSPICIOUS URL FINDINGS")
    if analysis.suspicious_links:
        for link in analysis.suspicious_links:
            canvas.bullet(f"[{link.risk}] {link.url}", link.reason)
    else:
        canvas.paragraph("No suspicious URLs were detected in the extracted message body.")

    # 7. Threat, BEC & Social Engineering Indicators
    canvas.section_header("7. THREAT, BEC & SOCIAL ENGINEERING INDICATORS")
    ind_pts = sum(i.score_impact or 0 for i in analysis.indicators)
    auth_fail_pts = sum(20 for a in analysis.authentication if a.result == "FAIL")
    domain_pts = {"CRITICAL": 50, "HIGH": 30, "MEDIUM": 15}.get(analysis.domain_risk, 0)
    canvas.kv_row("Threat Score", f"{analysis.risk_score} / 100 ({analysis.threat_level})")
    canvas.kv_row("Score Formula", f"Signals (+{ind_pts}) + Auth Fails (+{auth_fail_pts}) + Domain Risk (+{domain_pts}), capped at 100")
    if analysis.indicators:
        for ind in analysis.indicators:
            sig_label = f" | Type: {ind.signal_type.upper()}" if ind.signal_type else ""
            pts_label = f" | +{ind.score_impact} pts" if ind.score_impact is not None else ""
            ev_label = f" | Evidence: {', '.join(ind.evidence)}" if ind.evidence else ""
            canvas.bullet(
                f"[{ind.severity}{sig_label}{pts_label}] {ind.title}",
                f"{ind.explanation}{ev_label}",
            )
    else:
        canvas.paragraph("No threat indicators were triggered.")

    # 8. Observations vs Investigative Conclusions & Limitations
    canvas.section_header("8. OBSERVATIONS VS. CONCLUSIONS & LIMITATIONS")
    canvas.bullet(
        "Direct Observations (Parsed Headers & Content)",
        f"Sender='{analysis.sender}', Reply-To='{analysis.reply_to}', Return-Path='{analysis.return_path}', "
        f"Origin IP='{analysis.ips.origin_ip}' ({g.ip_classification or 'unknown'}), "
        f"Auth={[(a.mechanism, a.result) for a in analysis.authentication]}.",
    )
    canvas.bullet(
        "External Intelligence (Non-Authoritative Third-Party Data)",
        f"IP intelligence source='{g.intel_source or 'none'}' status='{g.intel_status or 'unavailable'}'. "
        "IP geolocation reflects approximate BGP/routing location, not physical GPS proof.",
    )
    canvas.bullet(
        "Heuristic Conclusions (Rule-Based Assessment)",
        f"{analysis.forensic_summary} (Classification: {analysis.classification}; Confidence metric: {analysis.confidence}%). "
        "Heuristic detections indicate risk patterns requiring analyst verification rather than definitive attribution.",
    )

    limitations: List[str] = []
    if not parsed.received_headers:
        limitations.append("No Received headers were present; originating relay IP could not be traced.")
    if g.intel_status != "verified":
        limitations.append("External IP geolocation/ASN lookup was unavailable, disabled, or skipped for a non-public IP.")
    if g.is_tor is None:
        limitations.append("Tor exit-node membership was not independently verified against a live Tor consensus feed.")
    if any(a.result == "UNKNOWN" for a in analysis.authentication):
        limitations.append("One or more authentication mechanisms (SPF/DKIM/DMARC) returned UNKNOWN due to missing header evidence.")
    if not parsed.raw_to:
        limitations.append("Recipient (To) header was absent from the submitted message.")
    limitations.append("Analysis uses deterministic header/content heuristics (no ML classifier); live WHOIS/DNS reputation is outside current scope.")
    canvas.bullet("Limitations & Unavailable Information", " ".join(limitations))

    return canvas.render_bytes(), report_id, sha256_hex
