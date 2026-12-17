from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from ip_intel import classify_ip
from models import (
    AnalysisResponse,
    CampaignCorrelationResponse,
    CampaignGraphEdge,
    CampaignGraphNode,
    CampaignRelatedEmail,
    CampaignSharedIndicator,
    StoredEmailSummary,
)
from parser import ParsedEmail
from report_pdf import compute_sha256

_DEFAULT_DB_PATH = Path(__file__).resolve().parent / "mailsentry_campaigns.db"

_SUBJECT_PREFIX_RE = re.compile(r"^(?:(?:re|fw|fwd)\s*:\s*)+", re.IGNORECASE)
_STOPWORDS = {
    "the",
    "and",
    "for",
    "your",
    "with",
    "from",
    "this",
    "that",
    "have",
    "been",
    "will",
    "please",
    "action",
    "required",
    "urgent",
    "notice",
    "alert",
    "update",
    "email",
    "message",
    "hello",
    "team",
    "today",
}
_GENERIC_WEBMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
    "aol.com",
}


def get_db_path() -> Path:
    env_path = os.getenv("MAILSENTRY_DB_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return _DEFAULT_DB_PATH


def _connect() -> sqlite3.Connection:
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS analyzed_emails (
            sha256 TEXT PRIMARY KEY,
            subject TEXT NOT NULL,
            sender TEXT NOT NULL,
            reply_to TEXT NOT NULL,
            return_path TEXT NOT NULL,
            domain TEXT NOT NULL,
            origin_ip TEXT NOT NULL,
            relay_ips_json TEXT NOT NULL,
            urls_json TEXT NOT NULL,
            indicator_ids_json TEXT NOT NULL,
            signal_types_json TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            threat_level TEXT NOT NULL,
            classification TEXT NOT NULL,
            forensic_summary TEXT NOT NULL,
            original_filename TEXT,
            analyzed_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def clear_campaign_history() -> int:
    """Delete all stored campaign records and return count removed."""
    with _connect() as conn:
        cur = conn.execute("DELETE FROM analyzed_emails")
        conn.commit()
        return cur.rowcount or 0


def record_analysis(
    *,
    raw_email: str,
    parsed: ParsedEmail,
    analysis: AnalysisResponse,
    original_filename: Optional[str] = None,
) -> str:
    """Persist metadata and threat indicators (never raw email body) to SQLite."""
    sha256_hex, _ = compute_sha256(raw_email)
    urls = [l.url for l in analysis.suspicious_links] or list(parsed.urls)
    indicator_ids = [i.id for i in analysis.indicators if i.severity != "INFO"]
    signal_types = sorted({i.signal_type for i in analysis.indicators if i.signal_type})

    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO analyzed_emails (
                sha256, subject, sender, reply_to, return_path, domain,
                origin_ip, relay_ips_json, urls_json, indicator_ids_json,
                signal_types_json, risk_score, threat_level, classification,
                forensic_summary, original_filename, analyzed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(sha256) DO UPDATE SET
                subject=excluded.subject,
                sender=excluded.sender,
                reply_to=excluded.reply_to,
                return_path=excluded.return_path,
                domain=excluded.domain,
                origin_ip=excluded.origin_ip,
                relay_ips_json=excluded.relay_ips_json,
                urls_json=excluded.urls_json,
                indicator_ids_json=excluded.indicator_ids_json,
                signal_types_json=excluded.signal_types_json,
                risk_score=excluded.risk_score,
                threat_level=excluded.threat_level,
                classification=excluded.classification,
                forensic_summary=excluded.forensic_summary,
                original_filename=COALESCE(excluded.original_filename, analyzed_emails.original_filename),
                analyzed_at=excluded.analyzed_at
            """,
            (
                sha256_hex,
                parsed.subject or "(No Subject)",
                analysis.sender,
                analysis.reply_to,
                analysis.return_path,
                analysis.domain,
                analysis.ips.origin_ip,
                json.dumps(analysis.ips.relay_ips),
                json.dumps(urls),
                json.dumps(indicator_ids),
                json.dumps(signal_types),
                analysis.risk_score,
                analysis.threat_level,
                analysis.classification,
                analysis.forensic_summary,
                original_filename,
                analysis.analyzed_at,
            ),
        )
        conn.commit()
    return sha256_hex


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "sha256": row["sha256"],
        "subject": row["subject"],
        "sender": row["sender"],
        "reply_to": row["reply_to"],
        "return_path": row["return_path"],
        "domain": row["domain"],
        "origin_ip": row["origin_ip"],
        "relay_ips": json.loads(row["relay_ips_json"]),
        "urls": json.loads(row["urls_json"]),
        "indicator_ids": json.loads(row["indicator_ids_json"]),
        "signal_types": json.loads(row["signal_types_json"]),
        "risk_score": int(row["risk_score"]),
        "threat_level": row["threat_level"],
        "classification": row["classification"],
        "forensic_summary": row["forensic_summary"],
        "original_filename": row["original_filename"],
        "analyzed_at": row["analyzed_at"],
    }


def list_stored_emails(limit: int = 50) -> List[StoredEmailSummary]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM analyzed_emails ORDER BY analyzed_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [StoredEmailSummary(**_row_to_dict(r)) for r in rows]


def get_stored_email(sha256_hex: str) -> Optional[StoredEmailSummary]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM analyzed_emails WHERE sha256 = ?", (sha256_hex,)
        ).fetchone()
    if row is None:
        return None
    return StoredEmailSummary(**_row_to_dict(row))


def _normalize_subject_tokens(subject: str) -> Set[str]:
    cleaned = _SUBJECT_PREFIX_RE.sub("", (subject or "").strip().lower())
    tokens = re.findall(r"[a-z0-9]{4,}", cleaned)
    return {t for t in tokens if t not in _STOPWORDS}


def _extract_url_hosts(urls: List[str]) -> Set[str]:
    hosts: Set[str] = set()
    for u in urls:
        try:
            host = (urlparse(u).hostname or "").lower().strip()
            if host:
                hosts.add(host)
        except Exception:
            pass
    return hosts


def _is_public_ip(ip_val: str) -> bool:
    if not ip_val or ip_val in {"Unknown", "No Public Origin IP"}:
        return False
    return classify_ip(ip_val)[0] == "public"


def _compare_records(
    target: Dict[str, Any], other: Dict[str, Any]
) -> Tuple[str, int, List[CampaignSharedIndicator]]:
    """
    Compare target email against a historical email record.
    Returns (relationship_strength, score, shared_indicators).
    Avoids grouping merely on weak common words.
    """
    shared: List[CampaignSharedIndicator] = []
    strong_hits = 0
    weak_hits = 0

    # 1. Shared public originating IP (STRONG)
    t_ip = target["origin_ip"]
    o_ip = other["origin_ip"]
    if _is_public_ip(t_ip) and t_ip == o_ip:
        strong_hits += 1
        shared.append(
            CampaignSharedIndicator(
                kind="ip",
                value=t_ip,
                strength="STRONG",
                reason=f"Both emails originated from the same public IP ({t_ip}).",
            )
        )
    else:
        # Check shared public intermediate relay IPs
        t_pub_relays = {ip for ip in target["relay_ips"] if _is_public_ip(ip)}
        o_pub_relays = {ip for ip in other["relay_ips"] if _is_public_ip(ip)}
        common_relays = sorted(t_pub_relays & o_pub_relays)
        if common_relays:
            strong_hits += 1
            shared.append(
                CampaignSharedIndicator(
                    kind="relay_ip",
                    value=common_relays[0],
                    strength="STRONG",
                    reason=f"Shared public mail relay IP ({common_relays[0]}).",
                )
            )

    # 2. Shared non-generic sender domain (STRONG)
    t_dom = (target["domain"] or "").lower()
    o_dom = (other["domain"] or "").lower()
    if (
        t_dom
        and t_dom != "unknown"
        and t_dom == o_dom
        and t_dom not in _GENERIC_WEBMAIL_DOMAINS
    ):
        strong_hits += 1
        shared.append(
            CampaignSharedIndicator(
                kind="domain",
                value=t_dom,
                strength="STRONG",
                reason=f"Both messages use the same sender domain ({t_dom}).",
            )
        )

    # 3. Shared sender address (STRONG)
    t_sender = (target["sender"] or "").lower()
    o_sender = (other["sender"] or "").lower()
    if t_sender and t_sender != "unknown" and t_sender == o_sender:
        strong_hits += 1
        shared.append(
            CampaignSharedIndicator(
                kind="sender",
                value=t_sender,
                strength="STRONG",
                reason=f"Identical sender address ({t_sender}).",
            )
        )

    # 4. Shared suspicious URL / URL host (STRONG)
    t_urls = {u.lower().strip() for u in target["urls"] if u}
    o_urls = {u.lower().strip() for u in other["urls"] if u}
    common_urls = sorted(t_urls & o_urls)
    if common_urls:
        strong_hits += 1
        shared.append(
            CampaignSharedIndicator(
                kind="url",
                value=common_urls[0],
                strength="STRONG",
                reason=f"Identical payload URL ({common_urls[0]}).",
            )
        )
    else:
        common_hosts = sorted(_extract_url_hosts(target["urls"]) & _extract_url_hosts(other["urls"]))
        if common_hosts:
            strong_hits += 1
            shared.append(
                CampaignSharedIndicator(
                    kind="url_host",
                    value=common_hosts[0],
                    strength="STRONG",
                    reason=f"Links reference the same external host ({common_hosts[0]}).",
                )
            )

    # 5. Similar subject (WEAK - requires >= 2 meaningful non-stopword tokens & >= 0.6 Jaccard)
    t_subj_toks = _normalize_subject_tokens(target["subject"])
    o_subj_toks = _normalize_subject_tokens(other["subject"])
    if len(t_subj_toks) >= 2 and len(o_subj_toks) >= 2:
        inter = t_subj_toks & o_subj_toks
        union = t_subj_toks | o_subj_toks
        jaccard = len(inter) / len(union) if union else 0.0
        if len(inter) >= 2 and jaccard >= 0.6:
            weak_hits += 1
            shared.append(
                CampaignSharedIndicator(
                    kind="subject",
                    value=", ".join(sorted(inter)[:4]),
                    strength="WEAK",
                    reason=f"Similar subject terms ({', '.join(sorted(inter)[:4])}).",
                )
            )

    # 6. Repeated specific threat indicator pattern (WEAK - requires >= 2 shared non-INFO threat IDs)
    t_inds = set(target["indicator_ids"])
    o_inds = set(other["indicator_ids"])
    common_inds = sorted(t_inds & o_inds)
    if len(common_inds) >= 2:
        weak_hits += 1
        shared.append(
            CampaignSharedIndicator(
                kind="pattern",
                value=", ".join(common_inds[:4]),
                strength="WEAK",
                reason=f"Repeated threat pattern indicators ({', '.join(common_inds[:4])}).",
            )
        )

    # Do NOT group emails that only share 1 weak similarity (e.g. only subject words or only pattern)
    if strong_hits == 0 and weak_hits < 2:
        return "NONE", 0, []

    # Require at least one suspicious/risk signal if matched ONLY by domain/IP for clean internal mail
    score = strong_hits * 35 + weak_hits * 15
    if strong_hits >= 2 or (strong_hits >= 1 and weak_hits >= 1):
        strength = "STRONG"
    elif strong_hits == 1:
        strength = "MODERATE"
    else:
        strength = "WEAK"

    return strength, min(score, 100), shared


def correlate_campaign(sha256_hex: str) -> CampaignCorrelationResponse:
    """Compare the target email against stored historical analyses and build a relationship graph."""
    with _connect() as conn:
        all_rows = conn.execute(
            "SELECT * FROM analyzed_emails ORDER BY analyzed_at DESC"
        ).fetchall()

    records = [_row_to_dict(r) for r in all_rows]
    target = next((r for r in records if r["sha256"] == sha256_hex), None)
    total_stored = len(records)

    if target is None:
        return CampaignCorrelationResponse(
            target_sha256=sha256_hex,
            total_stored_emails=total_stored,
            status="not_found",
            campaign_risk_level="LOW",
            campaign_summary="Target email record was not found in the local campaign store.",
        )

    others = [r for r in records if r["sha256"] != sha256_hex]
    if not others:
        return CampaignCorrelationResponse(
            target_sha256=sha256_hex,
            total_stored_emails=total_stored,
            status="insufficient_history",
            campaign_risk_level=target["threat_level"],
            campaign_summary=(
                "Campaign correlation requires multiple analysed emails. "
                "Analyze additional emails to detect shared infrastructure, domains, or coordinated phishing patterns."
            ),
        )

    related: List[CampaignRelatedEmail] = []
    aggregated_shared: Dict[Tuple[str, str], CampaignSharedIndicator] = {}
    strong_count = 0

    for other in others:
        strength, match_score, shared = _compare_records(target, other)
        if strength == "NONE":
            continue
        if strength == "STRONG":
            strong_count += 1
        for ind in shared:
            aggregated_shared[(ind.kind, ind.value)] = ind
        related.append(
            CampaignRelatedEmail(
                sha256=other["sha256"],
                subject=other["subject"],
                sender=other["sender"],
                domain=other["domain"],
                origin_ip=other["origin_ip"],
                risk_score=other["risk_score"],
                threat_level=other["threat_level"],
                classification=other["classification"],
                forensic_summary=other["forensic_summary"],
                indicator_ids=other["indicator_ids"],
                urls=other["urls"],
                original_filename=other["original_filename"],
                analyzed_at=other["analyzed_at"],
                relationship_strength=strength,
                match_score=match_score,
                match_reasons=[s.reason for s in shared],
            )
        )

    if not related:
        return CampaignCorrelationResponse(
            target_sha256=sha256_hex,
            total_stored_emails=total_stored,
            status="no_matches",
            campaign_risk_level="LOW",
            campaign_summary=(
                f"Compared against {len(others)} previously analysed email(s): "
                "no shared infrastructure, domains, senders, or strong campaign patterns were detected."
            ),
        )

    # Sort strongest & newest first
    rank = {"STRONG": 3, "MODERATE": 2, "WEAK": 1}
    related.sort(key=lambda r: (rank.get(r.relationship_strength, 0), r.match_score), reverse=True)

    # Campaign risk assessment
    max_member_score = max([target["risk_score"]] + [r.risk_score for r in related])
    if strong_count >= 1 and max_member_score >= 80:
        camp_risk = "CRITICAL"
    elif strong_count >= 1 and (max_member_score >= 55 or len(related) >= 2):
        camp_risk = "HIGH"
    elif max_member_score >= 30 or len(related) >= 1:
        camp_risk = "MEDIUM"
    else:
        camp_risk = "LOW"

    # Build Sender -> Domain -> IP -> Related Emails relationship graph
    nodes: List[CampaignGraphNode] = []
    edges: List[CampaignGraphEdge] = []
    seen_nodes: Set[str] = set()
    seen_edges: Set[Tuple[str, str, str]] = set()

    def add_node(nid: str, label: str, ntype: str, detail: str = "") -> None:
        if nid not in seen_nodes:
            seen_nodes.add(nid)
            nodes.append(CampaignGraphNode(id=nid, label=label, node_type=ntype, detail=detail))

    def add_edge(src: str, dst: str, label: str) -> None:
        if (src, dst, label) not in seen_edges:
            seen_edges.add((src, dst, label))
            edges.append(CampaignGraphEdge(source=src, target=dst, label=label))

    cluster_members = [target] + [
        {
            "sha256": r.sha256,
            "sender": r.sender,
            "domain": r.domain,
            "origin_ip": r.origin_ip,
            "subject": r.subject,
            "threat_level": r.threat_level,
            "risk_score": r.risk_score,
            "is_target": False,
        }
        for r in related[:8]
    ]
    cluster_members[0] = {**target, "is_target": True}

    for m in cluster_members:
        sender_lbl = m["sender"] or "unknown"
        dom_lbl = m["domain"] or "unknown"
        ip_lbl = m["origin_ip"] or "Unknown"
        s_id = f"sender:{sender_lbl}"
        d_id = f"domain:{dom_lbl}"
        i_id = f"ip:{ip_lbl}"
        e_id = f"email:{m['sha256'][:10]}"

        add_node(s_id, sender_lbl, "sender", "Sender identity")
        add_node(d_id, dom_lbl, "domain", "Sender domain")
        add_node(i_id, ip_lbl, "ip", "Originating IP")
        add_node(
            e_id,
            f"{'TARGET: ' if m.get('is_target') else ''}{m['subject'][:34]}",
            "email",
            f"Risk {m['risk_score']}/100 ({m['threat_level']})",
        )

        add_edge(s_id, d_id, "uses domain")
        add_edge(d_id, i_id, "relayed via")
        add_edge(i_id, e_id, "delivered")

    shared_list = list(aggregated_shared.values())
    shared_desc = ", ".join(f"{s.kind.upper()}={s.value}" for s in shared_list[:3])
    summary = (
        f"Identified {len(related)} related email(s) across {total_stored} stored analyses "
        f"({strong_count} strong link(s)). Shared indicators: {shared_desc}."
    )

    return CampaignCorrelationResponse(
        target_sha256=sha256_hex,
        total_stored_emails=total_stored,
        status="correlated",
        campaign_risk_level=camp_risk,
        campaign_summary=summary,
        shared_indicators=shared_list,
        related_emails=related,
        graph_nodes=nodes,
        graph_edges=edges,
    )
