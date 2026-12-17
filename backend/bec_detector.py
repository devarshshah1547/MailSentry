from __future__ import annotations

import re
from typing import Dict, List, Pattern, Tuple

from models import ThreatIndicator

SEVERITY_POINTS: Dict[str, int] = {
    "CRITICAL": 50,
    "HIGH": 30,
    "MEDIUM": 15,
    "LOW": 5,
    "INFO": 0,
}

# Benign informational phrases that commonly appear in legitimate invoices/receipts
_BENIGN_FINANCIAL_RE = re.compile(
    r"\b(?:automatically processed|auto-pay|payment (?:received|confirmed|succeeded)|"
    r"thank you for your payment|receipt for your records|no action (?:is )?required)\b",
    re.IGNORECASE,
)

# --- Compiled contextual pattern groups ---

_CURRENCY_OR_AMOUNT_RE = re.compile(
    r"(?:₹|\$|€|£|\b(?:inr|usd|eur|gbp|rs\.?)\s*\d|\b\d{1,3}(?:,\d{3})+(?:\.\d{2})?\b|"
    r"\b\d+(?:\.\d{2})?\s*(?:inr|usd|eur|gbp|dollars|rupees)\b)",
    re.IGNORECASE,
)

_TRANSFER_ACTION_RE = re.compile(
    r"\b(?:wire\s+transfer|bank\s+transfer|fund\s+transfer|transfer|remit(?:tance)?|"
    r"process\s+(?:the\s+)?(?:attached\s+)?(?:vendor\s+)?payment|release\s+(?:the\s+)?funds|"
    r"send\s+(?:the\s+)?(?:payment|funds|money)|disburse|rtgs|neft|ach|imps)\b",
    re.IGNORECASE,
)

_FAKE_INVOICE_RE = re.compile(
    r"\b(?:unpaid\s+invoice|overdue\s+invoice|past[\s-]+due\s+invoice|"
    r"attached\s+(?:vendor\s+)?invoice|settle\s+(?:the\s+)?invoice|"
    r"remit\s+(?:the\s+)?invoice|updated\s+invoice|invoice\s+attached)\b",
    re.IGNORECASE,
)

_BANK_REDIRECTION_RE = re.compile(
    r"\b(?:new\s+bank\s+account|updated\s+bank\s+(?:account|details|info(?:rmation)?)|"
    r"changed\s+(?:our\s+)?bank(?:\s+account)?|bank\s+(?:account|details)\s+(?:has|have)\s+changed|"
    r"new\s+beneficiary|beneficiary\s+account|routing\s+number|iban|swift\s*(?:code)?|"
    r"ifsc\s*(?:code)?|account\s+number\s+has\s+changed|redirect\s+payment|"
    r"update\s+(?:my|our)\s+(?:direct\s+deposit|bank\s+details|payment\s+details))\b",
    re.IGNORECASE,
)

_BYPASS_SECRECY_RE = re.compile(
    r"\b(?:do\s+not\s+contact|don['’]t\s+contact|do\s+not\s+call|don['’]t\s+call|"
    r"do\s+not\s+(?:inform|notify|tell|discuss|share)|don['’]t\s+(?:inform|notify|tell|share)|"
    r"skip\s+(?:standard\s+)?(?:approval|verification)|bypass\s+(?:the\s+)?(?:approval|process|finance)|"
    r"without\s+(?:contacting|notifying)|keep\s+this\s+(?:strictly\s+)?(?:confidential|between\s+us|quiet)|"
    r"strictly\s+confidential|handle\s+(?:this\s+)?(?:discreetly|quietly)|"
    r"reply\s+(?:only\s+)?(?:directly\s+)?to\s+this\s+email)\b",
    re.IGNORECASE,
)

_CONFIDENTIAL_INFO_RE = re.compile(
    r"\b(?:send|share|provide|forward|email)\s+(?:me|us)?\s*(?:the\s+|all\s+)?(?:"
    r"w-?2s?|payroll(?:\s+data|\s+register|\s+file)?|employee\s+(?:list|records|ssns?|data)|"
    r"tax\s+(?:records|documents|returns)|bank\s+statements?|salary\s+(?:data|list)|"
    r"customer\s+(?:list|database)|confidential\s+(?:files|documents|records))\b",
    re.IGNORECASE,
)

_GIFT_CARD_UNUSUAL_PAY_RE = re.compile(
    r"\b(?:gift\s+cards?|apple\s+cards?|itunes\s+cards?|google\s+play\s+cards?|"
    r"steam\s+cards?|amazon\s+(?:gift\s+)?cards?|prepaid\s+cards?|"
    r"scratch\s+off\s+(?:the\s+)?(?:code|pin)|(?:bitcoin|btc|usdt|ethereum|crypto\s+wallet)\s+"
    r"(?:address|payment|transfer))\b",
    re.IGNORECASE,
)

_AUTHORITY_EXCUSE_RE = re.compile(
    r"\b(?:(?:currently\s+)?(?:attending|in)\s+(?:an?\s+)?(?:important\s+|executive\s+|board\s+)?meeting|"
    r"cannot\s+take\s+(?:phone\s+)?calls?|can['’]t\s+talk\s+right\s+now|unavailable\s+by\s+phone|"
    r"out\s+of\s+(?:the\s+)?office\s+(?:all\s+day|on\s+travel)|"
    r"on\s+behalf\s+of\s+(?:the\s+)?(?:ceo|cfo|president|director)|"
    r"chief\s+executive\s+officer|chief\s+financial\s+officer)\b",
    re.IGNORECASE,
)

_URGENCY_PRESSURE_RE = re.compile(
    r"\b(?:urgent(?:ly)?|immediately|right\s+away|asap|within\s+\d+\s+hours?|"
    r"before\s+\d{1,2}(?::\d{2})?\s*(?:am|pm)?|today\s+without\s+fail|"
    r"action\s+required|final\s+warning)\b",
    re.IGNORECASE,
)

_FEAR_COERCION_RE = re.compile(
    r"\b(?:permanently\s+suspended|account\s+(?:will\s+be\s+)?(?:suspended|locked|closed|terminated)|"
    r"legal\s+action|disciplinary\s+action|audit\s+penalty|late\s+fee\s+penalty|"
    r"unauthorized\s+access\s+detected|security\s+breach\s+on\s+your\s+account)\b",
    re.IGNORECASE,
)

_CREDENTIAL_HARVEST_RE = re.compile(
    r"\b(?:verify\s+your\s+account|confirm\s+your\s+(?:identity|password|credentials?|employee\s+credentials)|"
    r"reset\s+(?:your\s+)?password|re-?authenticate|validate\s+your\s+(?:account|mailbox)|"
    r"verify\s+now|login\s+(?:to|here)|session\s+expired)\b",
    re.IGNORECASE,
)


def _find_evidence(pattern: Pattern[str], text: str, limit: int = 3) -> List[str]:
    """Return unique trimmed matched snippets for explainability."""
    seen: List[str] = []
    for match in pattern.finditer(text):
        snippet = re.sub(r"\s+", " ", match.group(0)).strip()
        if snippet and snippet.lower() not in {s.lower() for s in seen}:
            seen.append(snippet)
        if len(seen) >= limit:
            break
    return seen


def _make_indicator(
    *,
    ind_id: str,
    title: str,
    severity: str,
    explanation: str,
    category: str,
    signal_type: str,
    evidence: List[str],
) -> ThreatIndicator:
    return ThreatIndicator(
        id=ind_id,
        title=title,
        severity=severity,  # type: ignore[arg-type]
        explanation=explanation,
        category=category,  # type: ignore[arg-type]
        signal_type=signal_type,  # type: ignore[arg-type]
        score_impact=SEVERITY_POINTS.get(severity, 0),
        evidence=evidence,
    )


def detect_bec_and_social_engineering(
    subject: str, body: str, has_header_impersonation: bool = False
) -> List[ThreatIndicator]:
    """
    Run contextual, non-duplicative rule-based heuristics to detect BEC,
    financial manipulation, impersonation cues, and social engineering.
    Never claims ML/AI; every finding includes score impact and matched evidence.
    """
    combined = f"{subject}\n{body}".strip()
    if not combined:
        return []

    is_benign_receipt = bool(_BENIGN_FINANCIAL_RE.search(combined))

    transfer_ev = _find_evidence(_TRANSFER_ACTION_RE, combined)
    amount_ev = _find_evidence(_CURRENCY_OR_AMOUNT_RE, combined)
    invoice_ev = _find_evidence(_FAKE_INVOICE_RE, combined)
    redirect_ev = _find_evidence(_BANK_REDIRECTION_RE, combined)
    bypass_ev = _find_evidence(_BYPASS_SECRECY_RE, combined)
    conf_info_ev = _find_evidence(_CONFIDENTIAL_INFO_RE, combined)
    gift_ev = _find_evidence(_GIFT_CARD_UNUSUAL_PAY_RE, combined)
    authority_ev = _find_evidence(_AUTHORITY_EXCUSE_RE, combined)
    urgency_ev = _find_evidence(_URGENCY_PRESSURE_RE, combined)
    fear_ev = _find_evidence(_FEAR_COERCION_RE, combined)
    cred_ev = _find_evidence(_CREDENTIAL_HARVEST_RE, combined)

    has_urgency = bool(urgency_ev)
    has_fear = bool(fear_ev)
    has_secrecy = bool(bypass_ev) or ("confidential" in combined.lower() and bool(transfer_ev or invoice_ev or redirect_ev))
    has_financial_action = bool(transfer_ev or invoice_ev or redirect_ev or gift_ev)

    indicators: List[ThreatIndicator] = []

    # 1. Credential harvesting (keeps legacy IDs "credential" / "credential-mild")
    if cred_ev:
        if has_urgency or has_fear:
            indicators.append(
                _make_indicator(
                    ind_id="credential",
                    title="Credential Harvesting Attempt",
                    severity="HIGH",
                    explanation=(
                        "Message pressures the recipient to verify credentials or authenticate "
                        "under urgency or account-suspension fear."
                    ),
                    category="content",
                    signal_type="phishing",
                    evidence=cred_ev + urgency_ev[:1] + fear_ev[:1],
                )
            )
        else:
            indicators.append(
                _make_indicator(
                    ind_id="credential-mild",
                    title="Suspicious Credential Call To Action",
                    severity="MEDIUM",
                    explanation="Message requests login or identity verification.",
                    category="content",
                    signal_type="phishing",
                    evidence=cred_ev,
                )
            )

    # 2. Urgent financial transfer / BEC payment request (keeps ID "bec")
    # Guard against benign isolated words like "payment" without transfer/urgency/secrecy context.
    if transfer_ev and (has_urgency or has_secrecy or bool(amount_ev) or bool(authority_ev)) and not (
        is_benign_receipt and not has_urgency and not has_secrecy and not redirect_ev
    ):
        ev = (transfer_ev + amount_ev[:2] + urgency_ev[:1])[:4]
        severity = "HIGH" if (has_urgency or has_secrecy or bool(redirect_ev) or bool(authority_ev)) else "MEDIUM"
        indicators.append(
            _make_indicator(
                ind_id="bec",
                title="Urgent Financial Transfer / BEC Request",
                severity=severity,
                explanation=(
                    "Detected financial transfer instructions combined with urgency, monetary amount, "
                    "secrecy, or authority cues characteristic of Business Email Compromise."
                ),
                category="content",
                signal_type="bec",
                evidence=ev,
            )
        )

    # 3. Fake or pressured invoice payment
    if invoice_ev and not is_benign_receipt:
        if has_urgency or has_secrecy or bool(redirect_ev) or bool(amount_ev):
            indicators.append(
                _make_indicator(
                    ind_id="bec-fake-invoice",
                    title="Suspicious Invoice Payment Request",
                    severity="MEDIUM",
                    explanation=(
                        "Invoice language appears alongside urgency, payment redirection, or monetary pressure."
                    ),
                    category="content",
                    signal_type="bec",
                    evidence=(invoice_ev + amount_ev[:1] + urgency_ev[:1])[:3],
                )
            )

    # 4. Bank account change / payment redirection
    if redirect_ev:
        indicators.append(
            _make_indicator(
                ind_id="bec-payment-redirection",
                title="Bank Account Change / Payment Redirection",
                severity="HIGH",
                explanation=(
                    "Message instructs directing funds to a new or changed bank account or updated routing details."
                ),
                category="content",
                signal_type="bec",
                evidence=redirect_ev,
            )
        )

    # 5. Requests to bypass standard approval procedures / enforce secrecy
    if bypass_ev:
        indicators.append(
            _make_indicator(
                ind_id="bec-bypass-secrecy",
                title="Approval Bypass & Secrecy Instruction",
                severity="HIGH",
                explanation=(
                    "Sender explicitly asks to avoid contacting finance/colleagues, skip standard verification, "
                    "or keep the transaction secret."
                ),
                category="content",
                signal_type="social_engineering",
                evidence=bypass_ev,
            )
        )

    # 6. Gift cards / unusual payment methods
    if gift_ev:
        indicators.append(
            _make_indicator(
                ind_id="bec-unusual-payment",
                title="Unusual Payment Method (Gift Cards / Crypto)",
                severity="HIGH",
                explanation=(
                    "Message references gift cards, prepaid PINs, or cryptocurrency transfers frequently abused in BEC scams."
                ),
                category="content",
                signal_type="bec",
                evidence=gift_ev,
            )
        )

    # 7. Authority / meeting excuse manipulation in body (avoid double-counting header-only title match)
    meeting_or_excuse = bool(
        re.search(
            r"\b(?:meeting|cannot\s+take|can['’]t\s+talk|unavailable|out\s+of\s+(?:the\s+)?office)\b",
            " ".join(authority_ev),
            re.IGNORECASE,
        )
    )
    if authority_ev and (has_financial_action or has_secrecy or bool(conf_info_ev)):
        if meeting_or_excuse or not has_header_impersonation:
            indicators.append(
                _make_indicator(
                    ind_id="soceng-authority",
                    title="Authority Pressure & Unavailability Excuse",
                    severity="MEDIUM",
                    explanation=(
                        "Body leverages executive authority or claims unavailability (e.g., in a meeting / cannot take calls) "
                        "to discourage out-of-band verification."
                    ),
                    category="content",
                    signal_type="social_engineering",
                    evidence=authority_ev,
                )
            )

    # 8. Confidential / sensitive internal information requests
    if conf_info_ev:
        indicators.append(
            _make_indicator(
                ind_id="bec-confidential-info",
                title="Confidential Information Solicitation",
                severity="HIGH" if (has_urgency or bool(authority_ev) or has_secrecy) else "MEDIUM",
                explanation=(
                    "Message requests sensitive payroll, tax, employee, or financial records."
                ),
                category="content",
                signal_type="bec",
                evidence=conf_info_ev,
            )
        )

    # 9. Fear / urgency pressure (only when not already covered by credential/financial/confidential escalation)
    already_escalated_content = any(
        i.id in {"credential", "bec", "bec-payment-redirection", "bec-bypass-secrecy", "bec-unusual-payment", "bec-confidential-info"}
        for i in indicators
    )
    if fear_ev and not already_escalated_content:
        indicators.append(
            _make_indicator(
                ind_id="soceng-fear",
                title="Fear & Coercion Manipulation",
                severity="MEDIUM",
                explanation="Message uses threats of suspension, legal action, or penalties to coerce immediate action.",
                category="content",
                signal_type="social_engineering",
                evidence=fear_ev,
            )
        )
    elif has_urgency and not cred_ev and not has_financial_action and not conf_info_ev and not fear_ev:
        # Keep standalone "urgency" LOW so benign messages mentioning "urgent" aren't flagged high-risk.
        indicators.append(
            _make_indicator(
                ind_id="urgency",
                title="Urgency / Coercion Cue",
                severity="LOW",
                explanation="Message contains urgency phrasing; benign on its own unless paired with risky requests.",
                category="content",
                signal_type="social_engineering",
                evidence=urgency_ev,
            )
        )

    return indicators
