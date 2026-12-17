from pydantic import BaseModel, Field, field_validator
from typing import List, Literal, Optional


class EmailAnalysisRequest(BaseModel):
    email_content: str = Field(..., description="Raw email content to analyze")
    original_filename: Optional[str] = Field(
        default=None, description="Optional original uploaded email filename"
    )
    acquired_at: Optional[str] = Field(
        default=None, description="Optional ISO-8601 acquisition timestamp"
    )

    @field_validator("email_content")
    @classmethod
    def check_not_empty(cls, v: str) -> str:
        # Only trim leading/trailing whitespace of the overall string,
        # do not arbitrarily destroy internal raw email formatting.
        trimmed = v.strip()
        if not trimmed:
            raise ValueError("email_content cannot be empty or only whitespace")
        return trimmed


ThreatLevel = Literal[
    "LOW", "MEDIUM", "HIGH", "CRITICAL"
]
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "INFO"]
AuthResult = Literal["PASS", "FAIL", "UNKNOWN", "SOFTFAIL"]
AuthMechanism = Literal["SPF", "DKIM", "DMARC"]
IndicatorCategory = Literal[
    "domain", "identity", "content", "url", "auth", "infrastructure"
]
SignalType = Literal[
    "phishing",
    "bec",
    "impersonation",
    "social_engineering",
    "auth",
    "domain",
    "infrastructure",
]
RelayStatus = Literal["OK", "SUSPECT", "UNVERIFIED"]


class AuthenticationCheck(BaseModel):
    mechanism: AuthMechanism
    result: AuthResult
    explanation: str


class ThreatIndicator(BaseModel):
    id: str
    title: str
    severity: Severity
    explanation: str
    category: IndicatorCategory
    # Phase 2: Explainable detection attribution (additive, optional)
    signal_type: Optional[SignalType] = None
    score_impact: Optional[int] = None
    evidence: Optional[List[str]] = None


class SuspiciousLink(BaseModel):
    url: str
    risk: Severity
    reason: str


class Geolocation(BaseModel):
    country: str
    region: str
    city: str
    organization: str
    latitude: float
    longitude: float
    # Phase 1: Real IP & infrastructure intelligence fields (additive, optional)
    isp: Optional[str] = None
    asn: Optional[str] = None
    hosting_provider: Optional[str] = None
    network_org: Optional[str] = None
    ip_classification: Optional[str] = None
    is_vpn_or_proxy: Optional[bool] = None
    is_hosting: Optional[bool] = None
    is_tor: Optional[bool] = None
    intel_status: Optional[str] = None
    intel_source: Optional[str] = None
    origin_notes: Optional[str] = None


class RelayHop(BaseModel):
    id: str
    label: str
    hostname: str
    type: str
    status: RelayStatus
    detail: str
    ip_classification: Optional[str] = None


class IPInformation(BaseModel):
    origin_ip: str
    relay_ips: List[str]


class AnalysisResponse(BaseModel):
    risk_score: int = Field(..., ge=0, le=100)
    threat_level: ThreatLevel
    classification: str

    sender: str
    reply_to: str
    return_path: str
    domain: str
    message_id: str

    domain_risk: Severity

    authentication: List[AuthenticationCheck]
    indicators: List[ThreatIndicator]
    suspicious_links: List[SuspiciousLink]

    ips: IPInformation
    geolocation: Geolocation
    relay_path: List[RelayHop]

    confidence: int = Field(..., ge=0, le=100)
    forensic_summary: str
    analyzed_at: str
    source: Literal["synthetic", "api"]


class EvidenceVerifyRequest(BaseModel):
    email_content: str = Field(..., description="Raw email content to hash/verify")
    expected_sha256: Optional[str] = Field(
        default=None, description="Optional expected SHA-256 hex digest"
    )
    original_filename: Optional[str] = None
    acquired_at: Optional[str] = None

    @field_validator("email_content")
    @classmethod
    def check_evidence_not_empty(cls, v: str) -> str:
        trimmed = v.strip()
        if not trimmed:
            raise ValueError("email_content cannot be empty or only whitespace")
        return trimmed


class EvidenceVerifyResponse(BaseModel):
    sha256: str
    byte_length: int
    original_filename: str
    acquired_at: Optional[str] = None
    verified_at: str
    expected_sha256: Optional[str] = None
    matches: Optional[bool] = None


class ForensicReportRequest(BaseModel):
    email_content: str = Field(..., description="Raw email content for the forensic report")
    original_filename: Optional[str] = None
    acquired_at: Optional[str] = None
    analysis: Optional[AnalysisResponse] = None

    @field_validator("email_content")
    @classmethod
    def check_report_email_not_empty(cls, v: str) -> str:
        trimmed = v.strip()
        if not trimmed:
            raise ValueError("email_content cannot be empty or only whitespace")
        return trimmed


class LookalikeMatch(BaseModel):
    target_domain: str
    technique: str
    confidence: str
    explanation: str


class DomainIntelligenceRequest(BaseModel):
    domain: str = Field(..., description="Domain name to investigate")

    @field_validator("domain")
    @classmethod
    def check_domain_not_empty(cls, v: str) -> str:
        trimmed = v.strip().lower()
        if not trimmed:
            raise ValueError("domain cannot be empty")
        return trimmed


class DomainIntelligenceResponse(BaseModel):
    domain: str
    dns_status: str
    a_records: List[str] = []
    mx_records: List[str] = []
    spf_record: Optional[str] = None
    dmarc_record: Optional[str] = None
    rdap_status: str
    registrar: Optional[str] = None
    registration_date: Optional[str] = None
    expiration_date: Optional[str] = None
    domain_age_days: Optional[int] = None
    reputation_status: str
    reputation_source: Optional[str] = None
    reputation_summary: str
    lookalike_match: Optional[LookalikeMatch] = None
    notes: List[str] = []


class StoredEmailSummary(BaseModel):
    sha256: str
    subject: str
    sender: str
    reply_to: str
    return_path: str
    domain: str
    origin_ip: str
    relay_ips: List[str] = []
    urls: List[str] = []
    indicator_ids: List[str] = []
    signal_types: List[str] = []
    risk_score: int
    threat_level: ThreatLevel
    classification: str
    forensic_summary: str
    original_filename: Optional[str] = None
    analyzed_at: str


class CampaignSharedIndicator(BaseModel):
    kind: str
    value: str
    strength: Literal["STRONG", "WEAK"]
    reason: str


class CampaignRelatedEmail(BaseModel):
    sha256: str
    subject: str
    sender: str
    domain: str
    origin_ip: str
    risk_score: int
    threat_level: ThreatLevel
    classification: str
    forensic_summary: str
    indicator_ids: List[str] = []
    urls: List[str] = []
    original_filename: Optional[str] = None
    analyzed_at: str
    relationship_strength: Literal["STRONG", "MODERATE", "WEAK"]
    match_score: int
    match_reasons: List[str] = []


class CampaignGraphNode(BaseModel):
    id: str
    label: str
    node_type: Literal["sender", "domain", "ip", "email"]
    detail: str = ""


class CampaignGraphEdge(BaseModel):
    source: str
    target: str
    label: str


class CampaignCorrelateRequest(BaseModel):
    sha256: Optional[str] = None
    email_content: Optional[str] = None


class CampaignCorrelationResponse(BaseModel):
    target_sha256: str
    total_stored_emails: int
    status: Literal["correlated", "insufficient_history", "no_matches", "not_found"]
    campaign_risk_level: ThreatLevel
    campaign_summary: str
    shared_indicators: List[CampaignSharedIndicator] = []
    related_emails: List[CampaignRelatedEmail] = []
    graph_nodes: List[CampaignGraphNode] = []
    graph_edges: List[CampaignGraphEdge] = []
