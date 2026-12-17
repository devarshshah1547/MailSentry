// Shape mirrors the future FastAPI `POST /analyze-email` response so mock data
// can be swapped for the real payload without touching any UI component.

export type ThreatLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "INFO";
export type AuthResult = "PASS" | "FAIL" | "UNKNOWN" | "SOFTFAIL";

export interface AuthenticationCheck {
  mechanism: "SPF" | "DKIM" | "DMARC";
  result: AuthResult;
  explanation: string;
}

export type SignalType =
  | "phishing"
  | "bec"
  | "impersonation"
  | "social_engineering"
  | "auth"
  | "domain"
  | "infrastructure";

export interface ThreatIndicator {
  id: string;
  title: string;
  severity: Severity;
  explanation: string;
  category: "domain" | "identity" | "content" | "url" | "auth" | "infrastructure";
  signal_type?: SignalType | null;
  score_impact?: number | null;
  evidence?: string[] | null;
}

export interface SuspiciousLink {
  url: string;
  risk: Severity;
  reason: string;
}

export interface Geolocation {
  country: string;
  region: string;
  city: string;
  organization: string;
  latitude: number;
  longitude: number;
  isp?: string | null;
  asn?: string | null;
  hosting_provider?: string | null;
  network_org?: string | null;
  ip_classification?: string | null;
  is_vpn_or_proxy?: boolean | null;
  is_hosting?: boolean | null;
  is_tor?: boolean | null;
  intel_status?: string | null;
  intel_source?: string | null;
  origin_notes?: string | null;
}

export interface RelayHop {
  id: string;
  label: string;
  hostname: string;
  type: string;
  status: "OK" | "SUSPECT" | "UNVERIFIED";
  detail: string;
  ip_classification?: string | null;
}

export interface AnalysisResult {
  risk_score: number;
  threat_level: ThreatLevel;
  classification: string;
  sender: string;
  reply_to: string;
  return_path: string;
  domain: string;
  message_id: string;
  domain_risk: Severity;
  authentication: AuthenticationCheck[];
  indicators: ThreatIndicator[];
  suspicious_links: SuspiciousLink[];
  ips: { origin_ip: string; relay_ips: string[] };
  geolocation: Geolocation;
  relay_path: RelayHop[];
  confidence: number;
  forensic_summary: string;
  analyzed_at: string;
  source: "synthetic" | "api";
}

export type DemoScenario = "legitimate" | "phishing" | "spoofed";

export interface EvidenceMetadata {
  originalFilename: string;
  byteLength: number;
  sha256: string;
  acquiredAt: string;
}

export interface EvidenceVerification {
  sha256: string;
  byte_length: number;
  original_filename: string;
  acquired_at?: string | null;
  verified_at: string;
  expected_sha256?: string | null;
  matches?: boolean | null;
}

export interface LookalikeMatch {
  target_domain: string;
  technique: string;
  confidence: string;
  explanation: string;
}

export interface DomainIntelligence {
  domain: string;
  dns_status: string;
  a_records: string[];
  mx_records: string[];
  spf_record?: string | null;
  dmarc_record?: string | null;
  rdap_status: string;
  registrar?: string | null;
  registration_date?: string | null;
  expiration_date?: string | null;
  domain_age_days?: number | null;
  reputation_status: string;
  reputation_source?: string | null;
  reputation_summary: string;
  lookalike_match?: LookalikeMatch | null;
  notes: string[];
}

export interface CampaignSharedIndicator {
  kind: string;
  value: string;
  strength: "STRONG" | "WEAK";
  reason: string;
}

export interface CampaignRelatedEmail {
  sha256: string;
  subject: string;
  sender: string;
  domain: string;
  origin_ip: string;
  risk_score: number;
  threat_level: ThreatLevel;
  classification: string;
  forensic_summary: string;
  indicator_ids: string[];
  urls: string[];
  original_filename?: string | null;
  analyzed_at: string;
  relationship_strength: "STRONG" | "MODERATE" | "WEAK";
  match_score: number;
  match_reasons: string[];
}

export interface CampaignGraphNode {
  id: string;
  label: string;
  node_type: "sender" | "domain" | "ip" | "email";
  detail: string;
}

export interface CampaignGraphEdge {
  source: string;
  target: string;
  label: string;
}

export interface CampaignCorrelation {
  target_sha256: string;
  total_stored_emails: number;
  status: "correlated" | "insufficient_history" | "no_matches" | "not_found";
  campaign_risk_level: ThreatLevel;
  campaign_summary: string;
  shared_indicators: CampaignSharedIndicator[];
  related_emails: CampaignRelatedEmail[];
  graph_nodes: CampaignGraphNode[];
  graph_edges: CampaignGraphEdge[];
}
