import type {
  AnalysisResult,
  CampaignCorrelation,
  DomainIntelligence,
  EvidenceVerification,
} from "@/types/analysis";

export class AnalysisError extends Error {}

export const EMPTY_INPUT_MESSAGE =
  "Please paste an email or load a demo before starting analysis.";
export const MALFORMED_MESSAGE =
  "Unable to analyze email. Please check the email format and try again.";

export async function computeSha256Hex(content: string): Promise<{ sha256: string; byteLength: number }> {
  const bytes = new TextEncoder().encode(content);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const hex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return { sha256: hex, byteLength: bytes.byteLength };
}

export async function verifyEvidence(params: {
  emailContent: string;
  expectedSha256?: string | undefined;
  originalFilename?: string | undefined;
  acquiredAt?: string | undefined;
}): Promise<EvidenceVerification> {
  const res = await fetch(`${API_URL}/verify-evidence`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email_content: params.emailContent,
      expected_sha256: params.expectedSha256 ?? null,
      original_filename: params.originalFilename ?? null,
      acquired_at: params.acquiredAt ?? null,
    }),
  });
  if (!res.ok) {
    throw new AnalysisError("Unable to verify evidence hash with the backend.");
  }
  return await res.json();
}

export async function downloadForensicPdf(params: {
  emailContent: string;
  originalFilename?: string | undefined;
  acquiredAt?: string | undefined;
  analysis: AnalysisResult;
}): Promise<{
  blob: Blob;
  filename: string;
  reportId: string | null;
  sha256: string | null;
}> {
  const res = await fetch(`${API_URL}/report/pdf`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email_content: params.emailContent,
      original_filename: params.originalFilename ?? null,
      acquired_at: params.acquiredAt ?? null,
      analysis: params.analysis,
    }),
  });
  if (!res.ok) {
    throw new AnalysisError("Failed to generate forensic PDF report.");
  }
  const disposition = res.headers.get("Content-Disposition") || "";
  const fnMatch = /filename="([^"]+)"/i.exec(disposition);
  const filename = fnMatch?.[1] || "MailSentry-Forensic-Report.pdf";
  const reportId = res.headers.get("X-Report-ID");
  const sha256 = res.headers.get("X-Evidence-SHA256");
  const blob = await res.blob();
  return { blob, filename, reportId, sha256 };
}

export async function fetchDomainIntelligence(
  domain: string,
): Promise<DomainIntelligence | null> {
  if (!domain || domain === "unknown") return null;
  try {
    const res = await fetch(`${API_URL}/domain-intel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain }),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

export async function fetchCampaignCorrelation(params: {
  sha256?: string | undefined;
  emailContent?: string | undefined;
}): Promise<CampaignCorrelation | null> {
  try {
    const res = await fetch(`${API_URL}/campaigns/correlate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sha256: params.sha256 ?? null,
        email_content: params.emailContent ?? null,
      }),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

export async function clearCampaignHistory(): Promise<boolean> {
  try {
    const res = await fetch(`${API_URL}/campaigns/history`, {
      method: "DELETE",
    });
    return res.ok;
  } catch {
    return false;
  }
}

function looksLikeEmail(raw: string) {
  const text = raw.trim();
  if (text.length < 40) return false;
  const hasHeaderish =
    /(^|\n)\s*(from|return-path|received|message-id|subject|to)\s*:/i.test(
      text,
    );
  const hasAddress = /[\w.+-]+@[\w-]+\.[\w.-]+/.test(text);
  return hasHeaderish || hasAddress;
}

const API_URL = import.meta.env["VITE_API_URL"] || "http://127.0.0.1:8000";

export async function fetchDemoEmails(): Promise<Record<string, string>> {
  try {
    const res = await fetch(`${API_URL}/demo-emails`);
    if (!res.ok) return {};
    return await res.json();
  } catch (e) {
    console.error("Failed to fetch demo emails", e);
    return {};
  }
}

export async function analyzeEmail(
  emailContent: string,
  signal?: AbortSignal,
): Promise<AnalysisResult> {
  if (!emailContent.trim()) throw new AnalysisError(EMPTY_INPUT_MESSAGE);
  if (!looksLikeEmail(emailContent)) throw new AnalysisError(MALFORMED_MESSAGE);

  const requestOptions: RequestInit = {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email_content: emailContent }),
  };
  if (signal) {
    requestOptions.signal = signal;
  }

  let res: Response;
  try {
    res = await fetch(`${API_URL}/analyze-email`, requestOptions);
  } catch (err) {
    throw new AnalysisError(
      `Cannot connect to MailSentry backend. Please verify that the FastAPI backend server is running on ${API_URL}.`,
    );
  }

  if (!res.ok) {
    throw new AnalysisError(MALFORMED_MESSAGE);
  }

  return (await res.json()) as AnalysisResult;
}
