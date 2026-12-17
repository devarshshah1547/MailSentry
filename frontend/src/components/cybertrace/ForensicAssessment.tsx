import { useState } from "react";
import {
  ScrollText,
  ShieldQuestion,
  FileCheck2,
  Sparkles,
  Fingerprint,
  Copy,
  Check,
  ShieldCheck,
  AlertTriangle,
} from "lucide-react";
import type {
  AnalysisResult,
  EvidenceMetadata,
  EvidenceVerification,
} from "@/types/analysis";
import { verifyEvidence } from "@/lib/analyze-email";
import { Panel, PanelHeader, InfoTip } from "./primitives";

export function ForensicAssessment({
  result,
  evidence,
  rawEmail,
}: {
  result: AnalysisResult;
  evidence?: EvidenceMetadata | null | undefined;
  rawEmail?: string | undefined;
}) {
  const [copiedHash, setCopiedHash] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [verification, setVerification] = useState<EvidenceVerification | null>(
    null,
  );
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const copyHash = () => {
    if (!evidence?.sha256) return;
    navigator.clipboard?.writeText(evidence.sha256);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 2000);
  };

  const handleVerifyHash = async () => {
    if (!evidence || !rawEmail) return;
    setVerifying(true);
    setVerifyError(null);
    try {
      const res = await verifyEvidence({
        emailContent: rawEmail,
        expectedSha256: evidence.sha256,
        originalFilename: evidence.originalFilename,
        acquiredAt: evidence.acquiredAt,
      });
      setVerification(res);
    } catch {
      setVerifyError("Unable to verify hash with backend.");
    } finally {
      setVerifying(false);
    }
  };

  return (
    <Panel
      tilt
      className="animate-rise overflow-hidden border border-border/70 shadow-lg"
    >
      <PanelHeader
        title="Forensic Assessment & Incident Narrative"
        icon={<ScrollText className="size-4 text-cyber-cyan" aria-hidden />}
        right={
          <span className="flex items-center gap-1.5 rounded-full border border-cyber-cyan/35 bg-cyber-cyan/10 px-3 py-1 font-mono text-[0.62rem] tracking-wider text-cyber-cyan uppercase">
            <Sparkles className="size-3 text-cyber-cyan" />
            SOC Executive Brief
          </span>
        }
      />
      <div className="grid gap-6 p-6 lg:grid-cols-[240px_1fr]">
        <div className="flex flex-col justify-between rounded-xl border border-cyber-cyan/30 bg-cyber-cyan/[0.04] p-5">
          <div>
            <div className="flex items-center gap-1.5 font-mono text-[0.6rem] tracking-[0.18em] text-muted-foreground uppercase">
              Attribution Confidence
              <InfoTip
                label="Attribution Confidence"
                text="Strength of the evidence supporting this conclusion. It is not definitive legal proof of who sent the message."
              />
            </div>
            <div className="mt-3 font-display text-5xl font-bold text-cyber-cyan tabular-nums text-glow-cyan">
              {result.confidence}%
            </div>
          </div>

          <div className="mt-4">
            <div className="flex items-center justify-between text-[0.68rem] text-muted-foreground mb-1.5">
              <span>Attribution Reliability</span>
              <span className="font-mono text-cyber-cyan">
                {result.confidence >= 80
                  ? "HIGH"
                  : result.confidence >= 50
                    ? "MODERATE"
                    : "LOW"}
              </span>
            </div>
            <div className="h-2 overflow-hidden rounded-full bg-white/10">
              <div
                className="h-full rounded-full bg-gradient-to-r from-cyber-cyan via-cyber-blue to-cyber-violet transition-all duration-700"
                style={{ width: `${result.confidence}%` }}
              />
            </div>
          </div>
        </div>

        <div className="flex flex-col justify-between space-y-3">
          <div>
            <div className="flex items-center gap-2 font-mono text-[0.6rem] tracking-[0.18em] text-muted-foreground uppercase">
              <FileCheck2 className="size-3.5 text-cyber-cyan" />
              Intelligence Briefing & Correlated Findings
            </div>
            <blockquote className="mt-3 rounded-xl border-l-4 border-cyber-cyan bg-black/40 p-5 text-sm sm:text-base leading-relaxed text-foreground/95 shadow-inner">
              &ldquo;{result.forensic_summary}&rdquo;
            </blockquote>
          </div>
        </div>
      </div>

      {evidence ? (
        <div className="mx-6 mb-5 rounded-xl border border-border/70 bg-black/30 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-mono text-[0.62rem] tracking-[0.18em] text-cyber-cyan uppercase font-semibold">
              <Fingerprint className="size-3.5" aria-hidden />
              Evidence Preservation & Integrity Metadata
            </div>
            <div className="flex items-center gap-2">
              {verification ? (
                <span
                  className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[0.6rem] font-bold uppercase ${
                    verification.matches
                      ? "border-severity-low/40 bg-severity-low/15 text-severity-low"
                      : "border-severity-critical/40 bg-severity-critical/15 text-severity-critical"
                  }`}
                >
                  {verification.matches ? (
                    <ShieldCheck className="size-3" />
                  ) : (
                    <AlertTriangle className="size-3" />
                  )}
                  {verification.matches ? "SHA-256 Verified" : "Hash Mismatch"}
                </span>
              ) : null}
              <button
                type="button"
                onClick={handleVerifyHash}
                disabled={verifying}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyber-cyan/40 bg-cyber-cyan/10 px-2.5 py-1 font-mono text-[0.65rem] text-cyber-cyan hover:bg-cyber-cyan/20 disabled:opacity-50 transition-colors"
              >
                <ShieldCheck className="size-3" />
                {verifying ? "Verifying..." : "Verify Evidence Hash"}
              </button>
            </div>
          </div>

          <div className="grid gap-2.5 sm:grid-cols-3 text-xs">
            <div className="rounded-lg border border-border/60 bg-black/35 px-3 py-2">
              <div className="font-mono text-[0.58rem] uppercase tracking-wider text-muted-foreground">
                Original Filename
              </div>
              <div className="mt-0.5 font-mono text-foreground/90 truncate" title={evidence.originalFilename}>
                {evidence.originalFilename}
              </div>
            </div>
            <div className="rounded-lg border border-border/60 bg-black/35 px-3 py-2">
              <div className="font-mono text-[0.58rem] uppercase tracking-wider text-muted-foreground">
                Acquisition Time
              </div>
              <div className="mt-0.5 font-mono text-foreground/90 truncate">
                {new Date(evidence.acquiredAt).toLocaleString()}
              </div>
            </div>
            <div className="rounded-lg border border-border/60 bg-black/35 px-3 py-2">
              <div className="font-mono text-[0.58rem] uppercase tracking-wider text-muted-foreground">
                Analysis Time ({evidence.byteLength} bytes)
              </div>
              <div className="mt-0.5 font-mono text-foreground/90 truncate">
                {new Date(result.analyzed_at).toLocaleString()}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/60 bg-black/40 px-3 py-2">
            <div className="min-w-0 flex-1">
              <span className="font-mono text-[0.58rem] uppercase tracking-wider text-muted-foreground mr-2">
                SHA-256:
              </span>
              <code className="font-mono text-[0.68rem] text-cyber-cyan break-all">
                {evidence.sha256}
              </code>
            </div>
            <button
              type="button"
              onClick={copyHash}
              className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/5 px-2 py-1 font-mono text-[0.62rem] text-foreground/85 hover:border-cyber-cyan/40 hover:text-cyber-cyan transition-colors"
            >
              {copiedHash ? (
                <>
                  <Check className="size-3 text-severity-low" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="size-3" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>
          {verifyError ? (
            <p className="text-xs text-severity-high">{verifyError}</p>
          ) : null}
        </div>
      ) : null}

      <p className="flex items-start gap-2 border-t border-border/70 px-6 py-3.5 text-xs text-muted-foreground">
        <ShieldQuestion
          className="mt-0.5 size-3.5 shrink-0 text-cyber-cyan"
          aria-hidden
        />
        Evidence hash and acquisition metadata are preserved in-session for
        integrity verification. Heuristic findings support analyst review.
      </p>
    </Panel>
  );
}
