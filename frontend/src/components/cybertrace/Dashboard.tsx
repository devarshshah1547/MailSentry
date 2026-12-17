import { useState, useCallback, useRef, useEffect } from "react";
import {
  RotateCcw,
  Terminal,
  ShieldCheck,
  Cpu,
  Globe2,
  FileSearch,
  Lock,
  FileDown,
} from "lucide-react";
import { TooltipProvider } from "@/components/ui/tooltip";
import { TopNav } from "./TopNav";
import { EmailInput } from "./EmailInput";
import { AnalysisLoader, TOTAL_MS } from "./AnalysisLoader";
import { ThreatOverview } from "./ThreatOverview";
import { SenderIntelligence } from "./SenderIntelligence";
import { AuthenticationStatus } from "./AuthenticationStatus";
import { ThreatFindings } from "./ThreatFindings";
import { SuspiciousLinks } from "./SuspiciousLinks";
import { OriginIntelligence } from "./OriginIntelligence";
import { RelayPath } from "./RelayPath";
import { ThreatIndicators } from "./ThreatIndicators";
import { ForensicAssessment } from "./ForensicAssessment";
import { CampaignCorrelationPanel } from "./CampaignCorrelation";
import { SystemStatus } from "./SystemStatus";
import { Panel } from "./primitives";
import { DEMO_EMAILS } from "@/data/mockAnalysis";
import {
  analyzeEmail,
  fetchDemoEmails,
  computeSha256Hex,
  downloadForensicPdf,
  fetchDomainIntelligence,
  fetchCampaignCorrelation,
  clearCampaignHistory,
  AnalysisError,
  EMPTY_INPUT_MESSAGE,
} from "@/lib/analyze-email";
import type {
  AnalysisResult,
  CampaignCorrelation,
  DemoScenario,
  DomainIntelligence,
  EvidenceMetadata,
} from "@/types/analysis";

type Phase = "idle" | "loading" | "result";

export function Dashboard() {
  const [raw, setRaw] = useState("");
  const [phase, setPhase] = useState<Phase>("idle");
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [demo, setDemo] = useState<DemoScenario | null>(null);
  const [demoEmails, setDemoEmails] = useState<Record<string, string>>({});
  const [evidenceSource, setEvidenceSource] = useState<{
    filename: string;
    size: number;
    acquiredAt: string;
  } | null>(null);
  const [evidenceMeta, setEvidenceMeta] = useState<EvidenceMetadata | null>(
    null,
  );
  const [pdfLoading, setPdfLoading] = useState(false);
  const [pdfError, setPdfError] = useState<string | null>(null);
  const [domainIntel, setDomainIntel] = useState<DomainIntelligence | null>(
    null,
  );
  const [campaignCorr, setCampaignCorr] = useState<CampaignCorrelation | null>(
    null,
  );
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  // Fetch demo emails on mount
  useEffect(() => {
    fetchDemoEmails().then((emails) => setDemoEmails(emails));
  }, []);

  const handleAnalyze = useCallback(async () => {
    if (!raw.trim()) {
      setError(EMPTY_INPUT_MESSAGE);
      return;
    }
    setError(null);
    setPdfError(null);
    setPhase("loading");
    const started = Date.now();
    try {
      const normalizedRaw = raw.trim();
      const acquiredAt =
        evidenceSource?.acquiredAt || new Date().toISOString();
      const originalFilename =
        evidenceSource?.filename ||
        (demo ? `demo-${demo}.eml` : "pasted-email.txt");
      const [{ sha256, byteLength }, data] = await Promise.all([
        computeSha256Hex(normalizedRaw),
        analyzeEmail(raw),
      ]);
      const [dIntel, cCorr] = await Promise.all([
        data.domain && data.domain !== "unknown"
          ? fetchDomainIntelligence(data.domain)
          : Promise.resolve(null),
        fetchCampaignCorrelation({ sha256, emailContent: normalizedRaw }),
      ]);
      const wait = Math.max(0, TOTAL_MS - (Date.now() - started));
      timer.current = setTimeout(() => {
        setEvidenceMeta({
          originalFilename,
          byteLength,
          sha256,
          acquiredAt,
        });
        setDomainIntel(dIntel);
        setCampaignCorr(cCorr);
        setResult(data);
        setPhase("result");
      }, wait);
    } catch (e) {
      setPhase("idle");
      setError(
        e instanceof AnalysisError
          ? e.message
          : "Unable to analyze email. Please verify that the FastAPI backend server is running on http://127.0.0.1:8000.",
      );
    }
  }, [raw, evidenceSource, demo]);

  const handleDownloadPdf = useCallback(async () => {
    if (!result || !raw.trim()) return;
    setPdfLoading(true);
    setPdfError(null);
    try {
      const { blob, filename } = await downloadForensicPdf({
        emailContent: raw,
        originalFilename: evidenceMeta?.originalFilename,
        acquiredAt: evidenceMeta?.acquiredAt,
        analysis: result,
      });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      setPdfError(
        e instanceof AnalysisError
          ? e.message
          : "Failed to download forensic PDF report.",
      );
    } finally {
      setPdfLoading(false);
    }
  }, [result, raw, evidenceMeta]);

  const handleClearCampaignHistory = useCallback(async () => {
    const ok = await clearCampaignHistory();
    if (ok && evidenceMeta?.sha256) {
      setCampaignCorr({
        target_sha256: evidenceMeta.sha256,
        total_stored_emails: 0,
        status: "insufficient_history",
        campaign_risk_level: result?.threat_level ?? "LOW",
        campaign_summary:
          "Campaign history cleared. Analyze additional emails to detect shared infrastructure, domains, or coordinated phishing patterns.",
        shared_indicators: [],
        related_emails: [],
        graph_nodes: [],
        graph_edges: [],
      });
    }
  }, [evidenceMeta, result]);

  const handleReset = () => {
    if (timer.current) clearTimeout(timer.current);
    setResult(null);
    setPhase("idle");
    setError(null);
    setPdfError(null);
    setRaw("");
    setDemo(null);
    setEvidenceSource(null);
    setEvidenceMeta(null);
    setDomainIntel(null);
    setCampaignCorr(null);
  };

  const loadDemo = (s: DemoScenario) => {
    const content = demoEmails[s] || DEMO_EMAILS[s].raw;
    setRaw(content);
    setDemo(s);
    setEvidenceSource({
      filename: `demo-${s}.eml`,
      size: new TextEncoder().encode(content).byteLength,
      acquiredAt: new Date().toISOString(),
    });
    setError(null);
    setResult(null);
    setPhase("idle");
  };

  return (
    <TooltipProvider delayDuration={120}>
      <div className="min-h-dvh">
        <div className="cyber-backdrop" aria-hidden />
        <div className="cyber-grid" aria-hidden />
        <TopNav />

        <main className="mx-auto max-w-[1600px] px-4 pt-8 pb-20 sm:px-6">
          <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_300px]">
            <div className="min-w-0 space-y-6">
              {/* Hero Banner Section */}
              <section className="relative overflow-hidden rounded-2xl border border-border/80 bg-gradient-to-r from-card via-black/40 to-card p-6 sm:p-8 backdrop-blur-xl shadow-2xl">
                <div className="absolute top-0 right-0 -mr-16 -mt-16 size-64 rounded-full bg-cyber-cyan/10 blur-3xl pointer-events-none" />
                <div className="absolute bottom-0 left-1/3 -mb-20 size-64 rounded-full bg-cyber-violet/10 blur-3xl pointer-events-none" />

                <div className="relative">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="cyber-badge">
                      <Terminal className="size-3" aria-hidden />
                      Forensic SOC Console
                    </span>
                    <span className="cyber-badge border-cyber-violet/30 text-cyber-violet bg-cyber-violet/10">
                      <ShieldCheck className="size-3" aria-hidden />
                      RFC 822 & MIME Parser
                    </span>
                    <span className="cyber-badge border-cyber-blue/30 text-cyber-blue bg-cyber-blue/10">
                      <Lock className="size-3" aria-hidden />
                      Privacy Guaranteed
                    </span>
                  </div>

                  <h1 className="mt-4 font-display text-4xl leading-[1.08] font-bold tracking-tight text-foreground sm:text-5xl">
                    <span className="block text-glow-cyan text-foreground">
                      EMAIL THREAT
                    </span>
                    <span className="block bg-gradient-to-r from-cyber-cyan via-cyber-blue to-cyber-violet bg-clip-text text-transparent">
                      INVESTIGATION & FORENSICS
                    </span>
                  </h1>

                  <p className="mt-3 max-w-2xl text-sm leading-relaxed text-muted-foreground sm:text-base">
                    Inspect raw email messages, parse cryptographic
                    SPF/DKIM/DMARC headers, map intermediate server relays, and
                    assess threats using multi-layered forensic intelligence.
                  </p>

                  {/* Feature capabilities bar */}
                  <div className="mt-6 flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-border/60 pt-4 font-mono text-[0.68rem] text-muted-foreground">
                    <div className="flex items-center gap-1.5">
                      <Cpu className="size-3.5 text-cyber-cyan" />
                      <span>6 Threat Heuristic Engines</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <FileSearch className="size-3.5 text-cyber-blue" />
                      <span>Direct .eml & .msg Drag & Drop</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Globe2 className="size-3.5 text-cyber-violet" />
                      <span>Origin Infrastructure Geolocation</span>
                    </div>
                  </div>
                </div>
              </section>

              {phase === "result" && result ? (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-2">
                      <span className="size-2 rounded-full bg-cyber-cyan animate-pulse" />
                      <p className="font-mono text-[0.68rem] tracking-[0.2em] text-foreground/90 uppercase font-semibold">
                        Forensic Assessment Report • Generated at{" "}
                        {new Date(result.analyzed_at).toLocaleTimeString()}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2.5">
                      <button
                        type="button"
                        onClick={handleDownloadPdf}
                        disabled={pdfLoading}
                        className="inline-flex items-center gap-2 rounded-lg border border-cyber-violet/50 bg-cyber-violet/15 px-4 py-2 text-sm font-medium text-foreground transition-all hover:bg-cyber-violet/25 hover:-translate-y-0.5 hover:shadow-[0_0_20px_-5px_var(--cyber-violet)] disabled:opacity-50"
                      >
                        <FileDown className="size-4 text-cyber-violet" aria-hidden />
                        {pdfLoading
                          ? "Generating PDF..."
                          : "Download Forensic Report"}
                      </button>
                      <button
                        type="button"
                        onClick={handleReset}
                        className="inline-flex items-center gap-2 rounded-lg border border-cyber-cyan/40 bg-cyber-cyan/10 px-4 py-2 text-sm font-medium text-cyber-cyan transition-all hover:bg-cyber-cyan/20 hover:-translate-y-0.5 hover:shadow-[0_0_20px_-5px_var(--cyber-cyan)]"
                      >
                        <RotateCcw className="size-4" aria-hidden />
                        New Investigation
                      </button>
                    </div>
                  </div>
                  {pdfError ? (
                    <div
                      role="alert"
                      className="rounded-lg border border-severity-high/40 bg-severity-high/10 px-4 py-2 text-xs text-severity-high"
                    >
                      {pdfError}
                    </div>
                  ) : null}

                  <ThreatOverview result={result} />

                  <div className="grid gap-6 2xl:grid-cols-2">
                    <SenderIntelligence
                      result={result}
                      domainIntel={domainIntel}
                    />
                    <AuthenticationStatus result={result} />
                  </div>

                  <div className="grid gap-6 2xl:grid-cols-2">
                    <ThreatFindings result={result} />
                    <div className="space-y-6">
                      <SuspiciousLinks result={result} />
                      <ThreatIndicators result={result} />
                    </div>
                  </div>

                  <OriginIntelligence result={result} />
                  <RelayPath result={result} />
                  <ForensicAssessment
                    result={result}
                    evidence={evidenceMeta}
                    rawEmail={raw}
                  />
                  <CampaignCorrelationPanel
                    correlation={campaignCorr}
                    onClearHistory={handleClearCampaignHistory}
                  />
                </>
              ) : (
                <>
                  <EmailInput
                    value={raw}
                    onChange={(v) => {
                      setRaw(v);
                      if (error) setError(null);
                    }}
                    onAnalyze={handleAnalyze}
                    onLoadDemo={loadDemo}
                    error={error}
                    onError={setError}
                    loadedDemo={demo}
                    onEvidenceSource={setEvidenceSource}
                  />

                  {phase === "loading" ? (
                    <AnalysisLoader />
                  ) : (
                    <Panel interactive={false} className="p-6">
                      <div className="flex items-center justify-between border-b border-border/60 pb-3">
                        <h2 className="font-display text-sm font-semibold tracking-[0.2em] text-foreground/90 uppercase">
                          Investigation Pipeline Architecture
                        </h2>
                        <span className="font-mono text-[0.6rem] tracking-[0.16em] text-cyber-cyan uppercase">
                          Zero External Telemetry
                        </span>
                      </div>

                      <ol className="mt-5 grid gap-4 text-sm text-muted-foreground sm:grid-cols-3">
                        {[
                          {
                            step: "01",
                            title: "RFC 822 Ingestion",
                            desc: "Drag & drop raw .eml files or paste ASCII message headers. Multi-part MIME is extracted in-memory.",
                          },
                          {
                            step: "02",
                            title: "Cryptographic & Identity Audit",
                            desc: "Authenticates SPF, DKIM, and DMARC alignment, inspects Return-Path, and detects executive impersonation.",
                          },
                          {
                            step: "03",
                            title: "Forensic Scoring & Trace",
                            desc: "Calculates a 0-100 risk score, traces hop infrastructure to probable origin IP, and generates an actionable report.",
                          },
                        ].map((item) => (
                          <li
                            key={item.step}
                            className="group relative overflow-hidden rounded-xl border border-border/70 bg-gradient-to-b from-white/[0.03] to-transparent p-5 transition-all hover:border-cyber-cyan/40 hover:-translate-y-1 hover:shadow-lg"
                          >
                            <span className="font-mono text-sm font-bold text-cyber-cyan group-hover:text-glow-cyan">
                              {item.step}
                            </span>
                            <h3 className="mt-2 font-display text-sm font-bold tracking-wide text-foreground">
                              {item.title}
                            </h3>
                            <p className="mt-2 text-xs leading-relaxed text-muted-foreground">
                              {item.desc}
                            </p>
                          </li>
                        ))}
                      </ol>
                    </Panel>
                  )}
                </>
              )}
            </div>

            <aside className="xl:sticky xl:top-24 xl:self-start">
              <SystemStatus phase={phase} />
            </aside>
          </div>
        </main>
      </div>
    </TooltipProvider>
  );
}
