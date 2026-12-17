import { ShieldAlert, Gauge, Fingerprint, Activity, Clock } from "lucide-react";
import type { AnalysisResult } from "@/types/analysis";
import { Panel, threatTone, InfoTip } from "./primitives";
import { RiskScore } from "./RiskScore";

const levelActionMap = {
  LOW: { badge: "NORMAL ATTRIBUTES", advice: "Standard delivery posture" },
  MEDIUM: {
    badge: "ELEVATED SUSPICION",
    advice: "Secondary verification advised",
  },
  HIGH: { badge: "MALICIOUS INDICATORS", advice: "Isolate and block sender" },
  CRITICAL: {
    badge: "CRITICAL THREAT",
    advice: "Immediate quarantine required",
  },
};

const severityPts: Record<string, number> = {
  CRITICAL: 50,
  HIGH: 30,
  MEDIUM: 15,
  LOW: 5,
  INFO: 0,
};

export function ThreatOverview({ result }: { result: AnalysisResult }) {
  const tone = threatTone[result.threat_level];
  const action = levelActionMap[result.threat_level];

  const indicatorPts = result.indicators.reduce(
    (sum, i) => sum + (i.score_impact ?? severityPts[i.severity] ?? 0),
    0,
  );
  const authFailPts =
    result.authentication.filter((a) => a.result === "FAIL").length * 20;
  const domainPts =
    result.domain_risk === "CRITICAL"
      ? 50
      : result.domain_risk === "HIGH"
        ? 30
        : result.domain_risk === "MEDIUM"
          ? 15
          : 0;

  return (
    <section aria-label="Analysis summary" className="animate-rise space-y-4">
      <div className="grid gap-4 lg:grid-cols-3">
        {/* Threat Level */}
        <Panel
          tilt
          className="relative flex flex-col items-center justify-between gap-4 overflow-hidden border border-border/80 px-6 py-7 text-center"
        >
          <div className="flex w-full items-center justify-between">
            <span className="font-mono text-[0.62rem] tracking-[0.24em] text-muted-foreground uppercase">
              Threat Level
            </span>
            <span
              className="inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[0.6rem] font-bold tracking-wider"
              style={{
                borderColor: tone.ring,
                color: tone.ring,
                background: tone.glow,
              }}
            >
              <span className="size-1.5 rounded-full bg-current animate-pulse" />
              {action.badge}
            </span>
          </div>

          <div className="relative my-2 grid place-items-center">
            <span
              className="absolute size-28 rounded-full blur-3xl opacity-60"
              style={{ background: tone.glow }}
              aria-hidden
            />
            {/* Outer dashed tech ring */}
            <span
              className="absolute size-28 rounded-full border border-dashed opacity-40 animate-[spin_20s_linear_infinite]"
              style={{ borderColor: tone.ring }}
            />
            {/* Inner glowing ring */}
            <span
              className="relative grid size-24 place-items-center rounded-full border-2"
              style={{
                borderColor: tone.ring,
                boxShadow: `0 0 35px -6px ${tone.glow}, inset 0 0 25px -8px ${tone.glow}`,
                background: "oklch(0.18 0.02 258 / 80%)",
              }}
            >
              <ShieldAlert className={`size-10 ${tone.text}`} aria-hidden />
            </span>
          </div>

          <div className="space-y-1">
            <div
              className={`font-display text-4xl font-bold tracking-[0.2em] ${tone.text}`}
            >
              {result.threat_level}
            </div>
            <p className="font-mono text-xs text-muted-foreground">
              {action.advice}
            </p>
          </div>
        </Panel>

        {/* Risk Score */}
        <Panel
          tilt
          className="flex flex-col items-center justify-between gap-3 border border-border/80 px-6 py-7 text-center"
        >
          <div className="flex w-full items-center justify-between">
            <div className="flex items-center gap-1.5 font-mono text-[0.62rem] tracking-[0.24em] text-muted-foreground uppercase">
              <Gauge className="size-3.5 text-cyber-cyan" aria-hidden /> Risk
              Score
            </div>
            <span className="rounded-md border border-white/10 bg-white/5 px-2 py-0.5 font-mono text-[0.6rem] text-muted-foreground">
              0 - 100 SCALE
            </span>
          </div>

          <RiskScore score={result.risk_score} level={result.threat_level} />

          <div className="w-full space-y-1.5">
            <div className="flex flex-wrap items-center justify-center gap-1.5 font-mono text-[0.6rem] text-muted-foreground">
              <span className="rounded border border-white/10 bg-black/35 px-2 py-0.5">
                Signals: +{indicatorPts}
              </span>
              <span className="rounded border border-white/10 bg-black/35 px-2 py-0.5">
                Auth Fail: +{authFailPts}
              </span>
              <span className="rounded border border-white/10 bg-black/35 px-2 py-0.5">
                Domain: +{domainPts}
              </span>
            </div>
            <p className="text-xs text-muted-foreground leading-relaxed">
              Deterministic weighted score from authentication status, domain
              risk, and contextual BEC/phishing heuristics (capped at 100).
            </p>
          </div>
        </Panel>

        {/* Classification */}
        <Panel
          tilt
          className="flex flex-col items-center justify-between gap-4 border border-border/80 px-6 py-7 text-center"
        >
          <div className="flex w-full items-center justify-between">
            <div className="flex items-center gap-1.5 font-mono text-[0.62rem] tracking-[0.24em] text-muted-foreground uppercase">
              <Fingerprint className="size-3.5 text-cyber-cyan" aria-hidden />{" "}
              Classification
            </div>
            <span className="flex items-center gap-1 font-mono text-[0.6rem] text-cyber-cyan">
              <Activity className="size-3 animate-pulse" />
              CONFIDENCE {result.confidence}%
            </span>
          </div>

          <div className="my-auto py-2">
            <div className="font-display text-2xl leading-snug font-bold tracking-[0.1em] text-foreground text-glow-cyan">
              {result.classification.split(" / ").map((part, i, arr) => (
                <span key={part} className="block">
                  {part}
                  {i < arr.length - 1 ? " /" : ""}
                </span>
              ))}
            </div>
          </div>

          <div className="w-full space-y-2">
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span>Attribution Confidence</span>
              <span className="font-mono font-semibold text-cyber-cyan">
                {result.confidence}%
              </span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/10">
              <div
                className="h-full rounded-full bg-gradient-to-r from-cyber-cyan to-cyber-violet transition-all duration-700"
                style={{ width: `${result.confidence}%` }}
              />
            </div>
            <p className="text-left text-[0.68rem] text-muted-foreground/80">
              Probability based on infrastructure alignment and syntactic
              heuristics.
            </p>
          </div>
        </Panel>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border/60 bg-black/30 px-5 py-3">
        <div className="flex items-center gap-2 font-mono text-xs text-muted-foreground">
          <Clock className="size-3.5 text-cyber-cyan" />
          <span>
            Investigation finalized{" "}
            {new Date(result.analyzed_at).toLocaleString()}
          </span>
        </div>
        <div className="flex items-center gap-2 font-mono text-[0.62rem] tracking-wider text-muted-foreground uppercase">
          <span className="size-1.5 rounded-full bg-cyber-cyan animate-pulse" />
          MailSentry SOC Engine v2.1 • Zero External Leaks
        </div>
      </div>
    </section>
  );
}
