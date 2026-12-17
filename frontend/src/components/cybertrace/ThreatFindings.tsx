import { AlertTriangle, Siren } from "lucide-react";
import type { AnalysisResult } from "@/types/analysis";
import { Panel, PanelHeader, SeverityBadge } from "./primitives";

const signalLabels: Record<string, { label: string; cls: string }> = {
  bec: {
    label: "BEC",
    cls: "border-severity-high/40 bg-severity-high/15 text-severity-high",
  },
  social_engineering: {
    label: "Social Engineering",
    cls: "border-cyber-violet/45 bg-cyber-violet/15 text-cyber-violet",
  },
  impersonation: {
    label: "Impersonation",
    cls: "border-severity-medium/40 bg-severity-medium/15 text-severity-medium",
  },
  phishing: {
    label: "Phishing",
    cls: "border-severity-critical/40 bg-severity-critical/15 text-severity-critical",
  },
  domain: {
    label: "Domain",
    cls: "border-cyber-blue/40 bg-cyber-blue/15 text-cyber-blue",
  },
  infrastructure: {
    label: "Infrastructure",
    cls: "border-cyber-cyan/40 bg-cyber-cyan/15 text-cyber-cyan",
  },
  auth: {
    label: "Auth",
    cls: "border-severity-medium/40 bg-severity-medium/15 text-severity-medium",
  },
};

export function ThreatFindings({ result }: { result: AnalysisResult }) {
  return (
    <Panel className="animate-rise overflow-hidden">
      <PanelHeader
        title="Threat Findings"
        icon={<Siren className="size-4" aria-hidden />}
        right={
          <span className="font-mono text-[0.6rem] tracking-[0.16em] text-muted-foreground uppercase">
            {result.indicators.length} findings
          </span>
        }
      />
      <div className="divide-y divide-border/60">
        {result.indicators.map((f) => {
          const signalMeta = f.signal_type ? signalLabels[f.signal_type] : undefined;
          return (
            <div
              key={f.id}
              className="flex items-start gap-3.5 px-5 py-4 transition-colors hover:bg-white/[0.03]"
            >
              <span className="mt-0.5 grid size-8 shrink-0 place-items-center rounded-lg border border-border/70 bg-black/30">
                <AlertTriangle
                  className="size-4 text-severity-medium"
                  aria-hidden
                />
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={f.severity} />
                  {signalMeta ? (
                    <span
                      className={`rounded border px-1.5 py-0.5 font-mono text-[0.55rem] font-semibold uppercase tracking-wider ${signalMeta.cls}`}
                    >
                      {signalMeta.label}
                    </span>
                  ) : null}
                  <span className="text-sm font-semibold text-foreground">
                    {f.title}
                  </span>
                  {typeof f.score_impact === "number" ? (
                    <span className="ml-auto rounded border border-white/10 bg-black/40 px-2 py-0.5 font-mono text-[0.6rem] text-cyber-cyan tabular-nums">
                      +{f.score_impact} pts
                    </span>
                  ) : null}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                  {f.explanation}
                </p>
                {f.evidence && f.evidence.length > 0 ? (
                  <div className="mt-2 flex flex-wrap items-center gap-1.5">
                    <span className="font-mono text-[0.58rem] uppercase tracking-wider text-muted-foreground">
                      Evidence:
                    </span>
                    {f.evidence.map((ev) => (
                      <code
                        key={ev}
                        className="rounded border border-white/10 bg-black/50 px-1.5 py-0.5 font-mono text-[0.62rem] text-foreground/85"
                      >
                        {ev}
                      </code>
                    ))}
                  </div>
                ) : null}
              </div>
            </div>
          );
        })}
        {result.indicators.length === 0 ? (
          <p className="px-5 py-8 text-center text-sm text-muted-foreground">
            No threat findings were produced.
          </p>
        ) : null}
      </div>
    </Panel>
  );
}
