import { ScrollText, ShieldQuestion, FileCheck2, Sparkles } from "lucide-react";
import type { AnalysisResult } from "@/types/analysis";
import { Panel, PanelHeader, InfoTip } from "./primitives";

export function ForensicAssessment({ result }: { result: AnalysisResult }) {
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
      <p className="flex items-start gap-2 border-t border-border/70 px-6 py-3.5 text-xs text-muted-foreground">
        <ShieldQuestion
          className="mt-0.5 size-3.5 shrink-0 text-cyber-cyan"
          aria-hidden
        />
        Correlated evidence and infrastructure telemetry are parsed
        non-intrusively. No message content is retained.
      </p>
    </Panel>
  );
}
