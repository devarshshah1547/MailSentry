import { Link2Off, ShieldCheck, AlertOctagon, Lock } from "lucide-react";
import type { AnalysisResult } from "@/types/analysis";
import { Panel, PanelHeader, SeverityBadge } from "./primitives";

export function SuspiciousLinks({ result }: { result: AnalysisResult }) {
  const links = result.suspicious_links;

  return (
    <Panel className="animate-rise overflow-hidden border border-border/70 shadow-lg">
      <PanelHeader
        title="URL Threat & Domain Detonation"
        icon={<Link2Off className="size-4 text-cyber-cyan" aria-hidden />}
        right={
          <span className="flex items-center gap-1.5 rounded-full border border-border/80 bg-black/40 px-3 py-1 font-mono text-[0.62rem] tracking-wider text-muted-foreground uppercase">
            {links.length > 0 ? (
              <span className="text-severity-high font-semibold">
                {links.length} FLAG IDENTIFIED
              </span>
            ) : (
              <span className="text-severity-low font-semibold">ALL CLEAR</span>
            )}
          </span>
        }
      />
      <div className="space-y-3 p-5">
        {links.length === 0 ? (
          <div className="flex items-center gap-3.5 rounded-xl border border-severity-low/35 bg-severity-low/[0.06] p-5 text-sm text-severity-low">
            <div className="grid size-10 place-items-center rounded-lg border border-severity-low/40 bg-severity-low/15">
              <ShieldCheck className="size-5 text-severity-low" aria-hidden />
            </div>
            <div>
              <div className="font-mono text-sm font-bold tracking-wide">
                NO MALICIOUS URLS DETECTED
              </div>
              <p className="mt-0.5 text-xs text-muted-foreground">
                All extracted hyperlinks comply with standard domain policies
                and reputable TLD registers.
              </p>
            </div>
          </div>
        ) : (
          links.map((l) => (
            <div
              key={l.url}
              className="group relative overflow-hidden rounded-xl border border-severity-high/40 bg-black/45 p-4 transition-all duration-200 hover:border-severity-high/70 hover:shadow-lg"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-2 min-w-0">
                  <div className="grid size-7 shrink-0 place-items-center rounded bg-severity-high/15 border border-severity-high/35">
                    <AlertOctagon
                      className="size-4 text-severity-high"
                      aria-hidden
                    />
                  </div>
                  <code
                    className="min-w-0 truncate font-mono text-xs font-semibold text-severity-high selection:bg-severity-high/30"
                    title={l.url}
                    aria-label={`Detected URL ${l.url}`}
                  >
                    {l.url}
                  </code>
                </div>
                <SeverityBadge severity={l.risk} />
              </div>

              <div className="mt-2.5 flex items-center justify-between border-t border-white/5 pt-2 text-xs">
                <p className="text-muted-foreground leading-relaxed">
                  {l.reason}
                </p>
                <span className="shrink-0 flex items-center gap-1 rounded bg-black/40 px-2 py-0.5 font-mono text-[0.6rem] text-muted-foreground uppercase border border-white/10">
                  <Lock className="size-2.5 text-cyber-cyan" /> Defanged
                </span>
              </div>
            </div>
          ))
        )}

        <div className="flex items-center gap-2 border-t border-border/50 pt-2 font-mono text-[0.62rem] text-muted-foreground uppercase">
          <span className="size-1.5 rounded-full bg-cyber-cyan" />
          <span>
            URLs are strictly neutralized — sandboxed inert display prevents
            accidental triggering.
          </span>
        </div>
      </div>
    </Panel>
  );
}
