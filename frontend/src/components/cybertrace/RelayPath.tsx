import {
  Route,
  Server,
  ChevronRight,
  ArrowRight,
  ShieldCheck,
  ShieldAlert,
} from "lucide-react";
import type { AnalysisResult, RelayHop } from "@/types/analysis";
import { Panel, PanelHeader } from "./primitives";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";

const statusTone: Record<
  RelayHop["status"],
  { border: string; bg: string; text: string; badge: string }
> = {
  OK: {
    border: "border-severity-low/40 hover:border-severity-low/80",
    bg: "bg-severity-low/[0.04]",
    text: "text-severity-low",
    badge: "border-severity-low/30 bg-severity-low/15 text-severity-low",
  },
  SUSPECT: {
    border: "border-severity-high/45 hover:border-severity-high/90",
    bg: "bg-severity-high/[0.06]",
    text: "text-severity-high",
    badge: "border-severity-high/35 bg-severity-high/15 text-severity-high",
  },
  UNVERIFIED: {
    border: "border-severity-medium/40 hover:border-severity-medium/80",
    bg: "bg-severity-medium/[0.04]",
    text: "text-severity-medium",
    badge:
      "border-severity-medium/30 bg-severity-medium/15 text-severity-medium",
  },
};

function FlowLine({ vertical = false }: { vertical?: boolean }) {
  return (
    <svg
      className={vertical ? "h-8 w-full" : "h-full w-full"}
      viewBox={vertical ? "0 0 4 32" : "0 0 100 4"}
      preserveAspectRatio="none"
      aria-hidden
    >
      <line
        x1={vertical ? 2 : 0}
        y1={vertical ? 0 : 2}
        x2={vertical ? 2 : 100}
        y2={vertical ? 32 : 2}
        stroke="var(--cyber-cyan)"
        strokeOpacity="0.2"
        strokeWidth="1.5"
      />
      <line
        x1={vertical ? 2 : 0}
        y1={vertical ? 0 : 2}
        x2={vertical ? 2 : 100}
        y2={vertical ? 32 : 2}
        stroke="var(--cyber-cyan)"
        strokeWidth="1.5"
        strokeDasharray="6 10"
        style={{
          animation: "flow-dash 1.4s linear infinite",
          filter: "drop-shadow(0 0 5px var(--cyber-cyan))",
        }}
      />
    </svg>
  );
}

function Node({ hop, index }: { hop: RelayHop; index: number }) {
  const tone = statusTone[hop.status];

  return (
    <Tooltip>
      <TooltipTrigger
        className={`group w-full rounded-xl border bg-black/40 p-3.5 text-left transition-all duration-200 hover:-translate-y-1 hover:shadow-lg focus-visible:-translate-y-1 ${tone.border} ${tone.bg}`}
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 font-mono text-[0.6rem] tracking-wider text-muted-foreground uppercase">
            <span className="font-bold text-cyber-cyan">
              HOP {String(index + 1).padStart(2, "0")}
            </span>
            <span>•</span>
            <span className="truncate">{hop.label}</span>
          </div>
          <span
            className={`rounded px-1.5 py-0.5 font-mono text-[0.58rem] font-bold tracking-wider uppercase border ${tone.badge}`}
          >
            {hop.status}
          </span>
        </div>

        <div className="mt-2.5 flex items-center gap-2">
          <Server className="size-3.5 text-cyber-cyan shrink-0" aria-hidden />
          <div
            className="truncate font-mono text-xs font-semibold text-foreground/90"
            title={hop.hostname}
          >
            {hop.hostname}
          </div>
        </div>

        <div className="mt-2 flex items-center justify-between text-[0.68rem] text-muted-foreground">
          <div className="flex items-center gap-1.5">
            <span>{hop.type}</span>
            {hop.ip_classification ? (
              <span className="rounded border border-white/10 bg-white/5 px-1.5 py-0.5 font-mono text-[0.55rem] uppercase text-muted-foreground">
                {hop.ip_classification.replace("_", " ")}
              </span>
            ) : null}
          </div>
          <span className="font-mono text-[0.62rem] text-cyber-cyan/75">
            Details ➔
          </span>
        </div>
      </TooltipTrigger>
      <TooltipContent className="max-w-xs text-xs leading-relaxed">
        {hop.detail}
      </TooltipContent>
    </Tooltip>
  );
}

export function RelayPath({ result }: { result: AnalysisResult }) {
  const hops = result.relay_path;
  const hasSuspect = hops.some((h) => h.status === "SUSPECT");

  return (
    <Panel className="animate-rise overflow-hidden border border-border/70 shadow-lg">
      <PanelHeader
        title="Network Relay Traceroute Chain"
        icon={<Route className="size-4 text-cyber-cyan" aria-hidden />}
        hint="Chronological SMTP Received header hops reconstructed from ingress origin to perimeter gateway."
        right={
          <div className="flex items-center gap-2">
            <span className="flex items-center gap-1.5 rounded-full border border-border/80 bg-black/40 px-3 py-1 font-mono text-[0.62rem] tracking-wider text-muted-foreground uppercase">
              {hasSuspect ? (
                <ShieldAlert className="size-3.5 text-severity-high" />
              ) : (
                <ShieldCheck className="size-3.5 text-severity-low" />
              )}
              <span>{hops.length} HOPS IN CHAIN</span>
            </span>
          </div>
        }
      />
      <div className="p-5">
        <div className="mb-3 flex items-center gap-2 font-mono text-[0.6rem] text-muted-foreground tracking-wider uppercase">
          <span>Origin Gateway</span>
          <ArrowRight className="size-3 text-cyber-cyan" />
          <span>Intermediate MTAs</span>
          <ArrowRight className="size-3 text-cyber-cyan" />
          <span>Local Mailbox Receiver</span>
        </div>

        <div className="hidden items-center gap-2 md:flex">
          {hops.map((hop, i) => (
            <div
              key={hop.id}
              className="flex min-w-0 flex-1 items-center gap-2"
            >
              <div className="min-w-0 flex-1">
                <Node hop={hop} index={i} />
              </div>
              {i < hops.length - 1 ? (
                <div className="flex w-10 shrink-0 items-center">
                  <FlowLine />
                  <ChevronRight
                    className="-ml-2 size-3.5 shrink-0 text-cyber-cyan/80"
                    aria-hidden
                  />
                </div>
              ) : null}
            </div>
          ))}
        </div>

        <div className="md:hidden space-y-2">
          {hops.map((hop, i) => (
            <div key={hop.id}>
              <Node hop={hop} index={i} />
              {i < hops.length - 1 ? (
                <div className="mx-auto my-1 w-1">
                  <FlowLine vertical />
                </div>
              ) : null}
            </div>
          ))}
        </div>
      </div>
    </Panel>
  );
}
