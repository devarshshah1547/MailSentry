import { useState } from "react";
import {
  Network,
  ArrowRight,
  Mail,
  Globe,
  Server,
  FileWarning,
  Eye,
  Trash2,
  Link2,
} from "lucide-react";
import type {
  CampaignCorrelation,
  CampaignGraphNode,
  CampaignRelatedEmail,
} from "@/types/analysis";
import { Panel, PanelHeader, SeverityBadge } from "./primitives";

const colConfig: Array<{
  type: CampaignGraphNode["node_type"];
  title: string;
  icon: typeof Mail;
}> = [
  { type: "sender", title: "Sender", icon: Mail },
  { type: "domain", title: "Domain", icon: Globe },
  { type: "ip", title: "Origin IP", icon: Server },
  { type: "email", title: "Related Emails", icon: FileWarning },
];

function StrengthBadge({ strength }: { strength: "STRONG" | "MODERATE" | "WEAK" }) {
  const cls =
    strength === "STRONG"
      ? "border-severity-critical/45 bg-severity-critical/15 text-severity-critical"
      : strength === "MODERATE"
        ? "border-severity-medium/45 bg-severity-medium/15 text-severity-medium"
        : "border-border/70 bg-white/5 text-muted-foreground";
  return (
    <span
      className={`rounded border px-1.5 py-0.5 font-mono text-[0.55rem] font-bold uppercase tracking-wider ${cls}`}
    >
      {strength}
    </span>
  );
}

export function CampaignCorrelationPanel({
  correlation,
  onClearHistory,
}: {
  correlation: CampaignCorrelation | null;
  onClearHistory?: () => void;
}) {
  const [inspected, setInspected] = useState<CampaignRelatedEmail | null>(null);

  if (!correlation) return null;

  return (
    <Panel className="animate-rise overflow-hidden border border-border/70 shadow-lg">
      <PanelHeader
        title="Phishing Campaign Correlation & Relationship Graph"
        icon={<Network className="size-4 text-cyber-cyan" aria-hidden />}
        hint="Cross-references analyzed metadata in local SQLite storage to uncover coordinated campaigns."
        right={
          <div className="flex items-center gap-2">
            <span className="font-mono text-[0.6rem] tracking-wider text-muted-foreground uppercase">
              {correlation.total_stored_emails} Stored
            </span>
            <SeverityBadge severity={correlation.campaign_risk_level} />
            {onClearHistory ? (
              <button
                type="button"
                onClick={onClearHistory}
                className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/5 px-2 py-1 font-mono text-[0.58rem] text-muted-foreground hover:border-severity-high/50 hover:text-severity-high transition-colors"
                title="Clear local campaign correlation history"
              >
                <Trash2 className="size-3" />
                Reset History
              </button>
            ) : null}
          </div>
        }
      />

      <div className="p-5 space-y-5">
        <div className="rounded-xl border border-border/70 bg-black/30 p-4 text-xs leading-relaxed text-foreground/90">
          {correlation.campaign_summary}
        </div>

        {correlation.status === "correlated" ? (
          <>
            {/* Shared Indicators */}
            {correlation.shared_indicators.length > 0 ? (
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 font-mono text-[0.6rem] tracking-[0.18em] text-muted-foreground uppercase">
                  <Link2 className="size-3 text-cyber-cyan" />
                  Shared Campaign Indicators
                </div>
                <div className="grid gap-2 sm:grid-cols-2">
                  {correlation.shared_indicators.map((ind) => (
                    <div
                      key={`${ind.kind}-${ind.value}`}
                      className="rounded-lg border border-border/60 bg-black/35 px-3 py-2.5 text-xs space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[0.62rem] font-semibold text-cyber-cyan uppercase truncate">
                          {ind.kind.replace("_", " ")}: {ind.value}
                        </span>
                        <StrengthBadge strength={ind.strength} />
                      </div>
                      <p className="text-[0.68rem] text-muted-foreground">
                        {ind.reason}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}

            {/* Sender -> Domain -> IP -> Related Emails Visualization */}
            <div className="space-y-2">
              <div className="font-mono text-[0.6rem] tracking-[0.18em] text-muted-foreground uppercase">
                Relationship Diagram: Sender → Domain → IP → Related Emails
              </div>
              <div className="grid gap-3 md:grid-cols-4">
                {colConfig.map((col, colIdx) => {
                  const Icon = col.icon;
                  const colNodes = correlation.graph_nodes.filter(
                    (n) => n.node_type === col.type,
                  );
                  return (
                    <div
                      key={col.type}
                      className="relative flex flex-col rounded-xl border border-border/70 bg-black/35 p-3"
                    >
                      <div className="mb-2.5 flex items-center justify-between border-b border-border/60 pb-2">
                        <span className="flex items-center gap-1.5 font-mono text-[0.6rem] font-bold tracking-wider text-cyber-cyan uppercase">
                          <Icon className="size-3.5" aria-hidden />
                          {col.title}
                        </span>
                        {colIdx < colConfig.length - 1 ? (
                          <ArrowRight
                            className="hidden md:block size-3.5 text-cyber-cyan/70"
                            aria-hidden
                          />
                        ) : null}
                      </div>
                      <div className="space-y-2">
                        {colNodes.map((node) => (
                          <div
                            key={node.id}
                            className="rounded-lg border border-cyber-cyan/25 bg-cyber-cyan/[0.04] px-2.5 py-2"
                          >
                            <div
                              className="font-mono text-[0.68rem] font-semibold text-foreground/95 truncate"
                              title={node.label}
                            >
                              {node.label}
                            </div>
                            {node.detail ? (
                              <div className="mt-0.5 font-mono text-[0.58rem] text-muted-foreground truncate">
                                {node.detail}
                              </div>
                            ) : null}
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Related Emails Table + Individual Email Inspector */}
            <div className="space-y-2">
              <div className="font-mono text-[0.6rem] tracking-[0.18em] text-muted-foreground uppercase">
                Correlated Emails ({correlation.related_emails.length})
              </div>
              <div className="divide-y divide-border/60 rounded-xl border border-border/70 bg-black/30">
                {correlation.related_emails.map((rel) => {
                  const isOpen = inspected?.sha256 === rel.sha256;
                  return (
                    <div key={rel.sha256} className="p-3.5 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <SeverityBadge severity={rel.threat_level} />
                            <StrengthBadge strength={rel.relationship_strength} />
                            <span className="font-mono text-xs font-semibold text-foreground truncate">
                              {rel.sender}
                            </span>
                            <span className="font-mono text-[0.65rem] text-muted-foreground">
                              • IP: {rel.origin_ip} • Score: {rel.risk_score}/100
                            </span>
                          </div>
                          <div className="text-xs text-muted-foreground truncate">
                            Subject: {rel.subject}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => setInspected(isOpen ? null : rel)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-cyber-cyan/40 bg-cyber-cyan/10 px-3 py-1 font-mono text-[0.65rem] text-cyber-cyan hover:bg-cyber-cyan/20 transition-colors"
                        >
                          <Eye className="size-3" />
                          {isOpen ? "Hide Details" : "Inspect"}
                        </button>
                      </div>

                      {isOpen ? (
                        <div className="mt-2 rounded-lg border border-cyber-cyan/30 bg-black/45 p-3 text-xs space-y-2">
                          <div className="grid gap-2 sm:grid-cols-3 font-mono text-[0.65rem]">
                            <div>
                              <span className="text-muted-foreground">Domain: </span>
                              <span className="text-cyber-violet">{rel.domain}</span>
                            </div>
                            <div>
                              <span className="text-muted-foreground">Classification: </span>
                              <span className="text-foreground">{rel.classification}</span>
                            </div>
                            <div>
                              <span className="text-muted-foreground">Analyzed: </span>
                              <span className="text-foreground">
                                {new Date(rel.analyzed_at).toLocaleString()}
                              </span>
                            </div>
                          </div>
                          <div className="text-[0.68rem] text-muted-foreground">
                            <span className="font-mono text-foreground/80 uppercase mr-1.5">
                              Why Grouped:
                            </span>
                            {rel.match_reasons.join(" ")}
                          </div>
                          {rel.indicator_ids.length > 0 ? (
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-mono text-[0.6rem] uppercase text-muted-foreground">
                                Indicators:
                              </span>
                              {rel.indicator_ids.map((id) => (
                                <code
                                  key={id}
                                  className="rounded border border-white/10 bg-white/5 px-1.5 py-0.5 font-mono text-[0.6rem] text-cyber-cyan"
                                >
                                  {id}
                                </code>
                              ))}
                            </div>
                          ) : null}
                          <p className="text-[0.7rem] text-foreground/85 border-l-2 border-cyber-cyan pl-2.5">
                            {rel.forensic_summary}
                          </p>
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            </div>
          </>
        ) : null}
      </div>
    </Panel>
  );
}
