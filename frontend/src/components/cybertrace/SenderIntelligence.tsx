import {
  AtSign,
  UserSearch,
  AlertTriangle,
  CheckCircle2,
  Globe,
  CalendarClock,
  ShieldAlert,
} from "lucide-react";
import type { AnalysisResult, DomainIntelligence } from "@/types/analysis";
import { Panel, PanelHeader, SeverityBadge } from "./primitives";

function Row({
  label,
  value,
  accent,
  mismatch,
}: {
  label: string;
  value: string;
  accent?: "cyan" | "violet" | "amber";
  mismatch?: boolean;
}) {
  const tone =
    accent === "violet"
      ? "text-cyber-violet"
      : accent === "amber"
        ? "text-severity-medium"
        : "text-cyber-cyan";

  return (
    <div
      className={`group flex flex-col gap-1 rounded-xl border px-4 py-3 transition-all duration-200 sm:flex-row sm:items-center sm:justify-between sm:gap-4 ${
        mismatch
          ? "border-severity-high/45 bg-severity-high/[0.06]"
          : "border-border/60 bg-black/30 hover:border-cyber-cyan/35"
      }`}
    >
      <div className="flex items-center gap-2">
        <span className="font-mono text-[0.62rem] tracking-[0.18em] text-muted-foreground uppercase">
          {label}
        </span>
        {mismatch ? (
          <span className="rounded bg-severity-high/20 px-1.5 py-0.5 font-mono text-[0.55rem] font-bold text-severity-high uppercase">
            Mismatch
          </span>
        ) : null}
      </div>
      <span
        className={`truncate font-mono text-xs font-semibold ${tone}`}
        title={value}
      >
        {value}
      </span>
    </div>
  );
}

export function SenderIntelligence({
  result,
  domainIntel,
}: {
  result: AnalysisResult;
  domainIntel?: DomainIntelligence | null | undefined;
}) {
  const hasMismatch =
    result.reply_to !== result.sender || result.return_path !== result.sender;

  return (
    <Panel className="animate-rise overflow-hidden border border-border/70 shadow-lg">
      <PanelHeader
        title="Sender Identity & Domain Integrity"
        icon={<UserSearch className="size-4 text-cyber-cyan" aria-hidden />}
        right={
          <div className="flex items-center gap-3">
            <span className="flex items-center gap-1.5 font-mono text-[0.58rem] tracking-[0.16em] text-muted-foreground uppercase">
              Domain Risk
            </span>
            <SeverityBadge severity={result.domain_risk} />
          </div>
        }
      />
      <div className="grid gap-2.5 p-5">
        <Row label="Header From" value={result.sender} />
        <Row
          label="Reply-To"
          value={result.reply_to}
          accent={result.reply_to !== result.sender ? "amber" : "cyan"}
          mismatch={result.reply_to !== result.sender}
        />
        <Row
          label="Envelope Return-Path"
          value={result.return_path}
          accent={result.return_path !== result.sender ? "amber" : "cyan"}
          mismatch={result.return_path !== result.sender}
        />
        <Row label="Active Domain" value={result.domain} accent="violet" />
        <Row label="Message-ID" value={result.message_id} />

        {domainIntel ? (
          <div className="mt-1 rounded-xl border border-border/70 bg-black/30 p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-mono text-[0.6rem] tracking-[0.16em] text-cyber-cyan uppercase font-semibold">
                <Globe className="size-3.5" aria-hidden />
                Domain DNS, Registration & Lookalike Audit
              </div>
              <div className="flex items-center gap-1.5 font-mono text-[0.55rem] uppercase">
                <span className="rounded border border-white/15 bg-white/5 px-1.5 py-0.5 text-muted-foreground">
                  DNS: {domainIntel.dns_status.replace("_", " ")}
                </span>
                <span className="rounded border border-white/15 bg-white/5 px-1.5 py-0.5 text-muted-foreground">
                  RDAP: {domainIntel.rdap_status.replace("_", " ")}
                </span>
              </div>
            </div>

            {domainIntel.lookalike_match ? (
              <div className="rounded-lg border border-severity-high/45 bg-severity-high/10 p-3 text-xs space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <ShieldAlert className="size-3.5 text-severity-high" />
                  <span className="font-mono text-[0.62rem] font-bold text-severity-high uppercase">
                    Lookalike Impersonation ({domainIntel.lookalike_match.confidence})
                  </span>
                  <span className="rounded border border-severity-high/35 bg-black/30 px-1.5 py-0.5 font-mono text-[0.58rem] text-foreground/90">
                    Target: {domainIntel.lookalike_match.target_domain}
                  </span>
                </div>
                <p className="text-muted-foreground leading-relaxed">
                  {domainIntel.lookalike_match.explanation}
                </p>
              </div>
            ) : null}

            <div className="grid gap-2 sm:grid-cols-2 text-xs">
              <div className="rounded-lg border border-border/60 bg-black/35 px-3 py-2">
                <div className="flex items-center gap-1 font-mono text-[0.58rem] uppercase tracking-wider text-muted-foreground">
                  <CalendarClock className="size-3 text-cyber-cyan" />
                  Registration & Age (Verified RDAP)
                </div>
                <div className="mt-1 font-mono text-foreground/90">
                  {domainIntel.domain_age_days != null
                    ? `${domainIntel.domain_age_days} days old`
                    : "Age unavailable"}
                </div>
                <div className="text-[0.68rem] text-muted-foreground truncate" title={domainIntel.registrar ?? undefined}>
                  Registrar: {domainIntel.registrar || "Unavailable"}
                </div>
              </div>

              <div className="rounded-lg border border-border/60 bg-black/35 px-3 py-2">
                <div className="font-mono text-[0.58rem] uppercase tracking-wider text-muted-foreground">
                  MX & A Infrastructure (Verified DNS)
                </div>
                <div
                  className="mt-1 font-mono text-foreground/90 truncate"
                  title={domainIntel.mx_records.join(", ")}
                >
                  MX:{" "}
                  {domainIntel.mx_records.length > 0
                    ? domainIntel.mx_records.slice(0, 2).join(", ")
                    : "Unavailable"}
                </div>
                <div
                  className="text-[0.68rem] text-muted-foreground font-mono truncate"
                  title={domainIntel.a_records.join(", ")}
                >
                  A:{" "}
                  {domainIntel.a_records.length > 0
                    ? domainIntel.a_records.slice(0, 2).join(", ")
                    : "Unavailable"}
                </div>
              </div>
            </div>

            <div className="rounded-lg border border-border/60 bg-black/35 px-3 py-2 text-[0.68rem] text-muted-foreground">
              <span className="font-mono uppercase tracking-wider text-foreground/80 mr-1.5">
                Reputation ({domainIntel.reputation_status}):
              </span>
              {domainIntel.reputation_summary}
            </div>

            {domainIntel.notes.length > 0 ? (
              <p className="text-[0.68rem] text-muted-foreground leading-relaxed">
                {domainIntel.notes.join(" ")}
              </p>
            ) : null}
          </div>
        ) : null}
      </div>

      <div className="flex items-center justify-between border-t border-border/70 px-5 py-3 text-xs">
        <div className="flex items-center gap-2 text-muted-foreground">
          <AtSign className="size-3.5 text-cyber-cyan" aria-hidden />
          <span>
            RFC 5322 identity headers cross-referenced against SMTP envelope
          </span>
        </div>
        {hasMismatch ? (
          <span className="flex items-center gap-1 font-mono text-[0.6rem] font-bold text-severity-high uppercase">
            <AlertTriangle className="size-3 text-severity-high" /> Identity
            Discrepancy
          </span>
        ) : (
          <span className="flex items-center gap-1 font-mono text-[0.6rem] font-bold text-severity-low uppercase">
            <CheckCircle2 className="size-3 text-severity-low" /> Direct
            Alignment
          </span>
        )}
      </div>
    </Panel>
  );
}
