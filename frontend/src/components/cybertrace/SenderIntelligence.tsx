import { AtSign, UserSearch, AlertTriangle, CheckCircle2 } from "lucide-react";
import type { AnalysisResult } from "@/types/analysis";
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

export function SenderIntelligence({ result }: { result: AnalysisResult }) {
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
