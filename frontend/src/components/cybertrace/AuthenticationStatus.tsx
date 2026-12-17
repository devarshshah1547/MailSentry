import {
  ShieldCheck,
  ShieldAlert,
  CircleCheck,
  CircleHelp,
  CircleX,
  KeyRound,
} from "lucide-react";
import type { AnalysisResult, AuthResult } from "@/types/analysis";
import { Panel, PanelHeader, InfoTip } from "./primitives";

const glossary: Record<string, string> = {
  SPF: "Sender Policy Framework (RFC 7208) — validates whether the sending mail server IP is authorized by the domain's DNS SPF record.",
  DKIM: "DomainKeys Identified Mail (RFC 6376) — cryptographic digital signature verifying email body and header integrity.",
  DMARC:
    "Domain-based Message Authentication (RFC 7489) — policy alignment requiring SPF or DKIM to match the visible RFC 5322 From header.",
};

const rfcLabel: Record<string, string> = {
  SPF: "RFC 7208",
  DKIM: "RFC 6376",
  DMARC: "RFC 7489",
};

const tone: Record<
  AuthResult,
  {
    border: string;
    bg: string;
    text: string;
    badgeBg: string;
    icon: typeof CircleCheck;
    tag: string;
  }
> = {
  PASS: {
    border: "border-severity-low/40 hover:border-severity-low/80",
    bg: "bg-severity-low/[0.06]",
    text: "text-severity-low",
    badgeBg: "bg-severity-low/15 text-severity-low border-severity-low/30",
    icon: CircleCheck,
    tag: "VERIFIED",
  },
  FAIL: {
    border: "border-severity-critical/45 hover:border-severity-critical/85",
    bg: "bg-severity-critical/[0.07]",
    text: "text-severity-critical",
    badgeBg:
      "bg-severity-critical/15 text-severity-critical border-severity-critical/35",
    icon: CircleX,
    tag: "BREACHED / FAILED",
  },
  SOFTFAIL: {
    border: "border-severity-medium/40 hover:border-severity-medium/80",
    bg: "bg-severity-medium/[0.06]",
    text: "text-severity-medium",
    badgeBg:
      "bg-severity-medium/15 text-severity-medium border-severity-medium/30",
    icon: CircleHelp,
    tag: "SOFTFAIL",
  },
  UNKNOWN: {
    border: "border-severity-medium/35 hover:border-severity-medium/70",
    bg: "bg-severity-medium/[0.05]",
    text: "text-severity-medium",
    badgeBg:
      "bg-severity-medium/15 text-severity-medium border-severity-medium/30",
    icon: CircleHelp,
    tag: "NOT EVALUATED",
  },
};

export function AuthenticationStatus({ result }: { result: AnalysisResult }) {
  const passCount = result.authentication.filter(
    (c) => c.result === "PASS",
  ).length;
  const totalCount = result.authentication.length;

  return (
    <Panel className="animate-rise overflow-hidden border border-border/70 shadow-lg">
      <PanelHeader
        title="Cryptographic Authentication Inspection"
        icon={<KeyRound className="size-4 text-cyber-cyan" aria-hidden />}
        hint="Header-derived cryptographic verification status for SPF, DKIM, and DMARC alignment."
        right={
          <span className="flex items-center gap-1.5 rounded-full border border-border/80 bg-black/40 px-3 py-1 font-mono text-[0.62rem] tracking-wider text-muted-foreground uppercase">
            {passCount === totalCount ? (
              <ShieldCheck className="size-3.5 text-severity-low" />
            ) : (
              <ShieldAlert className="size-3.5 text-severity-high" />
            )}
            <span className="text-foreground/90 font-semibold">
              {passCount}/{totalCount}
            </span>{" "}
            ALIGNED
          </span>
        }
      />
      <div className="grid gap-3.5 p-5 md:grid-cols-3">
        {result.authentication.map((check) => {
          const t = tone[check.result];
          const Icon = t.icon;
          return (
            <div
              key={check.mechanism}
              tabIndex={0}
              className={`group relative overflow-hidden rounded-xl border p-4.5 transition-all duration-300 outline-none hover:-translate-y-1 hover:shadow-lg focus-visible:-translate-y-1 ${t.border} ${t.bg}`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-display text-base font-bold tracking-[0.16em] text-foreground">
                    {check.mechanism}
                  </span>
                  <span className="font-mono text-[0.6rem] text-muted-foreground">
                    {rfcLabel[check.mechanism]}
                  </span>
                  <InfoTip
                    label={check.mechanism}
                    text={glossary[check.mechanism] ?? ""}
                  />
                </div>
                <Icon className={`size-5 ${t.text}`} aria-hidden />
              </div>

              <div className="mt-4 flex items-center justify-between">
                <div
                  className={`font-mono text-xl font-bold tracking-wider ${t.text}`}
                >
                  {check.result}
                </div>
                <span
                  className={`inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[0.58rem] font-bold tracking-wider uppercase ${t.badgeBg}`}
                >
                  {t.tag}
                </span>
              </div>

              <p className="mt-3 text-xs leading-relaxed text-muted-foreground border-t border-white/5 pt-2.5">
                {check.explanation}
              </p>
            </div>
          );
        })}
      </div>
    </Panel>
  );
}
