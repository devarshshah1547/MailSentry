import { Shield, Sparkles, Terminal } from "lucide-react";
import { StatusDot } from "./primitives";

const links = [
  { label: "Console", href: "#investigation" },
  { label: "Threat Engine", href: "#engine" },
  { label: "SOC Forensics", href: "#forensics" },
];

export function TopNav({ active = "Console" }: { active?: string }) {
  return (
    <header className="sticky top-0 z-30 border-b border-border/80 bg-background/80 backdrop-blur-2xl transition-all">
      <div className="mx-auto flex h-16 max-w-[1600px] items-center justify-between gap-4 px-4 sm:px-6">
        {/* Brand identity */}
        <div className="flex items-center gap-3.5">
          <div className="relative grid size-10 place-items-center rounded-xl border border-cyber-cyan/40 bg-gradient-to-br from-cyber-cyan/20 to-cyber-blue/10 text-cyber-cyan shadow-[0_0_24px_-4px_var(--cyber-cyan)] transition-transform hover:scale-105">
            <Shield className="size-5" aria-hidden />
            <span className="absolute -top-1 -right-1 size-2.5 rounded-full bg-cyber-cyan animate-pulse shadow-[0_0_8px_var(--cyber-cyan)]" />
          </div>
          <div className="leading-tight">
            <div className="flex items-center gap-2">
              <span className="font-display text-lg font-bold tracking-[0.22em] text-foreground text-glow-cyan">
                MAILSENTRY
              </span>
              <span className="hidden sm:inline-flex items-center rounded-full border border-cyber-cyan/30 bg-cyber-cyan/10 px-2 py-0.5 font-mono text-[0.6rem] font-semibold text-cyber-cyan tracking-wider">
                PRO
              </span>
            </div>
            <div className="font-mono text-[0.6rem] tracking-[0.18em] text-muted-foreground uppercase">
              Forensic Email Threat Intelligence
            </div>
          </div>
        </div>

        {/* Navigation links */}
        <nav
          aria-label="Primary"
          className="hidden items-center gap-1.5 md:flex"
        >
          {links.map((l) => (
            <a
              key={l.label}
              href={l.href}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-medium font-mono tracking-wider transition-all ${
                l.label === active
                  ? "border border-cyber-cyan/40 bg-cyber-cyan/15 text-cyber-cyan shadow-[0_0_15px_-4px_var(--cyber-cyan)]"
                  : "text-muted-foreground hover:bg-white/[0.04] hover:text-foreground"
              }`}
            >
              {l.label}
            </a>
          ))}
        </nav>

        {/* Right status badges */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 rounded-lg border border-border/80 bg-white/[0.02] px-3 py-1.5 shadow-sm">
            <span className="font-mono text-[0.6rem] tracking-[0.16em] text-muted-foreground uppercase hidden sm:inline">
              Engine Status
            </span>
            <StatusDot tone="green" />
            <span className="font-mono text-[0.65rem] font-semibold tracking-[0.16em] text-severity-low animate-pulse">
              ONLINE
            </span>
          </div>

          <div className="hidden lg:flex items-center gap-1.5 rounded-lg border border-border/80 bg-white/[0.02] px-3 py-1.5 font-mono text-[0.62rem] text-muted-foreground">
            <Terminal className="size-3 text-cyber-cyan" />
            <span>FastAPI:8000</span>
          </div>
        </div>
      </div>
    </header>
  );
}
