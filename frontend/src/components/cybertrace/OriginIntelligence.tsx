import { useState } from "react";
import {
  Globe2,
  MapPin,
  Copy,
  Check,
  Radio,
  Building2,
  Compass,
} from "lucide-react";
import type { AnalysisResult } from "@/types/analysis";
import { Panel, PanelHeader, InfoTip } from "./primitives";

function GlobeViz({ lat, lon }: { lat: number; lon: number }) {
  // Simple orthographic-ish projection for a decorative marker.
  const x = 70 + (lon / 180) * 52;
  const y = 70 - (lat / 90) * 52;

  return (
    <div className="relative flex flex-col items-center justify-center p-3">
      <span
        className="absolute size-36 rounded-full bg-cyber-cyan/15 blur-3xl"
        aria-hidden
      />

      {/* Stylized radar wireframe */}
      <div className="relative grid place-items-center">
        <svg
          viewBox="0 0 140 140"
          className="relative size-44"
          role="img"
          aria-label="Approximate origin marker on a stylised globe"
        >
          <defs>
            <radialGradient id="globe-bg" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="oklch(0.25 0.05 250 / 80%)" />
              <stop offset="100%" stopColor="oklch(0.16 0.02 258 / 95%)" />
            </radialGradient>
          </defs>
          <circle
            cx="70"
            cy="70"
            r="56"
            fill="url(#globe-bg)"
            stroke="var(--cyber-cyan)"
            strokeOpacity="0.4"
            strokeWidth="1.5"
          />
          {[20, 36, 48].map((r) => (
            <ellipse
              key={r}
              cx="70"
              cy="70"
              rx={r}
              ry="56"
              fill="none"
              stroke="var(--cyber-cyan)"
              strokeOpacity="0.18"
            />
          ))}
          {[-36, -18, 0, 18, 36].map((dy) => (
            <line
              key={dy}
              x1="14"
              y1={70 + dy}
              x2="126"
              y2={70 + dy}
              stroke="var(--cyber-cyan)"
              strokeOpacity="0.15"
            />
          ))}
          {/* Target marker reticle */}
          <circle
            cx={x}
            cy={y}
            r="14"
            fill="none"
            stroke="var(--severity-high)"
            strokeOpacity="0.3"
            strokeDasharray="3 3"
          />
          <circle
            cx={x}
            cy={y}
            r="8"
            fill="var(--severity-high)"
            fillOpacity="0.22"
            className="animate-pulse"
          />
          <circle
            cx={x}
            cy={y}
            r="3.2"
            fill="var(--severity-high)"
            style={{ filter: "drop-shadow(0 0 8px var(--severity-high))" }}
          />
          {/* Crosshair indicator */}
          <line
            x1={x - 6}
            y1={y}
            x2={x + 6}
            y2={y}
            stroke="var(--severity-high)"
            strokeWidth="1"
          />
          <line
            x1={x}
            y1={y - 6}
            x2={x}
            y2={y + 6}
            stroke="var(--severity-high)"
            strokeWidth="1"
          />
        </svg>
      </div>

      {/* Telemetry coordinates readout */}
      <div className="mt-2 flex items-center gap-3 rounded-md border border-white/10 bg-black/40 px-3 py-1 font-mono text-[0.6rem] text-muted-foreground">
        <span className="flex items-center gap-1 text-cyber-cyan">
          <Compass className="size-3" />
          {lat.toFixed(4)}°N, {lon.toFixed(4)}°E
        </span>
        <span className="text-white/20">|</span>
        <span>RADAR ACTIVE</span>
      </div>
    </div>
  );
}

export function OriginIntelligence({ result }: { result: AnalysisResult }) {
  const g = result.geolocation;
  const [copied, setCopied] = useState(false);

  const copyIp = () => {
    navigator.clipboard?.writeText(result.ips.origin_ip);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <Panel
      tilt
      className="animate-rise overflow-hidden border border-border/70 shadow-lg"
    >
      <PanelHeader
        title="Origin Intelligence & Geolocation Telemetry"
        icon={<Globe2 className="size-4 text-cyber-cyan" aria-hidden />}
        right={
          <span className="flex items-center gap-1.5 rounded-md border border-cyber-violet/40 bg-cyber-violet/10 px-2.5 py-1 font-mono text-[0.58rem] tracking-[0.14em] text-cyber-violet uppercase">
            <Radio className="size-3 animate-pulse" />
            Infrastructure Trace
          </span>
        }
      />
      <div className="grid gap-6 p-5 lg:grid-cols-[1fr_auto] lg:items-center">
        <div className="grid gap-3.5 sm:grid-cols-2">
          {/* Origin IP card with copy button */}
          <div className="sm:col-span-2 flex items-center justify-between rounded-xl border border-cyber-cyan/30 bg-cyber-cyan/[0.05] p-3.5">
            <div>
              <div className="flex items-center gap-1.5 font-mono text-[0.62rem] tracking-[0.18em] text-cyber-cyan uppercase font-semibold">
                Origin IP (Ingress Hop)
                <InfoTip
                  label="Origin IP"
                  text="The earliest externally observed IP address in the relay chain — the closest available proxy for where the message entered public infrastructure."
                />
              </div>
              <div className="mt-1 font-mono text-base font-bold text-cyber-cyan">
                {result.ips.origin_ip}
              </div>
            </div>
            <button
              type="button"
              onClick={copyIp}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyber-cyan/40 bg-black/40 px-3 py-1.5 font-mono text-xs text-cyber-cyan hover:bg-cyber-cyan/20 transition-colors"
              title="Copy IP Address"
            >
              {copied ? (
                <>
                  <Check className="size-3.5 text-severity-low" />
                  <span className="text-severity-low">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="size-3.5" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>

          <div className="rounded-xl border border-border/60 bg-black/25 p-3.5">
            <div className="flex items-center gap-1.5 font-mono text-[0.6rem] tracking-wider text-muted-foreground uppercase">
              <MapPin className="size-3 text-cyber-cyan" /> Country & Region
            </div>
            <div className="mt-1 font-medium text-foreground/95">
              {g.country}
              {g.region ? `, ${g.region}` : ""}
            </div>
            <div className="text-xs text-muted-foreground">
              {g.city || "City unavailable"}
            </div>
          </div>

          <div className="rounded-xl border border-border/60 bg-black/25 p-3.5">
            <div className="flex items-center gap-1.5 font-mono text-[0.6rem] tracking-wider text-muted-foreground uppercase">
              <Building2 className="size-3 text-cyber-cyan" /> ISP / ASN Carrier
            </div>
            <div
              className="mt-1 font-mono text-sm font-semibold text-foreground/95 truncate"
              title={g.organization}
            >
              {g.organization}
            </div>
            <div className="text-xs text-muted-foreground">
              Autonomous System Transit
            </div>
          </div>

          <div className="sm:col-span-2 rounded-xl border border-border/60 bg-black/25 p-3.5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-1.5 font-mono text-[0.62rem] tracking-[0.18em] text-muted-foreground uppercase">
                Attribution Confidence
                <InfoTip
                  label="Attribution Confidence"
                  text="Strength of evidence linking this message to the identified infrastructure. Geolocation is approximate and derived from BGP routing records."
                />
              </div>
              <span className="font-mono text-sm font-bold text-cyber-cyan tabular-nums">
                {result.confidence}%
              </span>
            </div>
            <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-white/8">
              <div
                className="h-full rounded-full bg-gradient-to-r from-cyber-cyan via-cyber-blue to-cyber-violet transition-[width] duration-700"
                style={{ width: `${result.confidence}%` }}
              />
            </div>
          </div>
        </div>

        <GlobeViz lat={g.latitude} lon={g.longitude} />
      </div>
      <p className="flex items-start gap-2 border-t border-border/70 px-5 py-3 text-xs text-muted-foreground">
        <MapPin
          className="mt-0.5 size-3.5 shrink-0 text-cyber-cyan"
          aria-hidden
        />
        Indicates probable originating infrastructure only. This is not a
        determination of the sender&apos;s physical location.
      </p>
    </Panel>
  );
}
