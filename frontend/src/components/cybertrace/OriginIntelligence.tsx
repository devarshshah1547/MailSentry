import { useState } from "react";
import {
  Globe2,
  MapPin,
  Copy,
  Check,
  Radio,
  Building2,
  Compass,
  Server,
  ShieldAlert,
  ExternalLink,
  Info,
} from "lucide-react";
import type { AnalysisResult } from "@/types/analysis";
import { Panel, PanelHeader, InfoTip } from "./primitives";

function GlobeViz({
  lat,
  lon,
  hasValidCoords,
}: {
  lat: number;
  lon: number;
  hasValidCoords: boolean;
}) {
  // Simple orthographic-ish projection for the decorative radar marker.
  const x = hasValidCoords ? 70 + (lon / 180) * 52 : 70;
  const y = hasValidCoords ? 70 - (lat / 90) * 52 : 70;
  // Equirectangular projection for map grid (240x120)
  const mapX = ((lon + 180) / 360) * 240;
  const mapY = ((90 - lat) / 180) * 120;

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
          aria-label={
            hasValidCoords
              ? "Approximate origin marker on a stylised globe"
              : "Origin coordinates unavailable"
          }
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
          {hasValidCoords ? (
            <>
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
            </>
          ) : null}
        </svg>
      </div>

      {/* Telemetry coordinates readout */}
      <div className="mt-2 flex items-center gap-3 rounded-md border border-white/10 bg-black/40 px-3 py-1 font-mono text-[0.6rem] text-muted-foreground">
        <span className="flex items-center gap-1 text-cyber-cyan">
          <Compass className="size-3" />
          {hasValidCoords
            ? `${lat.toFixed(4)}°, ${lon.toFixed(4)}°`
            : "Coordinates Unavailable"}
        </span>
        <span className="text-white/20">|</span>
        <span>{hasValidCoords ? "GEO PIN ACTIVE" : "NO GEO PIN"}</span>
      </div>

      {/* Equirectangular world-grid coordinate plot when real coordinates exist */}
      {hasValidCoords ? (
        <div className="mt-3 w-full max-w-[240px] rounded-lg border border-border/60 bg-black/45 p-2">
          <svg
            viewBox="0 0 240 120"
            className="h-24 w-full"
            role="img"
            aria-label="Equirectangular latitude and longitude plot"
          >
            {[30, 60, 90].map((gy) => (
              <line
                key={`lat-${gy}`}
                x1="0"
                y1={gy}
                x2="240"
                y2={gy}
                stroke="var(--cyber-cyan)"
                strokeOpacity={gy === 60 ? "0.28" : "0.12"}
                strokeDasharray={gy === 60 ? undefined : "2 3"}
              />
            ))}
            {[60, 120, 180].map((gx) => (
              <line
                key={`lon-${gx}`}
                x1={gx}
                y1="0"
                x2={gx}
                y2="120"
                stroke="var(--cyber-cyan)"
                strokeOpacity={gx === 120 ? "0.28" : "0.12"}
                strokeDasharray={gx === 120 ? undefined : "2 3"}
              />
            ))}
            <circle
              cx={mapX}
              cy={mapY}
              r="7"
              fill="var(--severity-high)"
              fillOpacity="0.22"
            />
            <circle cx={mapX} cy={mapY} r="3" fill="var(--severity-high)" />
          </svg>
          <a
            href={`https://www.openstreetmap.org/?mlat=${lat.toFixed(4)}&mlon=${lon.toFixed(4)}#map=6/${lat.toFixed(4)}/${lon.toFixed(4)}`}
            target="_blank"
            rel="noopener noreferrer"
            className="mt-1.5 flex items-center justify-center gap-1 font-mono text-[0.58rem] text-cyber-cyan hover:underline"
          >
            <span>Open Approximate Area in Map</span>
            <ExternalLink className="size-2.5" />
          </a>
        </div>
      ) : null}
    </div>
  );
}

function InfraFlagBadge({
  label,
  value,
}: {
  label: string;
  value: boolean | null | undefined;
}) {
  const tone =
    value === true
      ? "border-severity-high/45 bg-severity-high/15 text-severity-high"
      : value === false
        ? "border-severity-low/35 bg-severity-low/10 text-severity-low"
        : "border-border/70 bg-white/5 text-muted-foreground";
  const statusText =
    value === true ? "Detected" : value === false ? "Not Detected" : "Unverified";

  return (
    <div
      className={`flex items-center justify-between gap-2 rounded-lg border px-3 py-2 font-mono text-[0.65rem] ${tone}`}
    >
      <span className="uppercase tracking-wider">{label}</span>
      <span className="font-bold uppercase">{statusText}</span>
    </div>
  );
}

export function OriginIntelligence({ result }: { result: AnalysisResult }) {
  const g = result.geolocation;
  const [copied, setCopied] = useState(false);

  const hasValidCoords =
    g.intel_status !== "internal" &&
    g.intel_status !== "unavailable" &&
    (g.latitude !== 0 || g.longitude !== 0);

  const ipClassLabel = (g.ip_classification || "unknown")
    .replace("_", " ")
    .toUpperCase();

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
            {g.intel_source ? `Source: ${g.intel_source}` : "Infrastructure Trace"}
          </span>
        }
      />
      <div className="grid gap-6 p-5 lg:grid-cols-[1fr_auto] lg:items-center">
        <div className="grid gap-3.5 sm:grid-cols-2">
          {/* Origin IP card with classification badge and copy button */}
          <div className="sm:col-span-2 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-cyber-cyan/30 bg-cyber-cyan/[0.05] p-3.5">
            <div>
              <div className="flex flex-wrap items-center gap-2 font-mono text-[0.62rem] tracking-[0.18em] text-cyber-cyan uppercase font-semibold">
                <span>Origin IP (Trusted Boundary Ingress)</span>
                <InfoTip
                  label="Origin IP"
                  text="The earliest reliable external public IP entering the trusted mail-server boundary. Private, loopback, and reserved ranges are excluded from public geolocation."
                />
                <span className="rounded border border-cyber-cyan/40 bg-black/40 px-2 py-0.5 text-[0.56rem]">
                  {ipClassLabel}
                </span>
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
              {g.region && g.region !== g.country ? `, ${g.region}` : ""}
            </div>
            <div className="text-xs text-muted-foreground">
              {g.city || "City unavailable"}
            </div>
          </div>

          <div className="rounded-xl border border-border/60 bg-black/25 p-3.5">
            <div className="flex items-center gap-1.5 font-mono text-[0.6rem] tracking-wider text-muted-foreground uppercase">
              <Building2 className="size-3 text-cyber-cyan" /> ISP & ASN
            </div>
            <div
              className="mt-1 font-mono text-sm font-semibold text-foreground/95 truncate"
              title={g.isp || g.organization}
            >
              {g.isp || g.organization}
            </div>
            <div className="text-xs text-muted-foreground font-mono truncate">
              ASN: {g.asn || "Unavailable"}
            </div>
          </div>

          <div className="rounded-xl border border-border/60 bg-black/25 p-3.5">
            <div className="flex items-center gap-1.5 font-mono text-[0.6rem] tracking-wider text-muted-foreground uppercase">
              <Server className="size-3 text-cyber-cyan" /> Network Organisation
            </div>
            <div
              className="mt-1 font-mono text-xs font-semibold text-foreground/95 truncate"
              title={g.network_org || g.organization}
            >
              {g.network_org || g.organization}
            </div>
            <div
              className="mt-0.5 text-xs text-muted-foreground truncate"
              title={g.hosting_provider || undefined}
            >
              Hosting: {g.hosting_provider || "Unavailable"}
            </div>
          </div>

          <div className="rounded-xl border border-border/60 bg-black/25 p-3.5 space-y-1.5">
            <div className="flex items-center gap-1.5 font-mono text-[0.6rem] tracking-wider text-muted-foreground uppercase">
              <ShieldAlert className="size-3 text-cyber-cyan" /> Infrastructure Signals
            </div>
            <InfraFlagBadge label="VPN / Proxy" value={g.is_vpn_or_proxy} />
            <InfraFlagBadge label="Hosting / VPS" value={g.is_hosting} />
            <InfraFlagBadge label="Tor Exit" value={g.is_tor} />
          </div>

          {g.origin_notes ? (
            <div className="sm:col-span-2 flex items-start gap-2 rounded-xl border border-border/60 bg-black/25 p-3.5 text-xs text-muted-foreground">
              <Info className="mt-0.5 size-3.5 shrink-0 text-cyber-cyan" />
              <span>{g.origin_notes}</span>
            </div>
          ) : null}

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

        <GlobeViz
          lat={g.latitude}
          lon={g.longitude}
          hasValidCoords={hasValidCoords}
        />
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
