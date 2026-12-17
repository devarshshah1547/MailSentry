import { useState, useRef, useCallback, useEffect } from "react";
import {
  AlertTriangle,
  FileCode2,
  Play,
  ChevronDown,
  Check,
  Upload,
  FileText,
  X,
  UploadCloud,
} from "lucide-react";
import { Panel, PanelHeader } from "./primitives";
import { DEMO_EMAILS } from "@/data/mockAnalysis";
import type { DemoScenario } from "@/types/analysis";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

const scenarios: DemoScenario[] = ["legitimate", "phishing", "spoofed"];
const MAX_FILE_SIZE_BYTES = 5_000_000; // 5MB application limit

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

interface LoadedFileInfo {
  name: string;
  size: number;
}

const SAMPLE_EML_FILES = {
  wire_transfer: {
    name: "suspicious_wire_transfer.eml",
    size: 2587,
    content: `Return-Path: <bounce@finance-wire-relay.top>
Received: from mx01.company.example (mx01.company.example [192.0.2.1])
    by mail.company.example with ESMTPS; Mon, 12 Oct 2026 08:30:15 +0000
Received: from relay02.bulletproof-vps.net (relay02.bulletproof-vps.net [103.45.67.89])
    by mx01.company.example with ESMTP; Mon, 12 Oct 2026 08:30:02 +0000
Authentication-Results: mail.company.example;
    spf=fail smtp.mailfrom=finance-wire-relay.top;
    dkim=fail header.d=company.example;
    dmarc=fail policy.dmarc=reject
Message-ID: <wire-urgent-20261012@finance-wire-relay.top>
From: "Robert Vance (CEO)" <ceo@company.example>
Reply-To: executive.assistant@company-finance-wire.top
To: finance-team@company.example
Subject: URGENT: Confidential Wire Transfer Authorization Required Before 12:00 PM
Date: Mon, 12 Oct 2026 08:29:45 +0000
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="----=_Part_849201_572910"

------=_Part_849201_572910
Content-Type: text/plain; charset=UTF-8
Content-Transfer-Encoding: 7bit

Team,

I am currently in an executive board meeting and cannot take phone calls. 

We need to finalize the confidential vendor acquisition payment of $64,800 today. Please review the transaction invoice and confirm your employee credentials to release the funds:

http://secure-login.paypa1.com/finance/wire-approval?session=9f28a1c8

Please treat this as strictly confidential and reply directly to this email once processed.

Best regards,
Robert Vance
Chief Executive Officer
Company Inc.

------=_Part_849201_572910--`,
  },
  internal_update: {
    name: "legitimate_internal_update.eml",
    size: 1110,
    content: `Return-Path: <notifications@company.example>
Received: from mail.company.example (mail.company.example [198.51.100.10])
    by mail.company.example with ESMTPS; Tue, 13 Oct 2026 10:00:00 +0000
Authentication-Results: mail.company.example;
    spf=pass smtp.mailfrom=company.example;
    dkim=pass header.d=company.example;
    dmarc=pass policy.dmarc=reject
Message-ID: <update-20261013-001@company.example>
From: "IT Operations" <notifications@company.example>
Reply-To: notifications@company.example
To: all-staff@company.example
Subject: Scheduled Cloud Infrastructure Maintenance - Saturday 02:00 UTC
Date: Tue, 13 Oct 2026 09:59:45 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8
Content-Transfer-Encoding: 7bit

Hi Team,

Please be aware that routine maintenance on our internal data reporting clusters 
is scheduled for Saturday between 02:00 and 03:30 UTC.

No downtime is expected for email or core communications. No action is required from your side.

If you have any questions, please contact the IT Helpdesk directly via internal Slack.

Thank you,
IT Operations Team
Company Inc.`,
  },
};

export function EmailInput({
  value,
  onChange,
  onAnalyze,
  onLoadDemo,
  error,
  onError,
  loadedDemo,
  onEvidenceSource,
}: {
  value: string;
  onChange: (v: string) => void;
  onAnalyze: () => void;
  onLoadDemo: (s: DemoScenario) => void;
  error: string | null;
  onError?: (err: string | null) => void;
  loadedDemo: DemoScenario | null;
  onEvidenceSource?:
    | ((info: { filename: string; size: number; acquiredAt: string } | null) => void)
    | undefined;
}) {
  const [open, setOpen] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [loadedFile, setLoadedFile] = useState<LoadedFileInfo | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const dragCounter = useRef(0);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Clear loaded file badge if a synthetic demo scenario is loaded
  useEffect(() => {
    if (loadedDemo) {
      setLoadedFile(null);
      setLocalError(null);
    }
  }, [loadedDemo]);

  const reportError = useCallback(
    (msg: string | null) => {
      setLocalError(msg);
      if (onError) {
        onError(msg);
      }
    },
    [onError],
  );

  const processFile = useCallback(
    async (file: File) => {
      // 1. File size check (5MB limit)
      if (file.size > MAX_FILE_SIZE_BYTES) {
        reportError(
          `File size exceeds 5MB limit (${formatBytes(file.size)}). Please select a smaller email file.`,
        );
        return;
      }

      // 2. Extension check
      const ext = file.name.split(".").pop()?.toLowerCase() || "";
      const allowedExtensions = ["eml", "txt", "msg", "mbox", "mail"];
      const isKnownEmailMime =
        file.type.startsWith("text/") ||
        file.type === "message/rfc822" ||
        file.type === "";

      if (
        file.name.includes(".") &&
        !allowedExtensions.includes(ext) &&
        !isKnownEmailMime
      ) {
        reportError(
          `Unsupported file format (${file.name}). Please upload a raw .eml or text email file.`,
        );
        return;
      }

      // 3. Read content as UTF-8 text
      try {
        const text = await file.text();
        if (!text.trim()) {
          reportError(`The file "${file.name}" is empty.`);
          return;
        }

        const acquiredAt = new Date().toISOString();
        setLoadedFile({ name: file.name, size: file.size });
        onEvidenceSource?.({ filename: file.name, size: file.size, acquiredAt });
        reportError(null);
        onChange(text);
      } catch (err) {
        reportError(
          `Failed to read file "${file.name}". Please copy and paste the email text directly.`,
        );
      }
    },
    [onChange, reportError],
  );

  // Drag and drop handlers
  const handleDragEnter = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    dragCounter.current += 1;
    if (e.dataTransfer.items && e.dataTransfer.items.length > 0) {
      setIsDragging(true);
    }
  };

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    dragCounter.current -= 1;
    if (dragCounter.current <= 0) {
      dragCounter.current = 0;
      setIsDragging(false);
    }
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    dragCounter.current = 0;

    const files = e.dataTransfer.files;
    if (files && files.length > 0) {
      const file = files[0];
      if (file) {
        processFile(file);
      }
    }
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (files && files.length > 0) {
      const file = files[0];
      if (file) {
        processFile(file);
      }
    }
    // Reset file input value so re-uploading the same file triggers change
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  const handleClearFile = () => {
    setLoadedFile(null);
    onEvidenceSource?.(null);
    onChange("");
    reportError(null);
  };

  const loadSampleEml = (key: "wire_transfer" | "internal_update") => {
    const sample = SAMPLE_EML_FILES[key];
    const acquiredAt = new Date().toISOString();
    setLoadedFile({ name: sample.name, size: sample.size });
    onEvidenceSource?.({ filename: sample.name, size: sample.size, acquiredAt });
    onChange(sample.content);
    reportError(null);
  };

  const displayError = error || localError;

  return (
    <Panel
      tilt
      className="overflow-hidden border border-cyber-cyan/20 shadow-[0_12px_40px_-20px_oklch(0.82_0.14_197_/_25%)]"
      id="investigation"
    >
      <PanelHeader
        title="Raw Email / Forensic Ingestion Console"
        icon={<FileCode2 className="size-4 text-cyber-cyan" aria-hidden />}
        right={
          <div className="flex items-center gap-3">
            {loadedFile ? (
              <span className="flex items-center gap-1.5 rounded-full border border-cyber-cyan/40 bg-cyber-cyan/10 px-2.5 py-0.5 font-mono text-[0.62rem] tracking-wider text-cyber-cyan uppercase">
                <FileText className="size-3" aria-hidden />
                {loadedFile.name} ({formatBytes(loadedFile.size)})
              </span>
            ) : null}
            <span className="font-mono text-[0.62rem] tracking-[0.16em] text-muted-foreground uppercase">
              {value.trim() ? `${value.trim().length} chars` : "awaiting input"}
            </span>
            {value.trim() ? (
              <button
                type="button"
                onClick={handleClearFile}
                className="inline-flex items-center gap-1 rounded border border-white/10 px-2 py-0.5 font-mono text-[0.6rem] text-muted-foreground hover:border-severity-critical/40 hover:bg-severity-critical/10 hover:text-severity-critical transition-colors"
                title="Clear input"
              >
                <X className="size-2.5" aria-hidden />
                <span>Reset</span>
              </button>
            ) : null}
          </div>
        }
      />

      <div
        className="relative p-5"
        onDragEnter={handleDragEnter}
        onDragLeave={handleDragLeave}
        onDragOver={handleDragOver}
        onDrop={handleDrop}
      >
        {/* Hidden file input for file picker button */}
        <input
          ref={fileInputRef}
          type="file"
          accept=".eml,.txt,.msg,.mbox,.mail,message/rfc822,text/plain"
          onChange={handleFileInputChange}
          className="hidden"
          aria-label="Upload raw .eml file"
        />

        {/* Drag-and-drop active visual overlay */}
        {isDragging ? (
          <div className="absolute inset-5 z-20 flex flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed border-cyber-cyan bg-cyber-dark/95 backdrop-blur-md shadow-[0_0_35px_-5px_var(--cyber-cyan)] transition-all">
            <UploadCloud
              className="size-10 text-cyber-cyan animate-pulse"
              aria-hidden
            />
            <p className="font-mono text-sm font-semibold tracking-wide text-cyber-cyan">
              DROP .EML OR RAW EMAIL FILE HERE
            </p>
            <p className="text-xs text-muted-foreground">
              Maximum file size 5MB • RFC 822 format parsed client-side
            </p>
          </div>
        ) : null}

        <label htmlFor="raw-email" className="sr-only">
          Raw email content and headers
        </label>

        {/* Textarea container with cyber corner accents */}
        <div className="relative group">
          <div className="pointer-events-none absolute left-2 top-2 h-2.5 w-2.5 border-l-2 border-t-2 border-cyber-cyan/40 group-focus-within:border-cyber-cyan" />
          <div className="pointer-events-none absolute right-2 top-2 h-2.5 w-2.5 border-r-2 border-t-2 border-cyber-cyan/40 group-focus-within:border-cyber-cyan" />
          <div className="pointer-events-none absolute left-2 bottom-2 h-2.5 w-2.5 border-l-2 border-b-2 border-cyber-cyan/40 group-focus-within:border-cyber-cyan" />
          <div className="pointer-events-none absolute right-2 bottom-2 h-2.5 w-2.5 border-r-2 border-b-2 border-cyber-cyan/40 group-focus-within:border-cyber-cyan" />

          <textarea
            id="raw-email"
            value={value}
            spellCheck={false}
            onChange={(e) => {
              onChange(e.target.value);
              if (loadedFile && !e.target.value.trim()) {
                setLoadedFile(null);
              }
              if (displayError) {
                reportError(null);
              }
            }}
            placeholder="Paste raw email content and RFC 822 headers, or drag & drop a .eml file here…"
            aria-invalid={Boolean(displayError)}
            aria-describedby={displayError ? "email-error" : undefined}
            className="h-64 w-full resize-y rounded-xl border border-border/80 bg-black/40 p-4 font-mono text-[0.8rem] leading-relaxed text-foreground/90 placeholder:text-muted-foreground/60 focus:border-cyber-cyan/60 focus:bg-black/55 focus:shadow-[0_0_20px_-4px_oklch(0.82_0.14_197_/_25%)] focus:outline-none transition-all"
          />
        </div>

        {displayError ? (
          <div
            id="email-error"
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-lg border border-severity-high/40 bg-severity-high/10 px-3.5 py-2.5 text-sm text-severity-high"
          >
            <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden />
            <span>{displayError}</span>
          </div>
        ) : null}

        {/* Active file indicator badge */}
        {loadedFile && !displayError ? (
          <div className="mt-3 flex items-center justify-between gap-3 rounded-lg border border-cyber-cyan/40 bg-cyber-cyan/10 px-3.5 py-2 text-xs text-cyber-cyan">
            <div className="flex items-center gap-2 min-w-0">
              <FileText className="size-4 shrink-0" aria-hidden />
              <span className="font-mono font-medium truncate">
                {loadedFile.name}
              </span>
              <span className="text-muted-foreground">
                ({formatBytes(loadedFile.size)})
              </span>
              <span className="rounded bg-cyber-cyan/20 px-2 py-0.5 text-[0.65rem] font-bold tracking-wider uppercase text-cyber-cyan">
                Raw EML Ingested
              </span>
            </div>
            <button
              type="button"
              onClick={handleClearFile}
              className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs text-muted-foreground hover:bg-white/10 hover:text-foreground transition-colors"
              title="Remove file"
            >
              <X className="size-3.5" aria-hidden />
              <span>Clear</span>
            </button>
          </div>
        ) : null}

        {/* Quick test sample pills */}
        <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-border/40 pt-3 text-xs">
          <span className="font-mono text-[0.6rem] tracking-wider text-muted-foreground uppercase">
            Quick .EML Samples:
          </span>
          <button
            type="button"
            onClick={() => loadSampleEml("wire_transfer")}
            className="inline-flex items-center gap-1.5 rounded-full border border-severity-high/35 bg-severity-high/10 px-2.5 py-1 font-mono text-[0.65rem] text-severity-high hover:bg-severity-high/20 hover:border-severity-high/60 transition-colors"
            title="Load suspicious wire transfer (.eml)"
          >
            <span className="size-1.5 rounded-full bg-severity-high animate-pulse" />
            ⚡ Wire Fraud (.eml)
          </button>
          <button
            type="button"
            onClick={() => loadSampleEml("internal_update")}
            className="inline-flex items-center gap-1.5 rounded-full border border-severity-low/35 bg-severity-low/10 px-2.5 py-1 font-mono text-[0.65rem] text-severity-low hover:bg-severity-low/20 hover:border-severity-low/60 transition-colors"
            title="Load legitimate maintenance memo (.eml)"
          >
            <span className="size-1.5 rounded-full bg-severity-low" />⚡ Clean
            Memo (.eml)
          </button>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={onAnalyze}
            className="group inline-flex items-center gap-2.5 rounded-lg border border-cyber-cyan/60 bg-gradient-to-r from-cyber-cyan/20 via-cyber-blue/15 to-cyber-violet/20 px-6 py-2.5 text-sm font-semibold tracking-wide text-cyber-cyan shadow-[0_0_20px_-6px_oklch(0.82_0.14_197_/_35%)] transition-all hover:-translate-y-0.5 hover:border-cyber-cyan hover:shadow-[0_0_30px_-4px_oklch(0.82_0.14_197_/_60%)] active:translate-y-0"
          >
            <span className="size-2 rounded-full bg-cyber-cyan group-hover:animate-ping" />
            <Play className="size-4" aria-hidden />
            Analyze Email
          </button>

          {/* Upload .eml File button */}
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-2 rounded-lg border border-border/80 bg-white/[0.04] px-4 py-2.5 text-sm text-foreground/85 transition-all hover:border-cyber-cyan/50 hover:bg-cyber-cyan/10 hover:text-cyber-cyan"
            title="Ingest .eml or text email file from your computer"
          >
            <Upload className="size-4 text-cyber-cyan" aria-hidden />
            Upload .eml
          </button>

          <DropdownMenu open={open} onOpenChange={setOpen}>
            <DropdownMenuTrigger className="inline-flex items-center gap-2 rounded-lg border border-border/80 bg-white/[0.04] px-4 py-2.5 text-sm text-foreground/85 transition-all hover:border-cyber-violet/50 hover:bg-cyber-violet/10 hover:text-foreground">
              Load Demo
              <ChevronDown className="size-4" aria-hidden />
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" className="w-72">
              <DropdownMenuLabel className="font-mono text-[0.6rem] tracking-[0.18em] uppercase">
                Synthetic scenarios
              </DropdownMenuLabel>
              {scenarios.map((s) => (
                <DropdownMenuItem
                  key={s}
                  onSelect={() => {
                    setLoadedFile(null);
                    onLoadDemo(s);
                  }}
                  className="flex-col items-start gap-0.5 py-2 cursor-pointer"
                >
                  <span className="flex w-full items-center justify-between gap-2 text-sm">
                    {DEMO_EMAILS[s].label}
                    {loadedDemo === s ? (
                      <Check className="size-3.5 text-cyber-cyan" aria-hidden />
                    ) : null}
                  </span>
                  <span className="text-xs text-muted-foreground">
                    {DEMO_EMAILS[s].description}
                  </span>
                </DropdownMenuItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>

          <p className="ml-auto max-w-xs text-right text-xs text-muted-foreground">
            Supports drag & drop (.eml, .txt). Client-side parsing ensures
            strict confidentiality.
          </p>
        </div>
      </div>
    </Panel>
  );
}
