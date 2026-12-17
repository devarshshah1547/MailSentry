# MailSentry

**AI-Assisted Email Threat Detection, Geolocation & Forensic Intelligence Platform** *(Hack-A-Throne 2027 Prototype)*

MailSentry inspects raw RFC 822 / `.eml` email payloads, audits cryptographic authentication (`SPF`, `DKIM`, `DMARC`), traces SMTP `Received` hops across trusted mail-server boundaries, resolves real IP and domain intelligence, detects Business Email Compromise (BEC) and social engineering tactics, preserves SHA-256 chain-of-custody evidence into downloadable PDF reports, and correlates coordinated phishing campaigns across analyzed emails.

> **Transparency Note:** Detection and risk scoring use deterministic, explainable header/content heuristics combined with verifiable external DNS/RDAP/IP lookups—never fabricated intelligence or unsubstantiated ML claims.

---

## Project Architecture

```text
Browser UI (React 19 + TanStack Start + Vite 8 + Tailwind v4)
   │  Dashboard.tsx -> analyze-email.ts -> HTTP JSON / PDF Blob
   ▼
FastAPI Backend (backend/main.py, default http://127.0.0.1:8000)
   ├─ GET    /health                 -> Service health check
   ├─ GET    /demo-emails            -> Built-in legitimate / spoofed / phishing samples
   ├─ POST   /analyze-email          -> Full forensic pipeline + SQLite campaign recording
   ├─ POST   /verify-evidence        -> SHA-256 hash calculation & integrity verification
   ├─ POST   /report/pdf             -> Multi-page PDF forensic report download
   ├─ POST   /domain-intel           -> Live DNS (DoH), RDAP age/WHOIS, lookalike audit
   ├─ POST   /campaigns/correlate    -> Relationship correlation & graph generation
   ├─ GET    /campaigns/history      -> Stored email metadata summaries
   └─ DELETE /campaigns/history      -> Clear local SQLite campaign history
```

### Key Modules

| Layer | File | Responsibility |
|---|---|---|
| **Backend API** | `backend/main.py` | FastAPI endpoints, CORS, 5 MB limit (`413`), sanitized `500` handling, pipeline orchestration |
| **Contracts** | `backend/models.py` | Strict Pydantic v2 request/response schemas |
| **Parser** | `backend/parser.py` | RFC 822 / MIME parsing, `From`/`Reply-To`/`Return-Path`/`To`/`Subject`, URLs, IPv4/IPv6 & `X-Originating-IP` |
| **Core Analyzer** | `backend/analyzer.py` | Identity audit, SPF/DKIM/DMARC parsing, trusted-boundary relay tracing, scoring (`0–100`), summaries |
| **Phase 1: IP Intel** | `backend/ip_intel.py` | IPv4/IPv6 classification, private/reserved/bogon exclusion, `ip-api.com` / `ipinfo.io` lookup + TTL cache |
| **Phase 2: BEC Engine** | `backend/bec_detector.py` | Contextual BEC & social-engineering rules (wire, invoice, bank redirect, bypass/secrecy, gift cards, authority) |
| **Phase 3: PDF & Evidence** | `backend/report_pdf.py` | SHA-256 digesting, deterministic `MS-*` Report IDs, zero-dependency multi-page PDF 1.4 generator |
| **Phase 4: Domain Intel** | `backend/domain_intel.py` | DNS-over-HTTPS (`A`, `MX`, `SPF`, `DMARC`), RDAP registration/age, VirusTotal (optional), lookalike/typosquatting |
| **Phase 5: Campaigns** | `backend/campaign_store.py` | SQLite persistence (`mailsentry_campaigns.db`), strong-vs-weak correlation, `Sender → Domain → IP → Related Emails` graph |
| **Frontend Dashboard** | `frontend/src/components/cybertrace/` | `Dashboard.tsx`, `EmailInput.tsx`, `ThreatOverview.tsx`, `SenderIntelligence.tsx`, `OriginIntelligence.tsx`, `RelayPath.tsx`, `ThreatFindings.tsx`, `ForensicAssessment.tsx`, `CampaignCorrelation.tsx` |

---

## Project Step & Phase Tracker

| Stage | Milestone | Status | Key Deliverables |
|---|---|---|---|
| **Baseline** | Core Analyzer, Parser & CyberTrace UI | Completed | FastAPI `/analyze-email`, MIME parser, additive 0–100 scoring, React/TanStack dashboard |
| **Audit & Hardening** | Engineering Audit, Sanitized 500s & `.eml` Ingestion | Completed | `docs/ENGINEERING_AUDIT.md`, `test_phase19_error_handling.py`, `test_phase20_eml_ingestion.py`, drag-and-drop `.eml` |
| **Repo Cleanup** | Nested Duplicate Removal & Git Sync | Completed | Removed redundant nested `MailSentry/` clone, verified `origin/main` sync |
| **Phase 1** | Real IP Geolocation & Infrastructure Intelligence | Completed | `ip_intel.py`, trusted-boundary `Received` analysis, private/reserved IP exclusion, VPN/proxy/hosting/Tor badges, coordinate map |
| **Phase 2** | Advanced BEC & Social Engineering Detection | Completed | `bec_detector.py`, explainable `+pts` score impacts & evidence chips, false-positive protection for benign words |
| **Phase 3** | Forensic PDF Report & Evidence Preservation | Completed | `report_pdf.py`, client/server SHA-256 preservation, `/verify-evidence`, `/report/pdf`, **Download Forensic Report** UI |
| **Phase 4** | Domain Intelligence & Reputation Analysis | Completed | `domain_intel.py`, live DoH DNS & RDAP age/registrar, homoglyph/edit-distance/brand-combo lookalike detection, `/domain-intel` |
| **Phase 5** | Phishing Campaign Detection & Relationship Graph | Completed | `campaign_store.py`, SQLite metadata store, strong-vs-weak correlation, `Sender → Domain → IP → Related Emails` UI & inspector |

---

## Quick Start & Setup

### Prerequisites
- Python 3.14+ (`backend/.venv` already configured in this workspace)
- Node.js 20+ and `npm`

### 1. Start the Backend
```powershell
cd d:\P7\MailSentry\backend
.\.venv\Scripts\activate
python -m uvicorn main:app --reload --host 127.0.0.1 --port 8000
```
- API root: `http://127.0.0.1:8000`
- Swagger UI: `http://127.0.0.1:8000/docs`
- Health check: `http://127.0.0.1:8000/health`

### 2. Start the Frontend
```powershell
cd d:\P7\MailSentry\frontend
npm install
npm run dev
```
- App URL: `http://localhost:5173` (connects to `VITE_API_URL` or `http://127.0.0.1:8000` by default).

### 3. Optional Backend Environment Variables (`backend/.env`)
Copy [backend/.env.example](file:///d:/P7/MailSentry/backend/.env.example) to `backend/.env` to customize:
- `CORS_ORIGINS` (default `http://localhost:5173,http://127.0.0.1:5173`)
- `IP_INTEL_PROVIDER` (`ip-api` free HTTP 45 req/min default, or `ipinfo` with `IPINFO_TOKEN`)
- `IP_INTEL_ENABLED`, `IP_INTEL_TIMEOUT_SECONDS`, `IP_INTEL_CACHE_TTL_SECONDS`
- `DOMAIN_INTEL_ENABLED`, `DOMAIN_INTEL_TIMEOUT_SECONDS`, `DOMAIN_INTEL_CACHE_TTL_SECONDS`
- `VIRUSTOTAL_API_KEY` (optional, never exposed to frontend)
- `MAILSENTRY_DB_PATH` (optional custom path for SQLite campaign store)

---

## Verification & Testing

### Backend Test Suite (`pytest`)
```powershell
cd d:\P7\MailSentry\backend
.\.venv\Scripts\python.exe -m pytest -v
```
- **Latest verified result**: **43 passed** (`test_phase1_ip_intel.py`, `test_phase2_bec.py`, `test_phase3_report_evidence.py`, `test_phase4_domain_intel.py`, `test_phase5_campaigns.py`, plus `test_phase2.py`–`test_phase20_eml_ingestion.py`).

### Frontend Typecheck & Production Build
```powershell
cd d:\P7\MailSentry\frontend
npx tsc --noEmit
npm run build
```
- **Latest verified result**: TypeScript strict check (`tsc --noEmit`) and Vite + Nitro production build (`npm run build`) both exit with code `0`.

---

## Limitations & External Service Notes
- **`ip-api.com` free tier**: Uses HTTP and is capped at 45 requests/minute for non-commercial use. Set `IP_INTEL_PROVIDER=ipinfo` and `IPINFO_TOKEN` for HTTPS.
- **Tor exit-node verification**: `is_tor` is flagged only when reverse DNS, org metadata, or `ipinfo` privacy flags indicate it; otherwise it is honestly reported as `Unverified` (`null`).
- **RDAP & Reputation**: Some ccTLDs omit RDAP creation dates; VirusTotal domain reputation requires `VIRUSTOTAL_API_KEY`.
- **Reserved RFC 5737 / RFC 2606 fixtures**: Test ranges (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and `.example` domains are intentionally excluded from external IP/DNS/RDAP lookups so synthetic fixtures never produce fake intelligence.
- **Heuristics vs. ML**: All detection rules in `analyzer.py`, `bec_detector.py`, and `domain_intel.py` are deterministic contextual heuristics for explainability.
