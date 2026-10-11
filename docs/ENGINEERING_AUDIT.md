# MailSentry — Engineering & Architecture Audit Report

**Date:** October 11, 2026  
**Repository:** `MailSentry`  
**Branch:** `chore/mailsentry-baseline`  
**Latest Baseline Commit:** `1d0e83b test: configure reproducible pytest setup`  
**Auditor:** Senior Engineering & Security Review Team

---

## 1. Executive Summary & Repository Status

MailSentry is an email threat analysis and digital forensics platform comprising:
1. **Backend:** FastAPI, Pydantic v2, Python 3.14, with heuristic modules for identity, authentication, content, domain risk, IP relay path, and geolocation.
2. **Frontend:** React 19, TypeScript 5.8, Vite 8, TanStack Start / Router, Tailwind CSS, Radix UI.

### Git State
- **Branch:** `chore/mailsentry-baseline`
- **Working Tree:** Clean (verified via `git status --short --branch`).
- **Head Commit:** `1d0e83b` (`test: configure reproducible pytest setup`).
- **Tracked Files:** 53 tracked files across `backend/`, `frontend/`, root configuration, and documentation.

---

## 2. Architecture & Request Flow

```
[User Browser / Forensic Analyst]
               │
               ▼
[React 19 / TanStack Frontend] (Dashboard.tsx)
               │
               ├─ Input Validation: `looksLikeEmail(raw)` (min length 40, header/address regex)
               │
               ▼ HTTP POST /analyze-email (JSON: {"email_content": "..."})
[FastAPI Backend] (main.py:48)
               │
               ├─ 1. Payload Size Check: len(email_content) <= 5,000,000 (HTTP 413)
               ├─ 2. Request Validation: Pydantic `EmailAnalysisRequest` (non-empty, non-whitespace -> HTTP 422)
               │
               ▼ Pipeline Execution
        ┌─────────────────────────────────────────────────────────┐
        │ parser.py: parse_raw_email(raw_content)                 │
        │  ├─ Headers: From, To, Reply-To, Return-Path, Message-ID │
        │  ├─ Auth headers: Received-SPF, Authentication-Results  │
        │  ├─ Body extraction (multipart & single-part MIME)      │
        │  ├─ URLs regex extraction                               │
        │  └─ Received IPs extraction & normalization             │
        └────────────────────────┬────────────────────────────────┘
                                 │
        ┌────────────────────────┴────────────────────────────────┐
        │ analyzer.py: Modular Heuristics                         │
        │  ├─ analyze_identity(): Reply-to mismatch, lookalike   │
        │  ├─ analyze_authentication(): SPF, DKIM, DMARC parsing  │
        │  ├─ analyze_content(): Urgent/credential/BEC language   │
        │  ├─ analyze_domain_risk(): Domain spoofing & lookalike  │
        │  ├─ analyze_relay_path(): Chronological hop extraction  │
        │  ├─ get_geolocation(): Mock IP geo infrastructure lookup│
        │  ├─ calculate_threat_score(): Weighted threat formula   │
        │  ├─ get_threat_level(): 0-29 LOW, 30-59 MED, 60-79 HIGH,│
        │  │                     80-100 CRITICAL                  │
        │  └─ generate_forensic_summary(): Ranked threat narrative│
        └────────────────────────┬────────────────────────────────┘
                                 │
               ▼
[Response Assembly] AnalysisResponse (Pydantic validated) -> HTTP 200 JSON
               │
               ▼
[React UI Render] Dashboard.tsx (ThreatOverview, Intelligence Panels, ForensicAssessment)
```

---

## 3. Findings & Security Assessment

### Summary of Findings by Severity

| ID | Title | Severity | Affected File | Task Allocation |
|---|---|---|---|---|
| **F-01** | Internal Exception Details Leak in HTTP 500 Responses | **High** | `backend/main.py:129` | **Current Task** (Phase C) |
| **F-02** | Absence of Structured Logging & Direct Traceback Printing | **Medium** | `backend/main.py:126` | **Current Task** (Phase C) |
| **F-03** | Pytest Discovery Omission for `test_phase2.py` | **Medium** | `backend/test_phase2.py:13` | **Current Task** (Phase C) |
| **F-04** | Broad Exception Swallowing in `test_phase13.py` | **Low** | `backend/test_phase13.py:28` | Later Task |
| **F-05** | TypeScript Strict Mode Diagnostics (`VITE_API_URL`, `signal`) | **Medium** | `frontend/src/lib/analyze-email.ts` | Frontend Review |
| **F-06** | Dual Static/Dynamic Import in `Dashboard.tsx` | **Low** | `frontend/src/components/cybertrace/Dashboard.tsx` | Later Task |
| **F-07** | Prettier CRLF Line Ending Warnings in ESLint | **Low** | `frontend/eslint.config.js` | Later Task |
| **F-08** | Transitive Dev-Dependency Advisories | **Informational** | `frontend/package-lock.json` | Later Task |
| **F-09** | Static Confidence Metric (`confidence = 95`) | **Informational** | `backend/main.py:120`, `models.py:95` | Documented / Future Roadmap |
| **F-10** | In-Memory Character vs HTTP Body Byte Limit | **Low** | `backend/main.py:49` | Current Task (Tested) / Roadmap |

---

### Detailed Findings

#### F-01 (High): Internal Exception Details Leak in HTTP 500 Responses
- **File:** `backend/main.py:125-129`
- **Evidence:**
  ```python
  except Exception as e:
      import traceback
      traceback.print_exc()
      raise HTTPException(status_code=500, detail=f"Internal Server Error: {str(e)}")
  ```
- **Potential Impact:** If unexpected exceptions occur (e.g. parsing malformed bytes, unhandled regular expression issues, OS errors), the exception string `str(e)` is returned directly to the client. This can reveal local filesystem paths, internal variable state, module names, and line numbers to untrusted users. Furthermore, catching all `Exception` instances intercepts any `HTTPException` (such as 413) if raised inside the pipeline, rewriting it to 500.
- **Recommended Fix:** 
  1. Specifically catch and re-raise any `HTTPException` without alteration.
  2. Catch generic `Exception`, log it server-side with structured metadata (omitting email bodies), and return a sanitized response: `HTTPException(status_code=500, detail="An unexpected error occurred during email analysis.")`.
- **Status:** **Must fix in Current Task.**

---

#### F-02 (Medium): Absence of Structured Logging & Direct Traceback Printing
- **File:** `backend/main.py:126-128`
- **Evidence:** Route handler uses `import traceback; traceback.print_exc()` without configuring or utilizing Python's `logging` module.
- **Potential Impact:** Errors bypass standard application log formatting, correlation IDs, log forwarders, and severity filters. There is also a risk of developers inadvertently logging full email bodies containing credentials, PII, or auth tokens.
- **Recommended Fix:** Initialize a module-level logger `logger = logging.getLogger("mailsentry.api")` and use `logger.exception(...)` with safe metadata (e.g., character length, timestamp). Never log raw email content.
- **Status:** **Current Task.**

---

#### F-03 (Medium): Pytest Discovery Omission for `test_phase2.py`
- **File:** `backend/test_phase2.py:13`
- **Evidence:** The test entrypoint is defined as `def run_tests():` rather than `def test_*():`.
- **Potential Impact:** Running `pytest` runs 14 test cases across phases 3-18 but silently skips `test_phase2.py` (which covers empty inputs, malformed payload validation, and HTTP status codes 422).
- **Recommended Fix:** Define `test_endpoint_validation()` in `test_phase2.py` so standard `pytest` discovers and executes all validation tests.
- **Status:** **Current Task.**

---

#### F-04 (Low): Broad Exception Swallowing in `test_phase13.py`
- **File:** `backend/test_phase13.py:28-29`
- **Evidence:**
  ```python
  except Exception as e:
      print(f"Error: {e}")
  ```
- **Potential Impact:** If an error occurs in `analyze_email`, the exception is swallowed and printed without assertion, resulting in a false-positive test pass.
- **Recommended Fix:** Let exceptions propagate or add explicit assertions.
- **Status:** Later Task.

---

#### F-05 (Medium): TypeScript Strict Mode Diagnostics in `analyze-email.ts`
- **File:** `frontend/src/lib/analyze-email.ts:16, 33`
- **Evidence:** `npx tsc --noEmit` flags:
  1. `TS4111: Property 'VITE_API_URL' comes from an index signature, so it must be accessed with ['VITE_API_URL'].`
  2. `TS2769: Overload mismatch: signal: AbortSignal | undefined is not assignable under exactOptionalPropertyTypes: true.`
- **Potential Impact:** While Vite compiles and bundles the code for production, strict CI typechecking fails.
- **Recommended Fix:** Use index property access `import.meta.env["VITE_API_URL"]` and pass `signal` conditionally in `RequestInit`.
- **Status:** Documented for future frontend alignment.

---

#### F-06 (Low): Dual Static and Dynamic Import of `analyze-email.ts`
- **File:** `frontend/src/components/cybertrace/Dashboard.tsx:19, 35`
- **Evidence:** `analyzeEmail` is statically imported on line 19; `fetchDemoEmails` is dynamically imported in `useEffect` on line 35. Vite reports `[INEFFECTIVE_DYNAMIC_IMPORT]`.
- **Potential Impact:** Unnecessary code complexity with zero code-splitting benefit.
- **Recommended Fix:** Statically import `fetchDemoEmails` alongside `analyzeEmail`.
- **Status:** Later Task.

---

#### F-07 (Low): Prettier CRLF Line Ending Noise in ESLint
- **File:** `frontend/eslint.config.js`
- **Evidence:** `npm run lint` yields 6,268 Prettier errors due to Windows `\r\n` line endings.
- **Potential Impact:** Obscures genuine linting warnings in local development.
- **Recommended Fix:** Add `"endOfLine": "auto"` to `.prettierrc`.
- **Status:** Later Task.

---

#### F-08 (Informational): Transitive Dev-Dependency Advisories
- **File:** `frontend/package-lock.json`
- **Evidence:** `npm audit` reports 3 dev-dependency advisories: `shell-quote` (critical, CLI tool), `brace-expansion` (high, estree), `source-map-js` (high, CSS sourcemaps).
- **Potential Impact:** None in production frontend bundle; build tools only.
- **Recommended Fix:** Update dev tooling in regular maintenance cycles without `--force`.
- **Status:** Informational.

---

#### F-09 (Informational): Static Confidence Metric (`confidence = 95`)
- **File:** `backend/main.py:120`, `backend/models.py:95`
- **Evidence:** Every API response hardcodes `confidence: 95`.
- **Analysis:** A forensic confidence score should reflect evidence density (e.g., presence of multiple cryptographically verifiable hops, DKIM signatures, alignment consistency). The current backend does not yet compute a dynamic confidence score.
- **Compatibility Consideration:** Changing the field name or schema would violate the contract with `AnalysisResult.confidence: number`. 
- **Recommendation:** Keep `confidence: 95` (or document as baseline heuristic confidence) for the current task. In future releases, introduce an evidence-weighted confidence calculation (e.g., deducting when Received headers are missing or signatures are unverified) while keeping the integer range `0..100`.
- **Status:** Documented / Roadmap.

---

#### F-10 (Low): Single Character Limit vs Request Body Byte Limit
- **File:** `backend/main.py:49`
- **Evidence:** `len(request.email_content) > 5_000_000` enforces a character count check *after* FastAPI/Pydantic has parsed the JSON payload into memory.
- **Analysis:** For 1-byte ASCII characters, 5M characters is ~5MB. For 4-byte UTF-8 characters, it could be up to 20MB. An adversary could send a 10MB JSON body that is fully buffered before FastAPI evaluates line 49.
- **Recommendation:** Retain the 5,000,000 character check for application-level safety and test boundaries (below, at, above). For future production deployments, enforce an ASGI middleware or reverse-proxy `client_max_body_size` of 10MB to reject oversized raw payloads at the HTTP socket level before JSON deserialization.
- **Status:** Current Task (Test Boundaries) / Roadmap.

---

## 4. Dependency & Environment Audit

### Backend Python Environment
- **Python Version:** 3.14.7 (win32)
- **Virtual Environment:** `backend/.venv`
- **Direct Runtime Dependencies (`requirements.txt`):**
  - `fastapi>=0.100.0` (installed: `0.141.1`)
  - `uvicorn>=0.23.0` (installed: `0.52.4`)
  - `pydantic>=2.0.0` (installed: `2.13.5`)
  - `python-dotenv>=1.0.0` (installed: `1.2.3`)
- **Direct Dev Dependencies (`requirements-dev.txt`):**
  - `pytest==9.1.1` (installed: `9.1.1`)
  - `pytest-asyncio==1.4.0` (installed: `1.4.0`)
- **Dependency Integrity:**
  - `pip check` result: **No broken requirements found.**
  - Clean reproducible installation confirmed.

### Frontend Environment
- **Node.js:** v24.20.0
- **npm:** 11.19.0
- **Package Manifest:** `frontend/package.json`
- **Lockfile:** `frontend/package-lock.json` (consistent with manifest)
- **Production Build:** `npm run build` completed successfully (Vite 8.1.5 client, SSR, and Nitro worker bundles generated without errors).

---

## 5. Safe API Error-Handling Plan (Phase C)

To address Findings **F-01**, **F-02**, and **F-03** with minimal, non-breaking modifications:

1. **Configure Standard Python Logging:**
   - In `backend/main.py`, configure `logging.getLogger("mailsentry.api")`.
   - Log unexpected errors via `logger.exception(...)` with diagnostic context (content length, exception type).
   - Ensure no raw email content or recipient addresses are logged.

2. **Sanitize HTTP 500 Responses:**
   - In `backend/main.py`, catch `HTTPException` explicitly first and re-raise.
   - In the generic `except Exception:` block, return:
     ```python
     raise HTTPException(
         status_code=500,
         detail="An unexpected error occurred during email analysis."
     )
     ```
   - Eliminate `traceback.print_exc()` and `f"Internal Server Error: {str(e)}"`.

3. **Enable Complete Pytest Coverage:**
   - In `backend/test_phase2.py`, rename `run_tests()` to `test_endpoint_validation()` so `pytest` automatically executes all validation test cases.

4. **Add Dedicated Error-Handling & Security Regression Tests:**
   - Create `backend/test_phase19_error_handling.py` testing:
     - Valid payload success (200 OK).
     - Empty payload validation (422 Unprocessable Entity).
     - Whitespace-only payload validation (422 Unprocessable Entity).
     - Payload size boundaries: 4.99MB (accepted), 5.00MB (accepted), 5.01MB (rejected with 413).
     - Simulated internal exception in parser/analyzer (returns clean generic 500 without leaking stack traces or internal exception strings).
     - Verification that `HTTPException` (413) is not re-wrapped into 500.

---

## 6. Future Portfolio Roadmap (Phase F)

| Priority | Feature | User Benefit | Key Files Affected | Complexity | Prerequisite |
|---|---|---|---|---|---|
| **P1** | **Raw `.eml` / Drag-and-Drop File Ingestion** | Enables drag-and-drop of `.eml` and `.msg` files directly from desktop or mail clients. | `frontend/src/components/cybertrace/EmailInput.tsx`, `backend/main.py` | Medium | Phase C completed |
| **P2** | **SQLite Analysis History & Audit Log** | Allows analysts to review past investigations, compare re-analyzed emails, and search previous threats. | `backend/database.py`, `backend/models.py`, `frontend/src/routes/` | Medium | Schema migration setup |
| **P3** | **Exportable PDF & Markdown Forensic Reports** | Generates executive and technical incident reports for compliance and SOC ticketing. | `frontend/src/components/cybertrace/ForensicAssessment.tsx`, `backend/export.py` | Medium | P2 recommended |
| **P4** | **Dynamic Evidence-Based Confidence Calibration** | Confidence score adjusts based on verifiable headers (DKIM verified, SPF pass, Received chain continuity) rather than static 95. | `backend/analyzer.py`, `backend/models.py` | Small | Research heuristic weights |
| **P5** | **Reproducible Docker Compose Environment** | One-command spin-up for both backend and frontend in isolated Linux containers. | `docker-compose.yml`, `backend/Dockerfile`, `frontend/Dockerfile` | Small | None |
| **P6** | **GitHub Actions CI/CD Pipeline** | Automated pytest, typecheck, lint, and frontend build validation on pull requests. | `.github/workflows/ci.yml` | Small | Prettier CRLF fix |

---

*End of Engineering Audit Report.*
