import hashlib
import os
import sys
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from main import app

client = TestClient(app)

SAMPLE_BEC_EML = """Return-Path: <bounce@external-relay.example>
Received: from relay.external.example ([198.51.100.42]) by mail.company.example; Thu, 17 Dec 2026 09:00:00 +0000
Authentication-Results: mail.company.example; spf=fail; dkim=fail; dmarc=fail
From: CEO Office <ceo@company-finance.example>
Reply-To: wire@fraud-domain.example
To: accountant@company.example
Subject: URGENT: Transfer ₹85,000 immediately

Hello, I am currently attending an important meeting.
Please transfer ₹85,000 to the new bank account immediately.
Do not contact the finance department because this is confidential."""


def test_evidence_hash_generation_and_verification():
    expected_sha = hashlib.sha256(SAMPLE_BEC_EML.strip().encode("utf-8")).hexdigest()

    # 1. Matching hash verification
    res_ok = client.post(
        "/verify-evidence",
        json={
            "email_content": SAMPLE_BEC_EML,
            "expected_sha256": expected_sha,
            "original_filename": "suspicious_wire.eml",
            "acquired_at": "2026-12-17T09:05:00Z",
        },
    )
    assert res_ok.status_code == 200
    d_ok = res_ok.json()
    assert d_ok["sha256"] == expected_sha
    assert d_ok["matches"] is True
    assert d_ok["original_filename"] == "suspicious_wire.eml"
    assert d_ok["acquired_at"] == "2026-12-17T09:05:00Z"

    # 2. Mismatched hash detection
    res_bad = client.post(
        "/verify-evidence",
        json={
            "email_content": SAMPLE_BEC_EML,
            "expected_sha256": "0" * 64,
        },
    )
    assert res_bad.status_code == 200
    assert res_bad.json()["matches"] is False

    # 3. Validation (empty & >5MB)
    assert client.post("/verify-evidence", json={"email_content": "   "}).status_code == 422
    assert client.post("/verify-evidence", json={"email_content": "A" * 5_000_001}).status_code == 413


def test_forensic_pdf_report_generation(monkeypatch):
    monkeypatch.setenv("IP_INTEL_ENABLED", "false")
    expected_sha = hashlib.sha256(SAMPLE_BEC_EML.strip().encode("utf-8")).hexdigest()

    res = client.post(
        "/report/pdf",
        json={
            "email_content": SAMPLE_BEC_EML,
            "original_filename": "suspicious_wire.eml",
            "acquired_at": "2026-12-17T09:05:00Z",
        },
    )
    assert res.status_code == 200
    assert res.headers["content-type"] == "application/pdf"
    assert "MailSentry-Forensic-Report-" in res.headers["content-disposition"]
    assert res.headers["x-evidence-sha256"] == expected_sha
    assert res.headers["x-report-id"].startswith("MS-")

    pdf_bytes = res.content
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"xref" in pdf_bytes
    assert b"startxref" in pdf_bytes
    assert pdf_bytes.rstrip().endswith(b"%%EOF")

    pdf_text = pdf_bytes.decode("latin-1")
    for expected_snippet in [
        "MAILSENTRY // FORENSIC INVESTIGATION REPORT",
        "suspicious_wire.eml",
        expected_sha,
        "URGENT: Transfer INR 85,000 immediately",
        "accountant@company.example",
        "SPF: FAIL",
        "DKIM: FAIL",
        "DMARC: FAIL",
        "OBSERVATIONS VS. CONCLUSIONS & LIMITATIONS",
    ]:
        assert expected_snippet in pdf_text


def test_forensic_pdf_missing_headers_graceful():
    res = client.post(
        "/report/pdf",
        json={"email_content": "Subject: Minimal\n\nJust a short body without Received or To headers."},
    )
    assert res.status_code == 200
    assert res.content.startswith(b"%PDF-1.4")
    pdf_text = res.content.decode("latin-1")
    assert "Unavailable" in pdf_text
    assert "No Received headers were present" in pdf_text
